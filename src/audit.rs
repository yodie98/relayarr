//! Append-only audit log (`audit.db`) for denied calls, media requests, and admin actions.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use regex::Regex;
use rusqlite::{Connection, params_from_iter, types::Value as SqlValue};
use serde_json::{Map, Value, json};

use crate::util::{fingerprint, now_secs};

pub const POLL_RETENTION_SECONDS: f64 = 86400.0;

fn re_tvdb() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"tvdb:(\d+)").unwrap())
}

fn re_tmdb() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"tmdb:(\d+)").unwrap())
}

fn re_target() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(movie|series) #(\d+)\b").unwrap())
}

pub fn humanize_reason(
    kind: &str,
    route: &str,
    method: &str,
    caller: &str,
    reason: &str,
    status: u16,
) -> String {
    let text = reason.trim();
    let low = text.to_lowercase();

    for prefix in [
        "Checking download queue",
        "Added new",
        "Updated series",
        "Updated movie",
        "Searched for",
        "Refreshing series metadata",
        "Blocked ",
        "Rejected —",
        "Admin ",
        "Ran a command in",
    ] {
        if text.starts_with(prefix) {
            return text.to_string();
        }
    }

    if matches!(kind, "success" | "poll" | "command") {
        let service = match caller {
            "sonarr" => "Sonarr",
            "radarr" => "Radarr",
            "tautulli" => "Tautulli",
            "" => "Gateway",
            other => other,
        };
        if low.contains("refreshmonitoreddownloads") {
            return "Checking download queue — refreshing monitored downloads".to_string();
        }
        let tvdb = re_tvdb()
            .captures(text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str());
        let tmdb = re_tmdb()
            .captures(text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str());
        if caller == "sonarr" && route == "series" && method == "POST" {
            return match tvdb {
                Some(id) => format!("Added new series to Sonarr (TVDB {id})"),
                None => "Added new series to Sonarr".to_string(),
            };
        }
        if caller == "sonarr" && route == "series" && method == "PUT" {
            return match tvdb {
                Some(id) => format!("Updated series monitoring in Sonarr (TVDB {id})"),
                None => "Updated series monitoring in Sonarr".to_string(),
            };
        }
        if low.contains("missingepisodesearch") || low.contains("episodesearch") {
            return "Searched for missing episodes in Sonarr".to_string();
        }
        if low.contains("refreshseries") {
            return "Refreshing series metadata in Sonarr".to_string();
        }
        if low.contains("moviessearch") {
            return match tmdb {
                Some(id) => format!("Searched for a missing movie in Radarr (TMDB {id})"),
                None => "Searched for a missing movie in Radarr".to_string(),
            };
        }
        if caller == "radarr" && route == "movie" && method == "POST" {
            return match tmdb {
                Some(id) => format!("Added new movie to Radarr (TMDB {id})"),
                None => "Added new movie to Radarr".to_string(),
            };
        }
        if caller == "radarr" && route.starts_with("movie") && method == "PUT" {
            return match tmdb {
                Some(id) => format!("Updated movie in Radarr (TMDB {id})"),
                None => "Updated movie in Radarr".to_string(),
            };
        }
        if route == "command" {
            return if text.is_empty() {
                format!("Ran a command in {service}")
            } else {
                format!("Ran a command in {service} ({text})")
            };
        }
        let base = format!("{service}: {method} {route} succeeded");
        return if text.is_empty() {
            base
        } else {
            format!("{base} ({text})")
        };
    }

    let target_suffix = re_target()
        .captures(text)
        .map(|c| format!(" ({} #{})", &c[1], &c[2]))
        .unwrap_or_default();

    if kind == "auth-failed" {
        return format!("Rejected — bad or missing API key{target_suffix} ({status})");
    }
    if kind == "denied" {
        return format!("Blocked {method} {route}{target_suffix} by gateway policy ({status})");
    }
    if kind == "admin-denied" {
        return format!("Admin API access denied ({status})");
    }
    match text {
        "password login" => return "Admin signed in (password)".to_string(),
        "settings saved" => return "Admin changed settings".to_string(),
        "password changed" => return "Admin changed the admin password".to_string(),
        "gateway restart requested" => return "Admin restarted the gateway".to_string(),
        _ => {}
    }
    if text.starts_with("rule ") && text.ends_with(" deleted") {
        return "Admin deleted a rule".to_string();
    }
    if text.starts_with("rule ") && text.ends_with(" updated") {
        return "Admin updated a rule".to_string();
    }
    if low.contains("rules saved") {
        return "Admin saved rules".to_string();
    }
    if text.is_empty() {
        kind.to_string()
    } else {
        text.to_string()
    }
}

#[derive(Debug, Default, Clone)]
pub struct AuditMeta {
    pub title: Option<String>,
    pub tmdb_id: Option<i64>,
    pub tvdb_id: Option<i64>,
    pub seasons: Option<Vec<i64>>,
    pub rule_id: Option<String>,
    pub rule_name: Option<String>,
    pub profile_submitted: Option<String>,
    pub profile_applied: Option<String>,
    pub upgraded: Option<bool>,
    /// Secret-free JSON: path, service, client, host, user agent, key, key source, cmd.
    pub context: Option<String>,
}

/// Upper bound for `OFFSET` so a `usize` that does not fit in `i64` cannot wrap negative.
pub const MAX_AUDIT_OFFSET: usize = 1_000_000;

#[derive(Debug, Default, Clone)]
pub struct AuditQuery {
    pub kind: Option<String>,
    pub limit: usize,
    pub method: Option<String>,
    pub caller: Option<String>,
    pub q: Option<String>,
    pub since: Option<f64>,
    pub until: Option<f64>,
    pub upgraded: Option<bool>,
    pub offset: usize,
}

const AUDIT_QUEUE_CAP: usize = 512;

struct AuditRow {
    ts: f64,
    kind: String,
    route: String,
    method: String,
    caller: String,
    key_fp: String,
    reason: String,
    status: i64,
    title: Option<String>,
    tmdb_id: Option<i64>,
    tvdb_id: Option<i64>,
    seasons: Option<String>,
    rule_id: Option<String>,
    rule_name: Option<String>,
    profile_submitted: Option<String>,
    profile_applied: Option<String>,
    upgraded: Option<i64>,
    context: Option<String>,
}

pub struct AuditEnrichPatch {
    pub id: i64,
    pub title: Option<String>,
    pub tmdb_id: Option<i64>,
    pub tvdb_id: Option<i64>,
    pub seasons: Option<Vec<i64>>,
    pub profile_submitted: Option<String>,
    pub profile_applied: Option<String>,
    pub poster_url: Option<String>,
    pub year: Option<i64>,
    pub requested_by: Option<String>,
    pub seerr_request_id: Option<i64>,
    pub seerr_user_url: Option<String>,
    pub arr_id: Option<i64>,
}

enum AuditMsg {
    Record(Box<AuditRow>),
    UpdateEnrich(Box<AuditEnrichPatch>),
    Flush(std::sync::mpsc::SyncSender<()>),
}

pub struct AuditLog {
    path: PathBuf,
    read_conn: std::sync::Mutex<Connection>,
    tx: Option<std::sync::mpsc::SyncSender<AuditMsg>>,
    writer: Option<std::thread::JoinHandle<()>>,
}

impl Drop for AuditLog {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.writer.take() {
            let _ = handle.join();
        }
    }
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let db = Self::connect(&path).map_err(|e| e.to_string())?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -2000;
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                kind TEXT NOT NULL,
                route TEXT NOT NULL,
                method TEXT NOT NULL,
                caller TEXT NOT NULL,
                key_fp TEXT NOT NULL,
                reason TEXT NOT NULL,
                status INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS audit_kind_ts ON audit(kind, ts);",
        )
        .map_err(|e| e.to_string())?;

        // Idempotent column migrations
        let mut existing_cols = std::collections::HashSet::new();
        {
            let mut stmt = db
                .prepare("PRAGMA table_info(audit)")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| e.to_string())?;
            for c in rows.flatten() {
                existing_cols.insert(c);
            }
        }
        for (col, typ) in [
            ("title", "TEXT"),
            ("tmdb_id", "INTEGER"),
            ("tvdb_id", "INTEGER"),
            ("seasons", "TEXT"),
            ("rule_id", "TEXT"),
            ("rule_name", "TEXT"),
            ("profile_submitted", "TEXT"),
            ("profile_applied", "TEXT"),
            ("upgraded", "INTEGER"),
            ("context", "TEXT"),
            ("poster_url", "TEXT"),
            ("year", "INTEGER"),
            ("requested_by", "TEXT"),
            ("seerr_request_id", "INTEGER"),
            ("seerr_user_url", "TEXT"),
            ("arr_id", "INTEGER"),
        ] {
            if !existing_cols.contains(col) {
                db.execute(&format!("ALTER TABLE audit ADD COLUMN {col} {typ}"), [])
                    .map_err(|e| e.to_string())?;
            }
        }
        let _ = db.execute(
            "UPDATE audit SET kind='poll' WHERE kind='success' AND \
             (lower(reason) LIKE '%refreshmonitoreddownloads%' OR reason LIKE 'Checking download queue%')",
            [],
        );
        let _ = db.execute(
            "UPDATE audit SET kind='command' WHERE kind='success' AND \
             (route='command' OR route='episode/monitor' OR route='tag' OR route LIKE 'tag/%')",
            [],
        );
        let _ = db.execute(
            "DELETE FROM audit WHERE kind='poll' AND ts < ?1",
            [now_secs() - POLL_RETENTION_SECONDS],
        );
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));

        let read_conn = Self::connect(&path).map_err(|e| e.to_string())?;
        let (tx, rx) = std::sync::mpsc::sync_channel::<AuditMsg>(AUDIT_QUEUE_CAP);
        let writer = std::thread::Builder::new()
            .name("relayarr-audit-writer".to_string())
            .spawn(move || Self::writer_loop(db, rx))
            .map_err(|e| e.to_string())?;

        Ok(Self {
            path,
            read_conn: std::sync::Mutex::new(read_conn),
            tx: Some(tx),
            writer: Some(writer),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn connect(path: &Path) -> rusqlite::Result<Connection> {
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        let _ = db.execute_batch(
            "PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -2000;",
        );
        Ok(db)
    }

    fn writer_loop(db: Connection, rx: std::sync::mpsc::Receiver<AuditMsg>) {
        let mut poll_writes: usize = 0;
        while let Ok(msg) = rx.recv() {
            match msg {
                AuditMsg::Record(row) => {
                    let _ = db.execute(
                        "INSERT INTO audit(ts,kind,route,method,caller,key_fp,reason,status,title,tmdb_id,tvdb_id,seasons,\
                         rule_id,rule_name,profile_submitted,profile_applied,upgraded,context) \
                         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
                        rusqlite::params![
                            row.ts,
                            row.kind,
                            row.route,
                            row.method,
                            row.caller,
                            row.key_fp,
                            row.reason,
                            row.status,
                            row.title,
                            row.tmdb_id,
                            row.tvdb_id,
                            row.seasons,
                            row.rule_id,
                            row.rule_name,
                            row.profile_submitted,
                            row.profile_applied,
                            row.upgraded,
                            row.context,
                        ],
                    );
                    if row.kind == "poll" {
                        poll_writes += 1;
                        if poll_writes >= 100 {
                            poll_writes = 0;
                            let _ = db.execute(
                                "DELETE FROM audit WHERE kind='poll' AND ts < ?1",
                                [now_secs() - POLL_RETENTION_SECONDS],
                            );
                        }
                    }
                }
                AuditMsg::UpdateEnrich(patch) => {
                    let seasons_str = patch.seasons.and_then(|mut nums| {
                        nums.retain(|&v| v >= 0);
                        nums.sort_unstable();
                        nums.dedup();
                        if nums.is_empty() {
                            None
                        } else {
                            Some(
                                nums.into_iter()
                                    .map(|n| n.to_string())
                                    .collect::<Vec<_>>()
                                    .join(","),
                            )
                        }
                    });
                    let _ = db.execute(
                        "UPDATE audit SET \
                         title = CASE WHEN (title IS NULL OR title = '') AND ?1 IS NOT NULL THEN ?1 ELSE title END, \
                         tmdb_id = COALESCE(tmdb_id, ?2), \
                         tvdb_id = COALESCE(tvdb_id, ?3), \
                         seasons = CASE WHEN (seasons IS NULL OR seasons = '') AND ?4 IS NOT NULL THEN ?4 ELSE seasons END, \
                         profile_submitted = CASE WHEN (profile_submitted IS NULL OR profile_submitted = '' OR profile_submitted LIKE '#%') AND ?5 IS NOT NULL THEN ?5 ELSE profile_submitted END, \
                         profile_applied = CASE WHEN (profile_applied IS NULL OR profile_applied = '' OR profile_applied LIKE '#%') AND ?6 IS NOT NULL THEN ?6 ELSE profile_applied END, \
                         poster_url = COALESCE(poster_url, ?7), \
                         year = COALESCE(year, ?8), \
                         requested_by = COALESCE(requested_by, ?9), \
                         seerr_request_id = COALESCE(seerr_request_id, ?10), \
                         seerr_user_url = COALESCE(seerr_user_url, ?11), \
                         arr_id = COALESCE(arr_id, ?12) \
                         WHERE id = ?13",
                        rusqlite::params![
                            patch.title,
                            patch.tmdb_id,
                            patch.tvdb_id,
                            seasons_str,
                            patch.profile_submitted,
                            patch.profile_applied,
                            patch.poster_url,
                            patch.year,
                            patch.requested_by,
                            patch.seerr_request_id,
                            patch.seerr_user_url,
                            patch.arr_id,
                            patch.id,
                        ],
                    );
                }
                AuditMsg::Flush(ack) => {
                    let _ = ack.send(());
                }
            }
        }
    }

    /// Persist enriched metadata onto an existing audit row asynchronously.
    pub fn update_enrichment(&self, patch: AuditEnrichPatch) {
        if let Some(ref tx) = self.tx {
            let _ = tx.try_send(AuditMsg::UpdateEnrich(Box::new(patch)));
        }
    }

    /// Wait until all previously queued audit writes have been committed to SQLite.
    pub fn flush(&self) {
        if let Some(ref tx) = self.tx {
            let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
            if tx.send(AuditMsg::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        kind: &str,
        route: &str,
        method: &str,
        caller: &str,
        presented_key: &str,
        reason: &str,
        status: u16,
        meta: AuditMeta,
    ) {
        let mut effective_kind = kind;
        if effective_kind == "success" {
            if reason.to_lowercase().contains("refreshmonitoreddownloads") {
                effective_kind = "poll";
            } else if matches!(route, "command" | "episode/monitor" | "tag")
                || route.starts_with("tag/")
            {
                effective_kind = "command";
            }
        }
        let plain = humanize_reason(effective_kind, route, method, caller, reason, status);

        let clean_str = |opt: Option<String>, lim: usize| -> Option<String> {
            opt.and_then(|s| {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.chars().take(lim).collect())
                }
            })
        };
        let pos_int = |opt: Option<i64>| -> Option<i64> { opt.filter(|&v| v > 0) };
        let seasons_str = meta.seasons.and_then(|mut nums| {
            nums.retain(|&v| v >= 0);
            nums.sort_unstable();
            nums.dedup();
            if nums.is_empty() {
                None
            } else {
                Some(
                    nums.into_iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                )
            }
        });
        let upgraded_int: Option<i64> = meta.upgraded.map(|b| if b { 1 } else { 0 });
        let trunc = |s: &str, lim: usize| -> String { s.chars().take(lim).collect() };

        let row = Box::new(AuditRow {
            ts: now_secs(),
            kind: trunc(effective_kind, 32),
            route: trunc(route, 200),
            method: trunc(method, 10),
            caller: trunc(caller, 32),
            key_fp: fingerprint(presented_key),
            reason: trunc(&plain, 200),
            status: status as i64,
            title: clean_str(meta.title, 200),
            tmdb_id: pos_int(meta.tmdb_id),
            tvdb_id: pos_int(meta.tvdb_id),
            seasons: seasons_str,
            rule_id: clean_str(meta.rule_id, 64),
            rule_name: clean_str(meta.rule_name, 120),
            profile_submitted: clean_str(meta.profile_submitted, 120),
            profile_applied: clean_str(meta.profile_applied, 120),
            upgraded: upgraded_int,
            context: clean_str(meta.context, 500),
        });

        if let Some(ref tx) = self.tx {
            let _ = tx.try_send(AuditMsg::Record(row));
        }
    }

    fn build_where(q: &AuditQuery) -> (String, Vec<SqlValue>) {
        let mut clauses: Vec<String> = Vec::new();
        let mut params: Vec<SqlValue> = Vec::new();

        if let Some(ref k) = q.kind {
            let kinds: Vec<&str> = k
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if kinds.len() == 1 {
                clauses.push("kind=?".to_string());
                params.push(SqlValue::Text(kinds[0].to_string()));
            } else if !kinds.is_empty() {
                let ph = vec!["?"; kinds.len()].join(",");
                clauses.push(format!("kind IN ({ph})"));
                for item in kinds {
                    params.push(SqlValue::Text(item.to_string()));
                }
            }
        }
        if let Some(ref m) = q.method {
            if !m.is_empty() {
                clauses.push("method=?".to_string());
                params.push(SqlValue::Text(m.to_uppercase()));
            }
        }
        if let Some(ref c) = q.caller {
            let callers: Vec<&str> = c
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if callers.len() == 1 {
                clauses.push("caller=?".to_string());
                params.push(SqlValue::Text(callers[0].to_string()));
            } else if !callers.is_empty() {
                let ph = vec!["?"; callers.len()].join(",");
                clauses.push(format!("caller IN ({ph})"));
                for item in callers {
                    params.push(SqlValue::Text(item.to_string()));
                }
            }
        }
        if let Some(ref search) = q.q {
            if !search.is_empty() {
                clauses.push(
                    "(route LIKE ? OR reason LIKE ? OR caller LIKE ? OR title LIKE ? OR rule_name LIKE ? OR profile_applied LIKE ? OR ifnull(context,'') LIKE ?)"
                        .to_string(),
                );
                let like = format!("%{search}%");
                for _ in 0..7 {
                    params.push(SqlValue::Text(like.clone()));
                }
            }
        }
        if let Some(since) = q.since {
            clauses.push("ts>=?".to_string());
            params.push(SqlValue::Real(since));
        }
        if let Some(until) = q.until {
            clauses.push("ts<=?".to_string());
            params.push(SqlValue::Real(until));
        }
        if let Some(upgraded) = q.upgraded {
            if upgraded {
                clauses.push("upgraded=1".to_string());
            } else {
                clauses.push("ifnull(upgraded, 0)=0".to_string());
            }
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        (where_sql, params)
    }

    pub fn count_filtered(&self, q: &AuditQuery) -> i64 {
        self.flush();
        let (where_sql, params) = Self::build_where(q);
        let db = self.read_conn.lock().unwrap();
        let sql = format!("SELECT count(*) FROM audit{where_sql}");
        db.query_row(&sql, params_from_iter(params.iter()), |r| {
            r.get::<_, i64>(0)
        })
        .unwrap_or(0)
    }

    pub fn query(&self, q: &AuditQuery) -> Vec<Value> {
        self.flush();
        let limit = q.limit.clamp(1, 500) as i64;
        let offset =
            i64::try_from(q.offset.min(MAX_AUDIT_OFFSET)).unwrap_or(MAX_AUDIT_OFFSET as i64);
        let (where_sql, mut params) = Self::build_where(q);
        params.push(SqlValue::Integer(limit));
        params.push(SqlValue::Integer(offset));

        let db = self.read_conn.lock().unwrap();
        let sql = format!(
            "SELECT id,ts,kind,route,method,caller,key_fp,reason,status,title,tmdb_id,tvdb_id,seasons,\
             rule_id,rule_name,profile_submitted,profile_applied,upgraded,context,\
             poster_url,year,requested_by,seerr_request_id,seerr_user_url,arr_id FROM audit{where_sql} \
             ORDER BY id DESC LIMIT ? OFFSET ?"
        );
        let Ok(mut stmt) = db.prepare(&sql) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params_from_iter(params.iter()), |r| {
            let seasons_raw: Option<String> = r.get(12)?;
            let seasons: Vec<i64> = seasons_raw
                .unwrap_or_default()
                .split(',')
                .filter_map(|s| s.trim().parse::<i64>().ok())
                .collect();
            let upgraded_raw: Option<i64> = r.get(17)?;
            let upgraded: Value = match upgraded_raw {
                None => Value::Null,
                Some(v) => Value::Bool(v != 0),
            };
            let context_raw: Option<String> = r.get(18)?;
            let context = context_raw
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .filter(|v| v.is_object())
                .unwrap_or(Value::Null);
            let poster_url: Option<String> = r.get(19)?;
            let year: Option<i64> = r.get(20)?;
            let requested_by: Option<String> = r.get(21)?;
            let seerr_request_id: Option<i64> = r.get(22)?;
            let seerr_user_url: Option<String> = r.get(23)?;
            let arr_id: Option<i64> = r.get(24)?;
            let mut obj = json!({
                "id": r.get::<_, i64>(0)?,
                "ts": r.get::<_, f64>(1)?,
                "kind": r.get::<_, String>(2)?,
                "route": r.get::<_, String>(3)?,
                "method": r.get::<_, String>(4)?,
                "caller": r.get::<_, String>(5)?,
                "key_fp": r.get::<_, String>(6)?,
                "reason": r.get::<_, String>(7)?,
                "status": r.get::<_, i64>(8)?,
                "title": r.get::<_, Option<String>>(9)?,
                "tmdb_id": r.get::<_, Option<i64>>(10)?,
                "tvdb_id": r.get::<_, Option<i64>>(11)?,
                "seasons": seasons,
                "rule_id": r.get::<_, Option<String>>(13)?,
                "rule_name": r.get::<_, Option<String>>(14)?,
                "profile_submitted": r.get::<_, Option<String>>(15)?,
                "profile_applied": r.get::<_, Option<String>>(16)?,
                "upgraded": upgraded,
                "context": context,
            });
            if let Some(m) = obj.as_object_mut() {
                if let Some(p) = poster_url.filter(|s| !s.is_empty()) {
                    m.insert("poster_url".into(), Value::String(p));
                }
                if let Some(y) = year {
                    m.insert("year".into(), json!(y));
                }
                if let Some(rb) = requested_by.filter(|s| !s.is_empty()) {
                    m.insert("requested_by".into(), Value::String(rb));
                }
                if let Some(rid) = seerr_request_id {
                    m.insert("seerr_request_id".into(), json!(rid));
                }
                if let Some(su) = seerr_user_url.filter(|s| !s.is_empty()) {
                    m.insert("seerr_user_url".into(), Value::String(su));
                }
                if let Some(aid) = arr_id {
                    m.insert("arr_id".into(), json!(aid));
                }
            }
            Ok(obj)
        }) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }

    pub fn counts(&self) -> Map<String, Value> {
        self.flush();
        let mut out = Map::new();
        let db = self.read_conn.lock().unwrap();
        if let Ok(mut stmt) = db.prepare("SELECT kind, count(*) FROM audit GROUP BY kind") {
            if let Ok(rows) =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            {
                for (k, c) in rows.flatten() {
                    out.insert(k, Value::Number(c.into()));
                }
            }
        }
        out
    }

    pub fn rule_stats(&self) -> Value {
        self.flush();
        let mut out: HashMap<String, Value> = HashMap::new();
        let db = self.read_conn.lock().unwrap();
        if let Ok(mut stmt) = db.prepare(
            "SELECT rule_id, rule_name, count(*), max(ts) FROM audit \
             WHERE kind='success' AND (rule_id IS NOT NULL OR rule_name IS NOT NULL) \
             GROUP BY rule_id, rule_name",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<f64>>(3)?,
                ))
            }) {
                for (rid, rname, hits, last_ts) in rows.flatten() {
                    let entry = json!({
                        "hits": hits,
                        "last_ts": last_ts.unwrap_or(0.0),
                    });
                    if let Some(ref id) = rid {
                        if !id.is_empty() {
                            out.insert(id.clone(), entry.clone());
                        }
                    }
                    if let Some(ref name) = rname {
                        if !name.is_empty() && !out.contains_key(name) {
                            out.insert(name.clone(), entry);
                        }
                    }
                }
            }
        }
        Value::Object(out.into_iter().collect())
    }

    pub fn summary(&self, days: i64) -> Value {
        self.flush();
        let d = days.max(1);
        let since = now_secs() - (d as f64) * 86400.0;
        let db = self.read_conn.lock().unwrap();
        let (total, upgraded, kept) = db
            .query_row(
                "SELECT count(*), \
                 sum(CASE WHEN upgraded=1 THEN 1 ELSE 0 END), \
                 sum(CASE WHEN upgraded=1 THEN 0 ELSE 1 END) \
                 FROM audit WHERE kind='success' AND caller IN ('radarr','sonarr') AND ts>=?1",
                [since],
                |r| {
                    Ok((
                        r.get::<_, Option<i64>>(0)?.unwrap_or(0),
                        r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                        r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                    ))
                },
            )
            .unwrap_or((0, 0, 0));
        let blocked = db
            .query_row(
                "SELECT count(*) FROM audit WHERE kind IN ('denied','auth-failed') AND ts>=?1",
                [since],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0);
        json!({
            "days": days,
            "total": total,
            "upgraded": upgraded,
            "kept": kept,
            "blocked": blocked,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_wal_mode_and_async_writer_flush_linearizable() {
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(dir.path().join("audit.db")).unwrap();

        let mode: String = audit
            .read_conn
            .lock()
            .unwrap()
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");

        for i in 0..20 {
            audit.record(
                "denied",
                "movie",
                "DELETE",
                "radarr",
                "k",
                &format!("blocked-{i}"),
                403,
                AuditMeta::default(),
            );
        }
        let counts = audit.counts();
        assert_eq!(counts.get("denied").and_then(|v| v.as_i64()), Some(20));
        let rows = audit.query(&AuditQuery {
            kind: Some("denied".into()),
            limit: 25,
            ..Default::default()
        });
        assert_eq!(rows.len(), 20);
    }

    #[test]
    fn count_filtered_and_upgraded_filter_match_paginated_query() {
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(dir.path().join("audit.db")).unwrap();

        for i in 0..6 {
            audit.record(
                "success",
                "movie",
                "POST",
                "radarr",
                "k",
                &format!("added-{i}"),
                201,
                AuditMeta {
                    title: Some(format!("Movie {i}")),
                    upgraded: Some(i % 2 == 0),
                    ..Default::default()
                },
            );
        }
        audit.record(
            "denied",
            "movie/1",
            "DELETE",
            "radarr",
            "k",
            "blocked",
            403,
            AuditMeta::default(),
        );

        let all_q = AuditQuery {
            kind: Some("success,denied".into()),
            limit: 2,
            offset: 2,
            ..Default::default()
        };
        assert_eq!(audit.count_filtered(&all_q), 7);
        assert_eq!(audit.query(&all_q).len(), 2);

        let up_q = AuditQuery {
            kind: Some("success".into()),
            upgraded: Some(true),
            limit: 10,
            ..Default::default()
        };
        assert_eq!(audit.count_filtered(&up_q), 3);
        let up_rows = audit.query(&up_q);
        assert_eq!(up_rows.len(), 3);
        assert!(up_rows.iter().all(|r| r["upgraded"] == true));

        let search_q = AuditQuery {
            q: Some("Movie 4".into()),
            limit: 10,
            ..Default::default()
        };
        assert_eq!(audit.count_filtered(&search_q), 1);

        let id = audit.query(&search_q)[0]["id"].as_i64().unwrap();
        audit.update_enrichment(AuditEnrichPatch {
            id,
            title: None,
            tmdb_id: Some(603),
            tvdb_id: None,
            seasons: None,
            profile_submitted: None,
            profile_applied: Some("Ultra-HD".into()),
            poster_url: Some("https://image.tmdb.org/t/p/w500/poster.jpg".into()),
            year: Some(1999),
            requested_by: Some("alice".into()),
            seerr_request_id: Some(42),
            seerr_user_url: Some("https://seerr.example/users/7".into()),
            arr_id: Some(12),
        });
        let enriched = audit.query(&search_q);
        assert_eq!(
            enriched[0]["poster_url"],
            "https://image.tmdb.org/t/p/w500/poster.jpg"
        );
        assert_eq!(enriched[0]["year"], 1999);
        assert_eq!(enriched[0]["requested_by"], "alice");
        assert_eq!(enriched[0]["seerr_request_id"], 42);
        assert_eq!(enriched[0]["profile_applied"], "Ultra-HD");
        assert_eq!(enriched[0]["arr_id"], 12);
    }
}
