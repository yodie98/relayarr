//! Fire-and-forget notifications (SMTP, Discord, Ntfy, Generic Webhook) with throttling.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde_json::{Value, json};

use crate::settings_store::SettingsStore;
use crate::util::{build_outbound_http_client, now_secs, validate_app_url};

/// Validate an ntfy topic segment (single path segment, no traversal or query/fragment delimiters).
pub fn validate_ntfy_topic(topic: &str) -> Result<&str, String> {
    let trimmed = topic.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed == "."
        || trimmed == ".."
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("InvalidNtfyTopic".to_string());
    }
    Ok(trimmed)
}

#[derive(Debug, Clone, Default)]
pub struct SmtpSettings {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from_addr: String,
    pub to_addrs: Vec<String>,
    pub use_tls: bool,
}

impl SmtpSettings {
    pub fn enabled(&self) -> bool {
        !self.host.is_empty() && !self.from_addr.is_empty() && !self.to_addrs.is_empty()
    }
}

const MAX_THROTTLE_ENTRIES: usize = 1024;

pub struct Notifier {
    pub settings: SmtpSettings,
    pub throttle_secs: f64,
    pub settings_store: Option<Arc<SettingsStore>>,
    last_sent: Mutex<HashMap<(String, String), f64>>,
}

impl Notifier {
    pub fn new(
        settings: SmtpSettings,
        throttle_secs: f64,
        settings_store: Option<Arc<SettingsStore>>,
    ) -> Self {
        Self {
            settings,
            throttle_secs,
            settings_store,
            last_sent: Mutex::new(HashMap::new()),
        }
    }

    fn notif_cfg(&self) -> Value {
        self.settings_store
            .as_ref()
            .map(|s| s.notifications_snapshot())
            .unwrap_or_else(|| json!({}))
    }

    fn webhook_channels_enabled(&self) -> bool {
        let cfg = self.notif_cfg();
        let non_empty = |k: &str| {
            cfg.get(k)
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
        };
        non_empty("discord_url")
            || (non_empty("ntfy_url") && non_empty("ntfy_topic"))
            || non_empty("webhook_url")
    }

    pub fn enabled(&self) -> bool {
        self.settings.enabled() || self.webhook_channels_enabled()
    }

    pub fn event_enabled(&self, event_type: &str) -> bool {
        let cfg = self.notif_cfg();
        if let Some(b) = cfg
            .get("events")
            .and_then(|e| e.get(event_type))
            .and_then(|v| v.as_bool())
        {
            return b;
        }
        match event_type {
            "blocked" => true,
            "upgraded" => false,
            _ => true,
        }
    }

    fn prune_and_insert_locked(
        map: &mut HashMap<(String, String), f64>,
        key: (String, String),
        now: f64,
        throttle_secs: f64,
    ) {
        let cutoff = now - throttle_secs.max(0.0);
        map.retain(|_, &mut ts| ts > cutoff);
        if !map.contains_key(&key) && map.len() >= MAX_THROTTLE_ENTRIES {
            if let Some(oldest_key) = map
                .iter()
                .min_by(|(_, a), (_, b)| a.total_cmp(b))
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(key, now);
    }

    fn allow(&self, kind: &str, subject: &str) -> bool {
        let now = now_secs();
        let mut map = self.last_sent.lock().unwrap();
        let key = (kind.to_string(), subject.to_string());
        if let Some(&prev) = map.get(&key) {
            if now - prev < self.throttle_secs {
                return false;
            }
        }
        Self::prune_and_insert_locked(&mut map, key, now, self.throttle_secs);
        true
    }

    async fn send_smtp(s: &SmtpSettings, subject: &str, body: &str) -> Result<(), String> {
        let from_mb: Mailbox = s
            .from_addr
            .parse()
            .map_err(|_| "InvalidFromAddress".to_string())?;
        let mut builder = Message::builder().from(from_mb).subject(subject);
        for to in &s.to_addrs {
            let to_mb: Mailbox = to.parse().map_err(|_| "InvalidToAddress".to_string())?;
            builder = builder.to(to_mb);
        }
        let email = builder
            .body(body.to_string())
            .map_err(|_| "EmailBuildError".to_string())?;

        let mut transport_builder = if s.use_tls {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&s.host)
                .map_err(|_| "SmtpRelayError".to_string())?
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&s.host)
        }
        .port(if s.port == 0 { 587 } else { s.port })
        .timeout(Some(Duration::from_secs(15)));

        if !s.username.is_empty() {
            transport_builder = transport_builder
                .credentials(Credentials::new(s.username.clone(), s.password.clone()));
        }
        let mailer = transport_builder.build();
        mailer
            .send(email)
            .await
            .map_err(|_| "SmtpSendError".to_string())?;
        Ok(())
    }

    async fn send_discord(url: &str, subject: &str, body: &str) -> Result<(), String> {
        let clean_url = validate_app_url(url).map_err(|_| "InvalidWebhookUrl".to_string())?;
        let client = build_outbound_http_client(&clean_url, 10.0)
            .await
            .map_err(|_| "InvalidWebhookUrl".to_string())?;
        let content: String = format!("**{subject}**\n{body}")
            .chars()
            .take(1900)
            .collect();
        let r = client
            .post(&clean_url)
            .json(&json!({ "content": content }))
            .send()
            .await
            .map_err(|_| "HTTPError".to_string())?;
        if !r.status().is_success() {
            return Err("HTTPStatusError".to_string());
        }
        Ok(())
    }

    async fn send_ntfy(
        url: &str,
        topic: &str,
        token: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), String> {
        let clean_url = validate_app_url(url).map_err(|_| "InvalidNtfyUrl".to_string())?;
        let clean_topic = validate_ntfy_topic(topic)?;
        let client = build_outbound_http_client(&clean_url, 10.0)
            .await
            .map_err(|_| "InvalidNtfyUrl".to_string())?;
        let target = format!("{clean_url}/{clean_topic}");
        let title: String = subject.chars().take(120).collect();
        let mut req = client
            .post(&target)
            .header("Title", title)
            .body(body.as_bytes().to_vec());
        if !token.is_empty() {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        let r = req.send().await.map_err(|_| "HTTPError".to_string())?;
        if !r.status().is_success() {
            return Err("HTTPStatusError".to_string());
        }
        Ok(())
    }

    async fn send_webhook(url: &str, kind: &str, subject: &str, body: &str) -> Result<(), String> {
        let clean_url = validate_app_url(url).map_err(|_| "InvalidWebhookUrl".to_string())?;
        let client = build_outbound_http_client(&clean_url, 10.0)
            .await
            .map_err(|_| "InvalidWebhookUrl".to_string())?;
        let r = client
            .post(&clean_url)
            .json(&json!({
                "event": kind,
                "subject": subject,
                "body": body,
                "ts": now_secs(),
            }))
            .send()
            .await
            .map_err(|_| "HTTPError".to_string())?;
        if !r.status().is_success() {
            return Err("HTTPStatusError".to_string());
        }
        Ok(())
    }

    pub fn notify(self: &Arc<Self>, kind: &str, subject: &str, body: &str, force: bool) -> bool {
        if !self.enabled() {
            return false;
        }
        if !force && !self.allow(kind, subject) {
            return false;
        }
        if force {
            let now = now_secs();
            let mut map = self.last_sent.lock().unwrap();
            Self::prune_and_insert_locked(
                &mut map,
                (kind.to_string(), subject.to_string()),
                now,
                self.throttle_secs,
            );
        }
        let me = Arc::clone(self);
        let kind_s = kind.to_string();
        let subj_s = subject.to_string();
        let body_s = body.to_string();
        tokio::spawn(async move {
            if me.settings.enabled() {
                let _ = Self::send_smtp(&me.settings, &subj_s, &body_s).await;
            }
            let cfg = me.notif_cfg();
            if let Some(url) = cfg
                .get("discord_url")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                let _ = Self::send_discord(url, &subj_s, &body_s).await;
            }
            if let (Some(url), Some(topic)) = (
                cfg.get("ntfy_url")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty()),
                cfg.get("ntfy_topic")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty()),
            ) {
                let tok = cfg.get("ntfy_token").and_then(|v| v.as_str()).unwrap_or("");
                let _ = Self::send_ntfy(url, topic, tok, &subj_s, &body_s).await;
            }
            if let Some(url) = cfg
                .get("webhook_url")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                let _ = Self::send_webhook(url, &kind_s, &subj_s, &body_s).await;
            }
        });
        true
    }

    pub fn notify_event(
        self: &Arc<Self>,
        event_type: &str,
        kind: &str,
        subject: &str,
        body: &str,
        force: bool,
    ) -> bool {
        if !self.event_enabled(event_type) {
            return false;
        }
        self.notify(kind, subject, body, force)
    }

    pub async fn send_test(&self, channel: Option<&str>) -> (bool, String) {
        let ch = channel.unwrap_or("smtp").to_lowercase();
        let subject = "[Relayarr] test notification";
        let body = format!("Relayarr {ch} notification test. Alerts will use this channel.");
        let cfg = self.notif_cfg();
        match ch.as_str() {
            "smtp" => {
                if !self.settings.enabled() {
                    return (false, "smtp-not-configured".to_string());
                }
                match Self::send_smtp(&self.settings, subject, &body).await {
                    Ok(()) => (true, String::new()),
                    Err(e) => (false, e),
                }
            }
            "discord" => {
                let Some(url) = cfg
                    .get("discord_url")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                else {
                    return (false, "discord-not-configured".to_string());
                };
                match Self::send_discord(url, subject, &body).await {
                    Ok(()) => (true, String::new()),
                    Err(e) => (false, e),
                }
            }
            "ntfy" => {
                let (Some(url), Some(topic)) = (
                    cfg.get("ntfy_url")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty()),
                    cfg.get("ntfy_topic")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty()),
                ) else {
                    return (false, "ntfy-not-configured".to_string());
                };
                let tok = cfg.get("ntfy_token").and_then(|v| v.as_str()).unwrap_or("");
                match Self::send_ntfy(url, topic, tok, subject, &body).await {
                    Ok(()) => (true, String::new()),
                    Err(e) => (false, e),
                }
            }
            "webhook" => {
                let Some(url) = cfg
                    .get("webhook_url")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                else {
                    return (false, "webhook-not-configured".to_string());
                };
                match Self::send_webhook(url, "test", subject, &body).await {
                    Ok(()) => (true, String::new()),
                    Err(e) => (false, e),
                }
            }
            _ => (false, "unknown-channel".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_ntfy_topic_rejects_traversal_and_delimiters() {
        assert_eq!(
            validate_ntfy_topic("relayarr-alerts").unwrap(),
            "relayarr-alerts"
        );
        assert_eq!(validate_ntfy_topic("ops_v1.2").unwrap(), "ops_v1.2");

        for bad in [
            "",
            "   ",
            ".",
            "..",
            "../admin",
            "topic/sub",
            "topic?priority=high",
            "topic#frag",
            "topic%2Fsub",
            "topic with space",
        ] {
            assert!(validate_ntfy_topic(bad).is_err(), "should reject {bad:?}");
        }
        let oversized = "a".repeat(129);
        assert!(validate_ntfy_topic(&oversized).is_err());
    }

    #[tokio::test]
    async fn notification_senders_reject_forbidden_urls_and_topics() {
        let meta_url = format!("{}://{}", "http", "169.254.169.254/latest");
        assert_eq!(
            Notifier::send_discord(&meta_url, "s", "b")
                .await
                .unwrap_err(),
            "InvalidWebhookUrl"
        );
        assert_eq!(
            Notifier::send_webhook(&meta_url, "blocked", "s", "b")
                .await
                .unwrap_err(),
            "InvalidWebhookUrl"
        );
        assert_eq!(
            Notifier::send_ntfy(&meta_url, "alerts", "", "s", "b")
                .await
                .unwrap_err(),
            "InvalidNtfyUrl"
        );

        let ok_ntfy = format!("{}://{}", "https", "ntfy.example.test");
        assert_eq!(
            Notifier::send_ntfy(&ok_ntfy, "../secret", "", "s", "b")
                .await
                .unwrap_err(),
            "InvalidNtfyTopic"
        );
    }

    #[test]
    fn throttle_map_prunes_expired_and_enforces_cap() {
        let mut map = HashMap::new();
        // Insert an expired entry and an active entry.
        map.insert(("blocked".into(), "old".into()), 100.0);
        map.insert(("blocked".into(), "fresh".into()), 195.0);

        Notifier::prune_and_insert_locked(&mut map, ("blocked".into(), "new".into()), 200.0, 60.0);
        assert!(!map.contains_key(&("blocked".into(), "old".into())));
        assert!(map.contains_key(&("blocked".into(), "fresh".into())));
        assert!(map.contains_key(&("blocked".into(), "new".into())));

        // Fill beyond MAX_THROTTLE_ENTRIES within the active window and verify the cap holds.
        let mut big = HashMap::new();
        for i in 0..(MAX_THROTTLE_ENTRIES + 50) {
            Notifier::prune_and_insert_locked(
                &mut big,
                ("blocked".into(), format!("subj-{i}")),
                1000.0 + (i as f64) * 0.001,
                3600.0,
            );
        }
        assert_eq!(big.len(), MAX_THROTTLE_ENTRIES);
        assert!(!big.contains_key(&("blocked".into(), "subj-0".into())));
        assert!(big.contains_key(&(
            "blocked".into(),
            format!("subj-{}", MAX_THROTTLE_ENTRIES + 49)
        )));
    }
}
