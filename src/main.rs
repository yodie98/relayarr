#![allow(dead_code, clippy::collapsible_if, clippy::collapsible_match)]

mod actions;
mod admin;
mod api_keys;
mod audit;
mod auth;
#[cfg(feature = "dev-mode")]
mod dev_mode;
mod journal;
mod mcp;
mod metadata;
mod notify;
mod policy;
mod radarr;
mod rules;
mod runtime;
mod seerr_admin;
mod settings_store;
mod sonarr;
mod tautulli;
#[cfg(test)]
mod tests;
mod util;
mod version;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

fn parse_ip(host: &str, label: &str) -> Result<IpAddr, String> {
    if host == "localhost" {
        Ok(IpAddr::from([127, 0, 0, 1]))
    } else {
        host.parse::<IpAddr>()
            .map_err(|_| format!("Invalid {label}"))
    }
}

fn parse_port(raw: &str, label: &str) -> Result<u16, String> {
    if raw.is_empty()
        || raw.len() > 5
        || raw.starts_with('0')
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("Invalid {label}"));
    }
    raw.parse::<u16>()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| format!("Invalid {label}"))
}

pub(crate) struct ListenPlan {
    data: SocketAddr,
    /// Set only when the admin listener is a different socket from the data plane.
    admin: Option<SocketAddr>,
}

fn parse_listeners(env: &HashMap<String, String>) -> Result<ListenPlan, String> {
    let host = env
        .get("RELAY_BIND")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1");
    let port = parse_port(
        env.get("RELAY_PORT")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("8791"),
        "RELAY_PORT",
    )?;
    let data = SocketAddr::new(parse_ip(host, "RELAY_BIND")?, port);
    let admin = match env
        .get("RELAY_ADMIN_PORT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let admin_port = parse_port(raw, "RELAY_ADMIN_PORT")?;
            if admin_port == port {
                None
            } else {
                let admin_host = env
                    .get("RELAY_ADMIN_BIND")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(host);
                Some(SocketAddr::new(
                    parse_ip(admin_host, "RELAY_ADMIN_BIND")?,
                    admin_port,
                ))
            }
        }
        None => None,
    };
    Ok(ListenPlan { data, admin })
}

async fn watch_shutdown(mut rx: tokio::sync::watch::Receiver<bool>) {
    if !*rx.borrow() {
        let _ = rx.changed().await;
    }
}

fn run_healthcheck() -> ExitCode {
    let port = std::env::var("RELAY_PORT").unwrap_or_else(|_| "8791".to_string());
    run_tcp_check(&format!("127.0.0.1:{port}"))
}

fn run_tcp_check(addr: &str) -> ExitCode {
    let Ok(sock) = addr.parse::<SocketAddr>() else {
        return ExitCode::FAILURE;
    };
    match TcpStream::connect_timeout(&sock, Duration::from_secs(2)) {
        Ok(_) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.first().map(String::as_str) == Some("--version") {
        println!(
            "relayarr {} ({})",
            version::VERSION,
            version::get_revision()
        );
        return ExitCode::SUCCESS;
    }
    if args.first().map(String::as_str) == Some("--hash-password") {
        use std::io::Read;
        let mut pw = String::new();
        if std::io::stdin().read_to_string(&mut pw).is_err() {
            eprintln!("Failed to read password from stdin");
            return ExitCode::from(2);
        }
        let trimmed = pw.trim_end_matches(['\r', '\n']);
        if trimmed.len() < 8 {
            eprintln!("Password must be at least 8 characters");
            return ExitCode::from(2);
        }
        println!("{}", auth::hash_password(trimmed));
        return ExitCode::SUCCESS;
    }
    if args.first().map(String::as_str) == Some("--healthcheck") {
        return run_healthcheck();
    }
    if args.first().map(String::as_str) == Some("--tcp-check") {
        let addr = args.get(1).map(String::as_str).unwrap_or("127.0.0.1:8788");
        return run_tcp_check(addr);
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .init();

    if args.first().map(String::as_str) == Some("mcp") {
        return match mcp::run_mcp().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        };
    }

    if args.first().map(String::as_str) == Some("dev") {
        #[cfg(feature = "dev-mode")]
        return match dev_mode::run_dev(&args[1..]).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        };
        #[cfg(not(feature = "dev-mode"))]
        {
            eprintln!(
                "dev mode is not enabled in this build (rebuild with `cargo run --features dev-mode -- dev`)"
            );
            return ExitCode::from(2);
        }
    }

    let check_only = match args.as_slice() {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => {
            eprintln!(
                "Usage: relayarr [--check | --healthcheck | --tcp-check <addr> | --version | mcp | dev [--reset]]"
            );
            return ExitCode::from(2);
        }
    };

    let env: HashMap<String, String> = std::env::vars().collect();
    let listen = match parse_listeners(&env) {
        Ok(plan) => plan,
        Err(e) => {
            eprintln!("Combined gateway configuration invalid: {e}");
            return ExitCode::from(2);
        }
    };

    if check_only {
        match runtime::load_gateway_runtime(&env, None, None) {
            Ok(_) => {
                println!("{}", json!({ "status": "configured" }));
                return ExitCode::SUCCESS;
            }
            Err(_) => {
                eprintln!("Combined gateway configuration invalid.");
                return ExitCode::from(2);
            }
        }
    }

    let state = match runtime::GatewayState::new(env) {
        Ok(s) => Arc::new(s),
        Err(_) => {
            eprintln!("Gateway startup refused; invalid configuration or state.");
            return ExitCode::from(2);
        }
    };

    let data_listener = match tokio::net::TcpListener::bind(listen.data).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "Gateway startup refused; unable to bind data plane {}: {e}",
                listen.data
            );
            return ExitCode::from(2);
        }
    };
    let admin_listener = if let Some(admin_addr) = listen.admin {
        match tokio::net::TcpListener::bind(admin_addr).await {
            Ok(l) => Some(l),
            Err(e) => {
                eprintln!("Gateway startup refused; unable to bind admin plane {admin_addr}: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    let startup_setup_token = state.current().runtime.startup_setup_token.clone();

    for line in format_startup_summary(&state.current().runtime, &listen) {
        tracing::info!("{line}");
    }
    if let Some(ref token) = startup_setup_token {
        tracing::info!("First-run setup is open. Relayarr setup token: {token}");
    }

    if let Some(admin_listener) = admin_listener {
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            shutdown_signal().await;
            let _ = tx.send(true);
        });
        let data_router = admin::build_data_router(Arc::clone(&state));
        let admin_router = admin::build_admin_router(state);
        let data_serve = axum::serve(
            data_listener,
            data_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(watch_shutdown(rx.clone()));
        let admin_serve = axum::serve(
            admin_listener,
            admin_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(watch_shutdown(rx));
        if let Err(e) = tokio::try_join!(data_serve, admin_serve) {
            eprintln!("Server error: {e}");
            return ExitCode::FAILURE;
        }
    } else {
        let router = admin::build_router(state);
        if let Err(e) = axum::serve(
            data_listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await
        {
            eprintln!("Server error: {e}");
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}

pub(crate) fn sanitize_backend_url(raw: &str) -> String {
    match url::Url::parse(raw.trim()) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("");
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            let path = u.path();
            format!("{}://{host}{port}{path}", u.scheme())
        }
        Err(_) => "<invalid url>".to_string(),
    }
}

pub(crate) fn format_startup_summary(
    rt: &runtime::GatewayRuntime,
    listen: &ListenPlan,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(admin_addr) = listen.admin {
        lines.push(format!(
            "Relayarr {} ({}) data plane on {}, admin plane on {admin_addr}",
            version::VERSION,
            version::get_revision(),
            listen.data
        ));
    } else {
        lines.push(format!(
            "Relayarr {} ({}) listening on {}",
            version::VERSION,
            version::get_revision(),
            listen.data
        ));
    }
    lines.push(format!("state_dir: {}", rt.state_dir.display()));

    let fmt_svc = |name: &str, url: Option<&str>| match url.map(str::trim).filter(|s| !s.is_empty())
    {
        Some(u) => format!("{name}: configured ({})", sanitize_backend_url(u)),
        None => format!("{name}: not configured"),
    };
    lines.push(fmt_svc(
        "radarr",
        rt.radarr.as_ref().map(|c| c.upstream_url.as_str()),
    ));
    lines.push(fmt_svc(
        "sonarr",
        rt.sonarr.as_ref().map(|c| c.upstream_url.as_str()),
    ));
    lines.push(fmt_svc(
        "tautulli",
        rt.tautulli.as_ref().map(|c| c.upstream_url.as_str()),
    ));
    let snap = rt.settings_store.snapshot();
    let seerr_url = snap["seerr"]["url"].as_str().unwrap_or("");
    lines.push(fmt_svc("seerr", Some(seerr_url)));

    let enabled_rules = rt
        .rules_store
        .all()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true))
        .count();
    lines.push(format!("rules: {enabled_rules} enabled"));

    let mcp_on = snap["mcp"]["enabled"].as_bool().unwrap_or(false);
    lines.push(format!("mcp: {}", if mcp_on { "on" } else { "off" }));

    let trust_proxy = matches!(
        rt.env
            .get("RELAYARR_TRUST_PROXY")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("1" | "true" | "yes" | "on")
    );
    lines.push(format!(
        "RELAYARR_TRUST_PROXY: {}",
        if trust_proxy { "on" } else { "off" }
    ));
    lines
}
