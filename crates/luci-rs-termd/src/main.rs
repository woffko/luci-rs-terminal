//! Entrypoint for the `luci-rs-termd` daemon binary.

#![forbid(unsafe_code)]

use luci_rs_termd::audit::AuditLogger;
use luci_rs_termd::backend::{
    BackendRegistry, CloudHypervisorVmBackend, JailedDiagnosticsBackend, RootMaintenanceBackend,
};
use luci_rs_termd::config::DaemonConfig;
use luci_rs_termd::session::SessionManager;
use luci_rs_termd::standalone::{
    build_standalone_router, load_tls_config, serve_standalone_tls, serve_standalone_unix,
    OpenWrtUbusAuthenticator, StandaloneState,
};
use luci_rs_termd::unix_server::{bind_unix_socket, serve_unix_listener, UnixServerState};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use termd_proto::ticket::{TicketKey, TicketVerifier};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{error, info};

#[derive(Debug, Default)]
struct CliArgs {
    uci_config: Option<PathBuf>,
    generate_key: Option<PathBuf>,
    extra_peer_uids: Vec<u32>,
    extra_peer_gids: Vec<u32>,
    check_config: bool,
    show_help: bool,
    show_version: bool,
}

fn parse_cli() -> Result<CliArgs, String> {
    let mut out = CliArgs::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--uci-config" | "-c" => {
                let path = args
                    .next()
                    .ok_or_else(|| "missing path after --uci-config".to_owned())?;
                out.uci_config = Some(PathBuf::from(path));
            }
            "--generate-key" => {
                let path = args
                    .next()
                    .ok_or_else(|| "missing path after --generate-key".to_owned())?;
                out.generate_key = Some(PathBuf::from(path));
            }
            "--allow-peer-uid" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "missing UID after --allow-peer-uid".to_owned())?;
                let uid: u32 = raw
                    .parse()
                    .map_err(|_| format!("invalid UID '{raw}' for --allow-peer-uid"))?;
                out.extra_peer_uids.push(uid);
            }
            "--allow-peer-gid" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "missing GID after --allow-peer-gid".to_owned())?;
                let gid: u32 = raw
                    .parse()
                    .map_err(|_| format!("invalid GID '{raw}' for --allow-peer-gid"))?;
                out.extra_peer_gids.push(gid);
            }
            "--check-config" => out.check_config = true,
            "--help" | "-h" => out.show_help = true,
            "--version" | "-V" => out.show_version = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(out)
}

fn generate_ticket_key(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).map_err(|e| format!("entropy error: {e}"))?;
    let hex_key = hex::encode(raw);
    // Never readable for others, not even before the mode is set below.
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(hex_key.as_bytes()))
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    Ok(())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = match parse_cli() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            std::process::exit(2);
        }
    };

    if cli.show_help {
        println!(
            "luci-rs-termd {} — Hardened OpenWrt web terminal daemon\n\
             Usage:\n  \
             luci-rs-termd [--uci-config /etc/config/luci-rs-terminal] [--check-config]\n  \
             luci-rs-termd --generate-key /var/run/luci-rs-broker-keys/terminal-ticket.key",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }
    if cli.show_version {
        println!("luci-rs-termd {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if let Some(key_path) = cli.generate_key {
        if let Err(err) = generate_ticket_key(&key_path) {
            error!("{err}");
            std::process::exit(1);
        }
        info!(path = %key_path.display(), "generated 256-bit broker ticket key");
        return;
    }

    let mut config = match cli.uci_config {
        Some(path) => match DaemonConfig::load_uci_file(&path) {
            Ok(c) => c,
            Err(err) => {
                error!(path = %path.display(), "failed to load UCI config: {err}");
                std::process::exit(1);
            }
        },
        None => {
            let default_uci = PathBuf::from("/etc/config/luci-rs-terminal");
            if default_uci.exists() {
                match DaemonConfig::load_uci_file(&default_uci) {
                    Ok(c) => c,
                    Err(err) => {
                        error!("failed to load /etc/config/luci-rs-terminal: {err}");
                        std::process::exit(1);
                    }
                }
            } else {
                DaemonConfig::default()
            }
        }
    };

    for uid in cli.extra_peer_uids {
        if !config.allowed_peer_uids.contains(&uid) {
            config.allowed_peer_uids.push(uid);
        }
    }
    for gid in cli.extra_peer_gids {
        if !config.allowed_peer_gids.contains(&gid) {
            config.allowed_peer_gids.push(gid);
        }
    }

    if let Err(err) = config.validate() {
        error!("configuration validation failed: {err}");
        std::process::exit(1);
    }

    if cli.check_config {
        // A pair that cannot be loaded would end the daemon after its start.
        if let (true, Some(_), Some(cert), Some(key)) = (
            config.standalone.enabled,
            config.standalone.tls_listen,
            &config.standalone.tls_cert,
            &config.standalone.tls_key,
        ) {
            if let Err(err) = load_tls_config(cert, key) {
                error!("failed to load standalone TLS material: {err}");
                std::process::exit(1);
            }
        }
        info!("configuration OK");
        return;
    }

    if !config.enabled {
        info!("luci-rs-termd is disabled by configuration; exiting cleanly");
        return;
    }

    let ticket_key = match TicketKey::from_file(&config.ticket_key_path) {
        Ok(k) => k,
        Err(err) => {
            error!(
                path = %config.ticket_key_path.display(),
                "cannot load broker ticket key: {err}"
            );
            std::process::exit(1);
        }
    };

    let config = Arc::new(config);
    let verifier = Arc::new(Mutex::new(TicketVerifier::new(
        ticket_key,
        config.plugin_id.clone(),
    )));

    let mut registry = BackendRegistry::default();
    registry.register(Arc::new(JailedDiagnosticsBackend {
        jail: config.diagnostics.clone(),
        ephemeral_tmp_root: config.ephemeral_tmp_root.clone(),
    }));
    registry.register(Arc::new(RootMaintenanceBackend {
        shell: config.root_shell.clone(),
        args: config.root_shell_args.clone(),
    }));
    registry.register(Arc::new(CloudHypervisorVmBackend {
        config: config.vm.clone(),
    }));
    let backends = Arc::new(registry);

    let sessions = SessionManager::new(config.max_sessions, config.max_sessions_per_user);
    let audit = AuditLogger::new(config.audit_syslog);

    let unix_listener = match bind_unix_socket(&config.socket_path, config.socket_mode) {
        Ok(l) => l,
        Err(err) => {
            error!(path = %config.socket_path.display(), "failed to bind Unix socket: {err}");
            std::process::exit(1);
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();

    let unix_state = Arc::new(UnixServerState {
        config: Arc::clone(&config),
        verifier,
        backends: Arc::clone(&backends),
        sessions: sessions.clone(),
        audit: audit.clone(),
    });
    let unix_shutdown = shutdown_rx.clone();
    tasks.spawn(async move {
        serve_unix_listener(unix_listener, unix_state, unix_shutdown).await;
        Ok::<(), luci_rs_termd::DaemonError>(())
    });

    if config.standalone.enabled {
        let auth = Arc::new(OpenWrtUbusAuthenticator {
            ubus_bin: config.standalone.ubus_bin.clone(),
        });
        // The standalone mode signs and checks its own tickets. The broker's key
        // can change at any time, and nobody else needs to know this one.
        let mut raw = vec![0u8; 32];
        let own_key = getrandom::getrandom(&mut raw)
            .map_err(|e| e.to_string())
            .and_then(|()| TicketKey::from_bytes(raw).map_err(|e| e.to_string()));
        let own_key = match own_key {
            Ok(key) => key,
            Err(err) => {
                error!("cannot make the ticket key of the standalone mode: {err}");
                std::process::exit(1);
            }
        };
        let own_verifier = Arc::new(Mutex::new(TicketVerifier::new(
            own_key.clone(),
            config.plugin_id.clone(),
        )));
        let standalone_state = Arc::new(StandaloneState::new(
            Arc::clone(&config),
            auth,
            own_key,
            own_verifier,
            Arc::clone(&backends),
            sessions.clone(),
            audit.clone(),
        ));
        let router = build_standalone_router(standalone_state);

        if let Some(ref unix_path) = config.standalone.unix_socket {
            let path = unix_path.clone();
            let mode = config.socket_mode;
            let app = router.clone();
            let sd = shutdown_rx.clone();
            tasks.spawn(async move { serve_standalone_unix(&path, mode, app, sd).await });
        }

        if let Some(addr) = config.standalone.tls_listen {
            let (Some(ref cert), Some(ref key)) =
                (&config.standalone.tls_cert, &config.standalone.tls_key)
            else {
                error!("standalone.tls_listen configured without tls_cert/tls_key");
                std::process::exit(1);
            };
            let tls_cfg = match load_tls_config(cert, key) {
                Ok(c) => c,
                Err(err) => {
                    error!("failed to load standalone TLS material: {err}");
                    std::process::exit(1);
                }
            };
            let app = router;
            let sd = shutdown_rx.clone();
            tasks.spawn(async move { serve_standalone_tls(addr, tls_cfg, app, sd).await });
        }
    }

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    tokio::select! {
        _ = tokio::signal::ctrl_c() => { info!("received SIGINT, shutting down"); }
        _ = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => { info!("received SIGTERM, shutting down"); }
        res = tasks.join_next() => {
            if let Some(Ok(Err(err))) = res {
                error!("listener terminated with error: {err}");
            }
        }
    }

    let _ = shutdown_tx.send(true);
    sessions.shutdown_all();
    // The sessions still have to end their processes and say why they end.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while sessions.active_count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    tasks.abort_all();
}
