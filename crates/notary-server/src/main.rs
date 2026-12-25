use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use notary_server::api::build_app;
use notary_server::config::{ServerConfig, env_opt};
use notary_server::{backup, init_state, rebuild, rotate_notary_key};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "notary-server [COMMAND]

Commands:
  serve       Run the server (default)
  rebuild     Recreate the database tables from the log; stop the server first
  backup DIR [--without-key]
              Copy the log, the signing key, evidence and what only the database has to DIR,
              next to a running server. An earlier copy in DIR is brought up to date
  restore DIR Set up an empty log directory and an empty database from such a copy
  verify-log [DIR]
              Check every entry of the log and the checkpoints signed over it, or those in a copy
  rotate-key  Continue with a new signing key; stop the server first. Old public keys stay
              published, so receipts signed with them still verify

The configuration comes from NOTARY_* environment variables (see README.md).";

/// How long open connections may take to finish after a stop signal.
const DRAIN: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let log = tracing_subscriber::fmt().with_env_filter(filter);
    match env_opt("NOTARY_LOG_FORMAT").as_deref() {
        // One object per line, for a program that collects logs.
        Some("json") => log.json().flatten_event(true).init(),
        None | Some("text") => log.init(),
        Some(_) => {
            eprintln!("NOTARY_LOG_FORMAT: expected text or json");
            return ExitCode::FAILURE;
        }
    }
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error, "notary-server failed");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map_or("serve", String::as_str);
    match command {
        "serve" => serve(ServerConfig::from_env()?).await,
        "rebuild" => {
            let (size, root) = rebuild(&ServerConfig::from_env()?)
                .await
                .map_err(|e| e.message)?;
            println!("rebuilt from {size} log entries, root {root}");
            Ok(())
        }
        "backup" => {
            let (dir, with_key) = match &args[1..] {
                [dir] => (dir, true),
                [dir, flag] if flag == "--without-key" => (dir, false),
                _ => return Err("usage: notary-server backup DIR [--without-key]".into()),
            };
            let s = backup::backup(&ServerConfig::from_env()?, Path::new(dir), with_key)
                .await
                .map_err(|e| e.message)?;
            println!(
                "copied {} log entries and {} evidence files, root {}",
                s.tree_size, s.evidence_files, s.root_hash
            );
            Ok(())
        }
        "restore" => {
            let [dir] = &args[1..] else {
                return Err("usage: notary-server restore DIR".into());
            };
            let s = backup::restore(&ServerConfig::from_env()?, Path::new(dir))
                .await
                .map_err(|e| e.message)?;
            println!(
                "restored {} log entries and {} evidence files, root {}",
                s.tree_size, s.evidence_files, s.root_hash
            );
            Ok(())
        }
        "verify-log" => {
            let (s, audit) = match &args[1..] {
                [] => backup::verify_log(&ServerConfig::from_env()?).await,
                [dir] => backup::verify_backup(Path::new(dir)),
                _ => return Err("usage: notary-server verify-log [DIR]".into()),
            }
            .map_err(|e| e.message)?;
            for problem in &audit.listed {
                println!("{problem}");
            }
            println!("{} log entries, root {}", s.tree_size, s.root_hash);
            match audit.problems {
                0 => Ok(()),
                n => Err(format!("{n} problems")),
            }
        }
        "rotate-key" => {
            let key = rotate_notary_key(&ServerConfig::from_env()?)
                .await
                .map_err(|e| e.message)?;
            println!("the notary now signs with {key}");
            Ok(())
        }
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(format!("unknown command '{other}'\n\n{USAGE}")),
    }
}

async fn serve(config: ServerConfig) -> Result<(), String> {
    let bind_addr = config.bind_addr.clone();
    let state = init_state(config).await.map_err(|e| e.message)?;
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| format!("cannot listen on {bind_addr}: {e}"))?;
    tracing::info!(%bind_addr, "notary-server listening");

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let app = build_app(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let mut server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
    });

    // Without its writer the server can only refuse; a restart recovers the log.
    let result = tokio::select! {
        () = stop_signal() => {
            tracing::info!("stopping");
            Ok(())
        }
        () = state.sequencer.stopped() => Err("the log writer stopped".to_string()),
        r = &mut server => return Err(format!("the HTTP server stopped: {r:?}")),
    };
    state.close_streams();
    let _ = stop.send(());
    if tokio::time::timeout(DRAIN, server).await.is_err() {
        tracing::warn!("some connections did not finish in time");
    }
    state.shutdown().await;
    result
}

async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
