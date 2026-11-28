use sec_tunnel::config::CompiledConfig;
use sec_tunnel::proxy::run_server;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::{error, info};

struct CliArgs {
    config_path: PathBuf,
    check_only: bool,
}

fn parse_args() -> Result<Option<CliArgs>, String> {
    let mut config_path = PathBuf::from("config.toml");
    let mut check_only = false;
    let mut args = env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing path after -c/--config".to_string())?;
                config_path = PathBuf::from(val);
            }
            "--check" => {
                check_only = true;
            }
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("sec-tunnel {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            other => {
                return Err(format!("unknown argument '{other}' (try --help)"));
            }
        }
    }

    Ok(Some(CliArgs {
        config_path,
        check_only,
    }))
}

fn print_usage() {
    println!(
        "sec-tunnel {}

USAGE:
    sec-tunnel [OPTIONS]

OPTIONS:
    -c, --config <FILE>    Path to TOML config file [default: config.toml]
        --check            Verify config & compile ruleset, then exit
    -h, --help             Print help
    -V, --version          Print version",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let cfg = match CompiledConfig::from_file(&cli.config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            return ExitCode::FAILURE;
        }
    };

    if cli.check_only {
        println!(
            "config '{}' OK ({} input rules, {} output rules)",
            cli.config_path.display(),
            cfg.input.rules.len(),
            cfg.output.rules.len()
        );
        return ExitCode::SUCCESS;
    }

    tracing_subscriber::fmt()
        .with_max_level(cfg.log_level)
        .with_target(false)
        .compact()
        .init();

    info!(
        config = %cli.config_path.display(),
        input_rules = cfg.input.rules.len(),
        output_rules = cfg.output.rules.len(),
        require_auth = cfg.auth.require_auth,
        "compiled configuration and ruleset"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    if let Err(e) = run_server(Arc::new(cfg), shutdown_rx).await {
        error!(error = %e, "server terminated with error");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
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
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
