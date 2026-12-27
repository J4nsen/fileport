use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use fileport_server::config::{Config, LogFormat};
use metrics_exporter_prometheus::PrometheusBuilder;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
fileport - share files and folders through links

USAGE:
    fileport [--config <FILE>] [--check]

OPTIONS:
    --config <FILE>   Configuration file [env: FILEPORT_CONFIG]
                      [default: /etc/fileport/config.toml]
    --check           Validate the configuration and exit
    --version         Print the version
    --help            Print this help

ENVIRONMENT:
    FILEPORT_SECRET_KEY          overrides server.secret_key
    FILEPORT_DATABASE_URL        overrides database.url
    FILEPORT_OIDC_CLIENT_SECRET  overrides oidc.client_secret
    FILEPORT_LOG                 log filter, e.g. \"info\" or \"fileport_server=debug\"
";

struct Args {
    config: PathBuf,
    check: bool,
}

fn parse_args() -> Result<Option<Args>> {
    let mut config = std::env::var_os("FILEPORT_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/fileport/config.toml"));
    let mut check = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                config = args.next().context("--config needs a file name")?.into();
            }
            "--check" => check = true,
            "--version" | "-V" => {
                println!("fileport {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--help" | "-h" => {
                print!("{USAGE}");
                return Ok(None);
            }
            other => anyhow::bail!("unknown argument {other:?}\n\n{USAGE}"),
        }
    }
    Ok(Some(Args { config, check }))
}

fn init_logging(format: LogFormat) {
    let filter = std::env::var("FILEPORT_LOG")
        .ok()
        .and_then(|v| EnvFilter::try_new(v).ok())
        .unwrap_or_else(|| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match format {
        LogFormat::Json => builder.json().init(),
        LogFormat::Text => builder.init(),
    }
}

async fn shutdown_signal(token: CancellationToken) {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate()).expect("signal handler");
    let mut interrupt = signal(SignalKind::interrupt()).expect("signal handler");
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    tracing::info!("shutting down");
    token.cancel();
}

async fn real_main() -> Result<()> {
    let Some(args) = parse_args()? else {
        return Ok(());
    };
    let config = Config::load(&args.config)?;
    if args.check {
        // Also instantiates the providers, so wrong mount paths are caught.
        fileport_server::state::provider_registry().build_mounts(&config.mount_specs())?;
        println!("configuration is valid");
        return Ok(());
    }
    init_logging(config.server.log_format);

    let recorder = PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    metrics::set_global_recorder(recorder).ok();
    {
        // Histograms need periodic upkeep to bound their memory.
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                metrics.run_upkeep();
            }
        });
    }

    let shutdown = CancellationToken::new();
    tokio::spawn(shutdown_signal(shutdown.clone()));
    fileport_server::run(config, Some(metrics), shutdown).await
}

#[tokio::main]
async fn main() -> ExitCode {
    match real_main().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
