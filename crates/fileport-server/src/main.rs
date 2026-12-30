use std::io::{BufRead, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use fileport_server::config::{Config, LogFormat};
use fileport_server::security::crypto::hash_password;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
fileport - share files and folders through links

USAGE:
    fileport [--config <FILE>] [--check]
    fileport hash-password

COMMANDS:
    hash-password     Print the hash of a password, for a user under
                      auth.local.users. Asks for the password on a terminal,
                      otherwise reads it as one line from standard input.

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
    FILEPORT_LOCAL_USERS         password hashes for auth.local.users, one
                                 \"username:hash\" per line
    FILEPORT_LOG                 log filter, e.g. \"info\" or \"fileport_server=debug\"
";

struct Args {
    config: PathBuf,
    check: bool,
    hash_password: bool,
}

/// Passwords of administrators guard an interface that may be reachable
/// from the internet, with no second factor.
const MIN_PASSWORD_CHARS: usize = 12;

/// `fileport hash-password`: prints what goes into `password_hash`.
fn print_password_hash() -> Result<()> {
    let stdin = std::io::stdin();
    let password = if stdin.is_terminal() {
        let password = read_hidden("Password: ")?;
        if read_hidden("Repeat: ")? != password {
            bail!("the passwords do not match");
        }
        password
    } else {
        let mut line = String::new();
        stdin.lock().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_owned()
    };
    if password.chars().count() < MIN_PASSWORD_CHARS {
        bail!("the password must have at least {MIN_PASSWORD_CHARS} characters");
    }
    println!("{}", hash_password(&password)?);
    Ok(())
}

/// Reads a line from the terminal without showing what is typed.
fn read_hidden(prompt: &str) -> Result<String> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let stdin = std::io::stdin();
    eprint!("{prompt}");
    let shown = tcgetattr(&stdin)?;
    let mut hidden = shown.clone();
    hidden.local_modes.remove(LocalModes::ECHO);
    tcsetattr(&stdin, OptionalActions::Flush, &hidden)?;
    let mut line = String::new();
    let read = stdin.lock().read_line(&mut line);
    tcsetattr(&stdin, OptionalActions::Flush, &shown)?;
    eprintln!();
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn parse_args() -> Result<Option<Args>> {
    let mut config = std::env::var_os("FILEPORT_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/fileport/config.toml"));
    let mut check = false;
    let mut hash_password = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                config = args.next().context("--config needs a file name")?.into();
            }
            "--check" => check = true,
            "hash-password" => hash_password = true,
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
    Ok(Some(Args {
        config,
        check,
        hash_password,
    }))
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
    if args.hash_password {
        return print_password_hash();
    }
    let config = Config::load(&args.config)?;
    if args.check {
        for warning in &config.warnings {
            eprintln!("warning: {warning}");
        }
        // Also instantiates the providers, so wrong mount paths are caught.
        fileport_server::state::provider_registry().build_mounts(&config.mount_specs())?;
        println!("configuration is valid");
        return Ok(());
    }
    init_logging(config.server.log_format);

    let metrics = fileport_server::ops::install_metrics()?;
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
