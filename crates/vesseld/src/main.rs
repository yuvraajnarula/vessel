use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use tracing::Level;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "vesseld", about = "The Vessel container daemon")]
struct Cli {
    /// Override the API socket path.
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Exit after this many seconds without clients or active containers.
    /// `0` disables idle exit.
    #[arg(long = "idle-timeout")]
    idle_timeout: Option<u64>,

    /// Force rootless mode (per-user data root and socket).
    #[arg(long)]
    rootless: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let filter = EnvFilter::try_from_env("VESSEL_LOG")
        .unwrap_or_else(|_| EnvFilter::new(Level::INFO.to_string()));
    let json_logs = std::env::var("VESSEL_LOG_FORMAT").as_deref() == Ok("json")
        || std::env::var("VESSEL_LOG").as_deref() == Ok("json");
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr);
    if json_logs {
        builder.json().init();
    } else {
        builder.init();
    }

    let had_socket_flag = cli.socket.is_some();
    let mut config = vesseld::Config::from_env();
    if let Some(socket) = cli.socket {
        config.socket = socket;
    }
    if let Some(seconds) = cli.idle_timeout {
        config.idle_timeout = if seconds == 0 {
            None
        } else {
            Some(Duration::from_secs(seconds))
        };
    }
    if cli.rootless {
        config.rootless = true;
        // In rootless mode the default socket must be the per-user one unless
        // the caller overrode it explicitly.
        if !had_socket_flag && std::env::var_os("VESSEL_SOCKET").is_none() {
            config.socket = vessel_core::paths::daemon_socket_for(true);
        }
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("vesseld: cannot start tokio runtime: {error}");
            return ExitCode::from(125);
        }
    };
    match runtime.block_on(vesseld::run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vesseld: {error:#}");
            ExitCode::from(125)
        }
    }
}
