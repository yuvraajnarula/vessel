use clap::Parser;

#[derive(Parser)]
#[command(name = "vessel-shim", about = "Per-container Vessel supervisor")]
struct Cli {
    /// Container ID to supervise. The run request is read from the data root.
    #[arg(long)]
    id: String,
    /// Run in rootless mode using the per-user data root.
    #[arg(long)]
    rootless: bool,
}

fn main() {
    let cli = Cli::parse();
    if let Err(error) = vessel_shim::run(cli.id, cli.rootless) {
        eprintln!("vessel-shim: {error:#}");
        std::process::exit(125);
    }
}
