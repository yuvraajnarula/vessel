use clap::Parser;

#[derive(Parser)]
#[command(name = "vessel-shim", about = "Per-container Vessel supervisor")]
struct Cli {
    /// Container ID to supervise. The run request is read from the data root.
    #[arg(long)]
    id: String,
}

fn main() {
    let cli = Cli::parse();
    if let Err(error) = vessel_shim::run(cli.id) {
        eprintln!("vessel-shim: {error:#}");
        std::process::exit(125);
    }
}
