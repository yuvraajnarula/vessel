use std::process::ExitCode;

fn main() -> ExitCode {
    match vessel_mcp::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vessel-mcp: {error:#}");
            ExitCode::from(125)
        }
    }
}
