use std::process::ExitCode;

/// Docker Engine API compatibility gateway binary.
fn main() -> ExitCode {
    vessel_compat::cli_main()
}
