# knowledge docs
thiserror vs anyhow — This is a critical Rust distinction. thiserror is for libraries: it creates typed errors that callers can match on. anyhow is for binaries: it lets you attach context strings to any error and bubble them up with ?. We use both — VesselError for the engine internals, anyhow at the CLI boundary.
tracing vs println! — Real tools use structured logging. tracing gives you log levels, key-value fields (image = %image), and filtering via environment variables. The -v flag pattern is standard across professional CLIs.
Module system — mod cli; in main.rs tells Rust to look for src/cli.rs. pub mod run; in commands/mod.rs exposes src/commands/run.rs. Rust's module system is file-based and explicit — nothing is imported implicitly.
#[error(transparent)] — This thiserror attribute means "forward the inner error's message directly." So if an io::Error occurs, the user sees the OS error message, not a wrapper.
