//! Shared `--filter` parsing. Only label filters exist today.

use anyhow::{bail, Result};

use vessel_core::labels;

/// Returns the single `label=KEY[=VALUE]` filter, validating its syntax.
pub fn label(filters: &[String]) -> Result<Option<String>> {
    let mut found = None;
    for filter in filters {
        let Some(value) = filter.strip_prefix("label=") else {
            bail!("unsupported filter {filter:?}; only label=KEY[=VALUE] is supported");
        };
        labels::parse(value)?;
        if found.is_some() {
            bail!("only one label filter is supported");
        }
        found = Some(value.to_string());
    }
    Ok(found)
}
