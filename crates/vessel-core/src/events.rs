//! Append-only NDJSON event log.
//!
//! Every container lifecycle transition is appended with a monotonic sequence
//! number so a client that was disconnected (or a daemon that slept) can replay
//! what it missed with `GET /v1/events?since=<seq>`.
//!
//! The log is a single file. Writers (shims and the daemon) serialise on a
//! `flock` and keep the next sequence number in a small side file, so sequence
//! numbers stay unique without a database (ADR 0007).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize};

use crate::error::VesselError;
use crate::paths;
use crate::time::now_unix;

/// One lifecycle event. `kind` is a stable string from the roadmap list
/// (`create start die oom restart stop kill destroy pull`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    pub seq: u64,
    /// Unix seconds.
    pub time: u64,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Extra machine-readable fields (exit_code, signal, attempt, ...).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct EventLog {
    path: PathBuf,
    seq_path: PathBuf,
    lock_path: PathBuf,
}

impl EventLog {
    pub fn open_default() -> Self {
        EventLog::at(paths::events_log_path())
    }

    /// Opens the event log for the selected data root.
    pub fn open_for(rootless: bool) -> Self {
        EventLog::at(paths::events_log_path_for(rootless))
    }

    pub fn at(path: PathBuf) -> Self {
        let directory = path.parent().map(PathBuf::from).unwrap_or_default();
        let seq_path = directory.join("seq");
        let lock_path = directory.join(".lock");
        EventLog {
            path,
            seq_path,
            lock_path,
        }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Appends one event and returns it with its assigned sequence number.
    pub fn append(
        &self,
        kind: &str,
        container: Option<&str>,
        name: Option<&str>,
        attributes: BTreeMap<String, String>,
    ) -> Result<Event, VesselError> {
        if let Some(directory) = self.path.parent() {
            fs::create_dir_all(directory).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot create event log directory {}: {error}",
                    directory.display()
                ))
            })?;
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&self.lock_path)
            .map_err(|error| VesselError::Filesystem(format!("cannot open event lock: {error}")))?;
        let _guard = Flock::lock(lock, FlockArg::LockExclusive).map_err(|(_, error)| {
            VesselError::Filesystem(format!("cannot lock event log: {error}"))
        })?;

        let seq = self.read_seq()?.saturating_add(1);
        let event = Event {
            seq,
            time: now_unix(),
            kind: kind.to_string(),
            container: container.map(str::to_string),
            name: name.map(str::to_string),
            attributes,
        };
        let line = serde_json::to_string(&event)
            .map_err(|error| VesselError::Internal(format!("cannot serialize event: {error}")))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(|error| VesselError::Filesystem(format!("cannot open event log: {error}")))?;
        file.write_all(line.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_data())
            .map_err(|error| {
                VesselError::Filesystem(format!("cannot append event log: {error}"))
            })?;
        self.write_seq(seq)?;
        Ok(event)
    }

    /// Returns events with a sequence number greater than `since`.
    pub fn since(&self, since: u64) -> Result<Vec<Event>, VesselError> {
        let events = self.read_all()?;
        Ok(events
            .into_iter()
            .filter(|event| event.seq > since)
            .collect())
    }

    pub fn read_all(&self) -> Result<Vec<Event>, VesselError> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(VesselError::Filesystem(format!(
                    "cannot read event log {}: {error}",
                    self.path.display()
                )))
            }
        };
        let mut events = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|error| {
                VesselError::Filesystem(format!("cannot read event log: {error}"))
            })?;
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<Event>(&line) {
                Ok(event) => events.push(event),
                Err(error) => {
                    tracing::warn!(%error, "skipping malformed event log line");
                }
            }
        }
        Ok(events)
    }

    fn read_seq(&self) -> Result<u64, VesselError> {
        match fs::read_to_string(&self.seq_path) {
            Ok(text) => Ok(text.trim().parse().unwrap_or(0)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // A log written before the sequence side file existed: derive
                // the value from the last parseable line.
                Ok(self.read_all()?.last().map(|event| event.seq).unwrap_or(0))
            }
            Err(error) => Err(VesselError::Filesystem(format!(
                "cannot read event sequence: {error}"
            ))),
        }
    }

    fn write_seq(&self, seq: u64) -> Result<(), VesselError> {
        let temporary = self.seq_path.with_extension("tmp");
        fs::write(&temporary, format!("{seq}\n")).map_err(|error| {
            VesselError::Filesystem(format!("cannot write event sequence: {error}"))
        })?;
        fs::rename(&temporary, &self.seq_path).map_err(|error| {
            VesselError::Filesystem(format!("cannot replace event sequence: {error}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn log() -> (EventLog, PathBuf) {
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "vessel-events-{}-{}-{unique}",
            std::process::id(),
            now_unix()
        ));
        let _ = fs::remove_dir_all(&directory);
        (EventLog::at(directory.join("events.ndjson")), directory)
    }

    #[test]
    fn sequence_numbers_monotonic_and_replayable() {
        let (log, directory) = log();
        let first = log
            .append("create", Some("abc"), Some("one"), BTreeMap::new())
            .unwrap();
        let mut attributes = BTreeMap::new();
        attributes.insert("exit_code".into(), "0".into());
        let second = log
            .append("die", Some("abc"), Some("one"), attributes)
            .unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(second.seq, 2);

        let replay = log.since(0).unwrap();
        assert_eq!(replay.len(), 2);
        assert_eq!(replay[1].seq, 2);
        assert!(log.since(1).unwrap().iter().all(|event| event.seq > 1));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn missing_log_is_empty() {
        let (log, directory) = log();
        assert!(log.since(0).unwrap().is_empty());
        let _ = fs::remove_dir_all(directory);
    }
}
