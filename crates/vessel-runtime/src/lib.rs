//! Synchronous container runtime primitives.
//!
//! This crate never uses tokio and never spawns threads. `child` runs only
//! after `fork()` and therefore avoids `?`, `panic!`, `unwrap` and `expect`.

pub mod cgroup;
pub mod child;
pub mod exec;
pub mod hooks;
pub mod launcher;
pub mod mounts;
pub mod network;
pub mod portproxy;
pub mod process;
pub mod rootfs;
pub mod rootless_net;
pub mod seccomp;
pub mod security;
pub mod spec;

pub use launcher::{spawn, ChildHandle, Exit};
pub use spec::ContainerSpec;
