pub mod agent;
pub mod build;
pub mod commit;
pub mod cp;
pub mod daemon_cmds;
pub mod diff;
pub mod doctor;
pub mod exec;
pub mod filter;
pub mod guide;
pub mod image;
pub mod inspect;
pub mod login;
pub mod mcp;
pub mod meta;
pub mod network;
pub mod observe;
pub mod overview;
pub mod policy;
pub mod ps;
pub mod pull;
pub mod push;
pub mod remote;
pub mod rm;
pub mod rootfs;
pub mod run;
pub mod sandbox;
pub mod secret;
pub mod system;
pub mod trust;
pub mod volume;

/// Returns true when the current effective user is not root, meaning Vessel
/// should operate in rootless mode (per-user data root and daemon socket).
pub fn is_rootless() -> bool {
    !nix::unistd::Uid::effective().is_root()
}
