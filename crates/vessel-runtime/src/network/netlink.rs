//! Netlink-based network operations.
//!
//! Implements [`crate::network::NetlinkOps`] using raw netlink sockets
//! (AF_NETLINK / NETLINK_ROUTE) for link, address, and route operations.
//! NAT (masquerade / port rules) still uses nftables subprocesses because
//! netlink route sockets cannot manipulate the nftables ruleset, and
//! container-side interface configuration uses `nsenter` because moving a
//! veth into another netns from the host requires the target netns ID which
//! is not directly available from a PID.
//!
//! Behind the `netlink` feature flag. The bridge, address and loopback paths
//! are validated by `tests/netlink.rs` inside a private network namespace;
//! keep the command backend as the default until the full root network suite
//! runs against this backend.

#![allow(clippy::undocumented_unsafe_blocks)]
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use libc::{
    bind, c_uint, recv, send, sockaddr_nl, socket, AF_NETLINK, AF_UNSPEC, IFA_ADDRESS, IFA_LOCAL,
    IFLA_IFNAME, IFLA_INFO_DATA, IFLA_INFO_KIND, IFLA_LINKINFO, NETLINK_ROUTE, NLMSG_DONE,
    NLMSG_ERROR, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST, RTA_OIF,
    RTM_DELLINK, RTM_GETLINK, RTM_GETROUTE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE, SOCK_RAW,
};

use crate::network::{Allocation, NetworkState, VesselError};
use vessel_core::config::{PortMapping, PortProtocol};

const NLMSG_HDR_SIZE: usize = 16;
const RTA_HDR_SIZE: usize = 4;

fn rta_align(len: usize) -> usize {
    (len + 3) & !3
}

fn interface_index(name: &str) -> Result<i32, VesselError> {
    let name = CString::new(name).map_err(|_| {
        VesselError::Network(format!("interface name {name:?} contains a NUL byte"))
    })?;
    // `if_nametoindex` only reads the kernel's interface table.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(VesselError::Network(format!(
            "interface {} does not exist",
            name.to_string_lossy()
        )));
    }
    Ok(index as i32)
}

fn build_nlmsg_hdr(len: usize, msg_type: c_uint, flags: c_uint, seq: c_uint) -> [u8; 16] {
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    hdr[4..6].copy_from_slice(&(msg_type as u16).to_le_bytes());
    hdr[6..8].copy_from_slice(&(flags as u16).to_le_bytes());
    hdr[8..12].copy_from_slice(&seq.to_le_bytes());
    hdr
}

fn build_rtattr(rta_type: u16, payload: &[u8]) -> Vec<u8> {
    let rta_len = RTA_HDR_SIZE + payload.len();
    let padded = rta_align(rta_len);
    let mut buf = vec![0u8; padded];
    buf[0..2].copy_from_slice(&(rta_len as u16).to_le_bytes());
    buf[2..4].copy_from_slice(&rta_type.to_le_bytes());
    buf[RTA_HDR_SIZE..RTA_HDR_SIZE + payload.len()].copy_from_slice(payload);
    buf
}

fn build_ifinfomsg() -> Vec<u8> {
    build_ifinfomsg_with_flags(0, 0)
}

/// Builds an `ifinfomsg` with `IFF_UP` in both `ifi_flags` and `ifi_change`.
/// Setting only `IFLA_OPERSTATE` does not bring an interface up; the kernel
/// can reject an operstate change with `EINVAL`/`EPERM`.
fn build_ifinfomsg_up() -> Vec<u8> {
    build_ifinfomsg_with_flags(libc::IFF_UP as u32, libc::IFF_UP as u32)
}

fn build_ifinfomsg_with_flags(flags: u32, change: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16);
    buf.push(AF_UNSPEC as u8);
    buf.push(0);
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&change.to_le_bytes());
    buf
}

/// Extracts a negative errno from an `NLMSG_ERROR` message. An `NLMSG_ERROR`
/// with errno 0 is a positive acknowledgement, not a failure.
fn netlink_error(message: &[u8]) -> Option<std::io::Error> {
    if message.len() >= NLMSG_HDR_SIZE + 4 {
        let code = i32::from_le_bytes([
            message[NLMSG_HDR_SIZE],
            message[NLMSG_HDR_SIZE + 1],
            message[NLMSG_HDR_SIZE + 2],
            message[NLMSG_HDR_SIZE + 3],
        ]);
        if code < 0 {
            return Some(std::io::Error::from_raw_os_error(-code));
        }
    }
    None
}

fn build_ifaddrmsg(family: u8, prefixlen: u8, index: i32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8);
    buf.push(family);
    buf.push(prefixlen);
    buf.push(0);
    buf.push(0);
    buf.extend_from_slice(&index.to_le_bytes());
    buf
}

fn parse_rtattrs(payload: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut attrs = Vec::new();
    let mut offset = 0;
    while offset + RTA_HDR_SIZE <= payload.len() {
        let rta_len = u16::from_le_bytes([payload[offset], payload[offset + 1]]) as usize;
        let rta_type = u16::from_le_bytes([payload[offset + 2], payload[offset + 3]]);
        if rta_len < RTA_HDR_SIZE || offset + rta_len > payload.len() {
            break;
        }
        let attr_payload = payload[offset + RTA_HDR_SIZE..offset + rta_len].to_vec();
        attrs.push((rta_type, attr_payload));
        offset += rta_align(rta_len);
    }
    attrs
}

/// A raw netlink socket (AF_NETLINK / NETLINK_ROUTE).
struct NetlinkSocket {
    fd: OwnedFd,
    seq: AtomicU32,
}

impl NetlinkSocket {
    fn new() -> Result<Self, VesselError> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
        if fd < 0 {
            return Err(VesselError::Network(format!(
                "cannot create netlink socket: {}",
                std::io::Error::last_os_error()
            )));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut local: sockaddr_nl = unsafe { std::mem::zeroed() };
        local.nl_family = AF_NETLINK as u16;
        local.nl_pid = 0;
        local.nl_groups = 0;
        let ret = unsafe {
            bind(
                fd.as_raw_fd(),
                &local as *const _ as *const libc::sockaddr,
                std::mem::size_of::<sockaddr_nl>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(VesselError::Network(format!(
                "cannot bind netlink socket: {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok(Self {
            fd,
            seq: AtomicU32::new(1),
        })
    }
}

/// Netlink implementation of [`crate::network::NetlinkOps`].
pub struct NetlinkOpsImpl {
    socket: Mutex<NetlinkSocket>,
}

impl NetlinkOpsImpl {
    pub fn new() -> Result<Self, VesselError> {
        Ok(Self {
            socket: Mutex::new(NetlinkSocket::new()?),
        })
    }

    // --- nftables helpers (kept for NAT; netlink cannot manipulate nftables) ---

    fn table_exists(&self) -> Result<bool, VesselError> {
        let output = std::process::Command::new("nft")
            .args(["list", "table", "ip", "vessel"])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run nft: {error}")))?;
        Ok(output.status.success())
    }

    fn chain_exists(&self, name: &str) -> Result<bool, VesselError> {
        let output = std::process::Command::new("nft")
            .args(["list", "chain", "ip", "vessel", name])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run nft: {error}")))?;
        Ok(output.status.success())
    }

    fn ensure_nat_chain(&self, name: &str, hook: &str, priority: i32) -> Result<(), VesselError> {
        if !self.chain_exists(name)? {
            std::process::Command::new("nft")
                .args([
                    "add",
                    "chain",
                    "ip",
                    "vessel",
                    name,
                    &format!("{{ type nat hook {hook} priority {priority} ; }}"),
                ])
                .output()
                .map_err(|error| VesselError::Network(format!("cannot run nft: {error}")))?;
        }
        Ok(())
    }

    fn nft_list_chain(&self, name: &str) -> Result<String, VesselError> {
        let output = std::process::Command::new("nft")
            .args(["list", "chain", "ip", "vessel", name])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run nft: {error}")))?;
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn nft_flush_chain(&self, name: &str) -> Result<(), VesselError> {
        std::process::Command::new("nft")
            .args(["flush", "chain", "ip", "vessel", name])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run nft: {error}")))?;
        Ok(())
    }

    fn add_dnat(
        &self,
        chain: &str,
        allocation: &Allocation,
        port: &PortMapping,
        output: bool,
    ) -> Result<(), VesselError> {
        if output && port.host_ip.as_deref() == Some("127.0.0.1") {
            return Ok(());
        }
        let protocol = match port.protocol {
            PortProtocol::Tcp => "tcp",
            PortProtocol::Udp => "udp",
        };
        let host_port = port.host_port.to_string();
        let target = format!("{}:{}", allocation.address, port.container_port);
        let mut rule = vec![
            "add", "rule", "ip", "vessel", chain, protocol, "dport", &host_port,
        ];
        match port.host_ip.as_deref() {
            Some(host_ip) if !host_ip.is_empty() && host_ip != "0.0.0.0" => {
                rule.extend(["ip", "daddr", host_ip]);
            }
            _ if output => rule.extend(["ip", "daddr", "!=", "127.0.0.0/8"]),
            _ => {}
        }
        rule.extend(["dnat", "to", &target]);
        std::process::Command::new("nft")
            .args(&rule)
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run nft: {error}")))?;
        Ok(())
    }

    /// Looks up an interface name by its index via RTM_GETLINK.
    fn interface_name_by_index(&self, ifindex: i32) -> Result<Option<String>, VesselError> {
        let mut payload = build_ifinfomsg();
        payload[4..8].copy_from_slice(&ifindex.to_le_bytes());

        let socket = self.socket.lock().unwrap();
        let seq = socket.seq.fetch_add(1, Ordering::Relaxed);
        let total_len = NLMSG_HDR_SIZE + payload.len();
        let mut buf = build_nlmsg_hdr(
            total_len,
            RTM_GETLINK as c_uint,
            NLM_F_REQUEST as c_uint,
            seq,
        )
        .to_vec();
        buf.extend_from_slice(&payload);

        let ret = unsafe {
            send(
                socket.fd.as_raw_fd(),
                buf.as_ptr() as *const _,
                buf.len(),
                0,
            )
        };
        if ret < 0 {
            return Err(VesselError::Network(format!(
                "cannot send netlink message: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut buf = [0u8; 65536];
        loop {
            let ret = unsafe {
                recv(
                    socket.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(VesselError::Network(format!(
                    "cannot receive netlink message: {err}"
                )));
            }
            if ret == 0 {
                break;
            }
            let mut offset = 0;
            while offset + NLMSG_HDR_SIZE <= ret as usize {
                let hdr = &buf[offset..offset + NLMSG_HDR_SIZE];
                let nlmsg_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let nlmsg_type = u16::from_le_bytes([hdr[4], hdr[5]]) as c_uint;
                let nlmsg_seq = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                if nlmsg_seq != seq {
                    offset += nlmsg_len;
                    continue;
                }
                if nlmsg_type == NLMSG_DONE as u32 {
                    break;
                }
                if nlmsg_type == NLMSG_ERROR as u32 {
                    return Err(VesselError::Network(
                        "netlink error looking up interface".to_string(),
                    ));
                }
                if nlmsg_type == RTM_NEWLINK as u32 {
                    let payload_start = offset + NLMSG_HDR_SIZE;
                    let payload_end = offset + nlmsg_len;
                    let link_payload = &buf[payload_start..payload_end];
                    if link_payload.len() >= 16 {
                        let msg_index = i32::from_le_bytes([
                            link_payload[4],
                            link_payload[5],
                            link_payload[6],
                            link_payload[7],
                        ]);
                        if msg_index == ifindex {
                            for (attr_type, attr_val) in parse_rtattrs(&link_payload[16..]) {
                                if attr_type == IFLA_IFNAME {
                                    if let Ok(name) = std::str::from_utf8(&attr_val) {
                                        return Ok(Some(name.trim_end_matches('\0').to_string()));
                                    }
                                }
                            }
                        }
                    }
                }
                offset += nlmsg_len;
            }
        }
        Ok(None)
    }
}

impl crate::network::NetlinkOps for NetlinkOpsImpl {
    fn interface_exists(&self, name: &str) -> Result<bool, VesselError> {
        let name_bytes = name.as_bytes();
        let mut payload = build_ifinfomsg();
        payload.extend_from_slice(&build_rtattr(IFLA_IFNAME, name_bytes));

        let socket = self.socket.lock().unwrap();
        let seq = socket.seq.fetch_add(1, Ordering::Relaxed);
        let total_len = NLMSG_HDR_SIZE + payload.len();
        let mut buf = build_nlmsg_hdr(
            total_len,
            RTM_GETLINK as c_uint,
            (NLM_F_REQUEST | NLM_F_ACK) as c_uint,
            seq,
        )
        .to_vec();
        buf.extend_from_slice(&payload);

        let ret = unsafe {
            send(
                socket.fd.as_raw_fd(),
                buf.as_ptr() as *const _,
                buf.len(),
                0,
            )
        };
        if ret < 0 {
            return Err(VesselError::Network(format!(
                "cannot send netlink message: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut buf = [0u8; 65536];
        loop {
            let ret = unsafe {
                recv(
                    socket.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(VesselError::Network(format!(
                    "cannot receive netlink message: {err}"
                )));
            }
            if ret == 0 {
                break;
            }

            let mut offset = 0;
            while offset + NLMSG_HDR_SIZE <= ret as usize {
                let hdr = &buf[offset..offset + NLMSG_HDR_SIZE];
                let nlmsg_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let nlmsg_type = u16::from_le_bytes([hdr[4], hdr[5]]) as c_uint;
                let nlmsg_seq = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);

                if nlmsg_len < NLMSG_HDR_SIZE || offset + nlmsg_len > ret as usize {
                    break;
                }
                if nlmsg_seq != seq {
                    offset += nlmsg_len;
                    continue;
                }

                if nlmsg_type == NLMSG_DONE as u32 {
                    return Ok(false);
                }
                if nlmsg_type == NLMSG_ERROR as u32 {
                    return match netlink_error(&buf[offset..offset + nlmsg_len]) {
                        Some(error)
                            if matches!(
                                error.raw_os_error(),
                                Some(libc::ENODEV) | Some(libc::ENXIO)
                            ) =>
                        {
                            Ok(false)
                        }
                        Some(error) => Err(VesselError::Network(format!(
                            "cannot query interface {name}: {error}"
                        ))),
                        None => Ok(false),
                    };
                }
                if nlmsg_type != RTM_NEWLINK as u32 {
                    offset += nlmsg_len;
                    continue;
                }

                let payload_start = offset + NLMSG_HDR_SIZE;
                let payload_end = offset + nlmsg_len;
                let link_payload = &buf[payload_start..payload_end];
                if link_payload.len() >= 16 {
                    for (attr_type, attr_val) in parse_rtattrs(&link_payload[16..]) {
                        let attr_name =
                            attr_val.split(|byte| *byte == 0).next().unwrap_or_default();
                        if attr_type == IFLA_IFNAME && attr_name == name_bytes {
                            return Ok(true);
                        }
                    }
                }
                offset += nlmsg_len;
            }
        }
        Ok(false)
    }

    fn ensure_bridge(&self, name: &str, address: &str, prefix: u8) -> Result<(), VesselError> {
        let _ = self.interface_exists(name)?;

        let name_bytes = name.as_bytes();

        // Create the bridge: RTM_NEWLINK with IFLA_LINKINFO(kind="bridge")
        let kind_attr = build_rtattr(IFLA_INFO_KIND, b"bridge\0");
        let data_attr = build_rtattr(IFLA_INFO_DATA, &[]);
        let mut linkinfo_payload = Vec::new();
        linkinfo_payload.extend_from_slice(&kind_attr);
        linkinfo_payload.extend_from_slice(&data_attr);
        let mut payload = build_ifinfomsg();
        payload.extend_from_slice(&build_rtattr(IFLA_IFNAME, name_bytes));
        payload.extend_from_slice(&build_rtattr(IFLA_LINKINFO, &linkinfo_payload));

        let socket = self.socket.lock().unwrap();
        let seq = socket.seq.fetch_add(1, Ordering::Relaxed);
        let total_len = NLMSG_HDR_SIZE + payload.len();
        let mut buf = build_nlmsg_hdr(
            total_len,
            RTM_NEWLINK as c_uint,
            (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL) as c_uint,
            seq,
        )
        .to_vec();
        buf.extend_from_slice(&payload);

        let ret = unsafe {
            send(
                socket.fd.as_raw_fd(),
                buf.as_ptr() as *const _,
                buf.len(),
                0,
            )
        };
        if ret < 0 {
            return Err(VesselError::Network(format!(
                "cannot send netlink message: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut buf = [0u8; 65536];
        loop {
            let ret = unsafe {
                recv(
                    socket.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(VesselError::Network(format!(
                    "cannot receive netlink message: {err}"
                )));
            }
            if ret == 0 {
                break;
            }
            let mut offset = 0;
            while offset + NLMSG_HDR_SIZE <= ret as usize {
                let hdr = &buf[offset..offset + NLMSG_HDR_SIZE];
                let nlmsg_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let nlmsg_type = u16::from_le_bytes([hdr[4], hdr[5]]) as c_uint;
                let nlmsg_seq = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                if nlmsg_seq != seq {
                    offset += nlmsg_len;
                    continue;
                }
                if nlmsg_type == NLMSG_DONE as u32 {
                    break;
                }
                if nlmsg_type == NLMSG_ERROR as u32 {
                    if let Some(error) = netlink_error(&buf[offset..offset + nlmsg_len]) {
                        return Err(VesselError::Network(format!(
                            "netlink error creating bridge: {error}"
                        )));
                    }
                    break;
                }
                offset += nlmsg_len;
            }
            break;
        }
        drop(socket);

        // Add the gateway address: RTM_NEWADDR. The address must be attached
        // to the bridge's ifindex and declare AF_INET, not AF_UNSPEC.
        let ip: std::net::Ipv4Addr = address.parse().map_err(|error| {
            VesselError::Network(format!("invalid bridge address {address}: {error}"))
        })?;
        let ip_bytes = ip.octets();
        let index = interface_index(name)?;

        let mut addr_payload = build_ifaddrmsg(libc::AF_INET as u8, prefix, index);
        addr_payload.extend_from_slice(&build_rtattr(IFA_ADDRESS, &ip_bytes));
        addr_payload.extend_from_slice(&build_rtattr(IFA_LOCAL, &ip_bytes));

        let socket = self.socket.lock().unwrap();
        let seq = socket.seq.fetch_add(1, Ordering::Relaxed);
        let total_len = NLMSG_HDR_SIZE + addr_payload.len();
        let mut buf = build_nlmsg_hdr(
            total_len,
            RTM_NEWADDR as c_uint,
            (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL) as c_uint,
            seq,
        )
        .to_vec();
        buf.extend_from_slice(&addr_payload);

        let ret = unsafe {
            send(
                socket.fd.as_raw_fd(),
                buf.as_ptr() as *const _,
                buf.len(),
                0,
            )
        };
        if ret < 0 {
            return Err(VesselError::Network(format!(
                "cannot send netlink message: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut buf = [0u8; 65536];
        loop {
            let ret = unsafe {
                recv(
                    socket.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(VesselError::Network(format!(
                    "cannot receive netlink message: {err}"
                )));
            }
            if ret == 0 {
                break;
            }
            let mut offset = 0;
            while offset + NLMSG_HDR_SIZE <= ret as usize {
                let hdr = &buf[offset..offset + NLMSG_HDR_SIZE];
                let nlmsg_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let nlmsg_type = u16::from_le_bytes([hdr[4], hdr[5]]) as c_uint;
                let nlmsg_seq = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                if nlmsg_seq != seq {
                    offset += nlmsg_len;
                    continue;
                }
                if nlmsg_type == NLMSG_DONE as u32 {
                    break;
                }
                if nlmsg_type == NLMSG_ERROR as u32 {
                    if let Some(error) = netlink_error(&buf[offset..offset + nlmsg_len]) {
                        return Err(VesselError::Network(format!(
                            "netlink error adding bridge address: {error}"
                        )));
                    }
                    break;
                }
                offset += nlmsg_len;
            }
            break;
        }
        drop(socket);

        // Set the bridge up: RTM_NEWLINK with IFLA_IFNAME and IFF_UP.
        let socket = self.socket.lock().unwrap();
        let seq = socket.seq.fetch_add(1, Ordering::Relaxed);
        let mut payload = build_ifinfomsg_up();
        payload.extend_from_slice(&build_rtattr(IFLA_IFNAME, name_bytes));
        // IFF_UP is set in the ifinfomsg flags; operstate is derived by the
        // kernel.
        let total_len = NLMSG_HDR_SIZE + payload.len();
        let mut buf = build_nlmsg_hdr(
            total_len,
            RTM_NEWLINK as c_uint,
            (NLM_F_REQUEST | NLM_F_ACK) as c_uint,
            seq,
        )
        .to_vec();
        buf.extend_from_slice(&payload);

        let ret = unsafe {
            send(
                socket.fd.as_raw_fd(),
                buf.as_ptr() as *const _,
                buf.len(),
                0,
            )
        };
        if ret < 0 {
            return Err(VesselError::Network(format!(
                "cannot send netlink message: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut buf = [0u8; 65536];
        loop {
            let ret = unsafe {
                recv(
                    socket.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(VesselError::Network(format!(
                    "cannot receive netlink message: {err}"
                )));
            }
            if ret == 0 {
                break;
            }
            let mut offset = 0;
            while offset + NLMSG_HDR_SIZE <= ret as usize {
                let hdr = &buf[offset..offset + NLMSG_HDR_SIZE];
                let nlmsg_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let nlmsg_type = u16::from_le_bytes([hdr[4], hdr[5]]) as c_uint;
                let nlmsg_seq = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                if nlmsg_seq != seq {
                    offset += nlmsg_len;
                    continue;
                }
                if nlmsg_type == NLMSG_DONE as u32 {
                    break;
                }
                if nlmsg_type == NLMSG_ERROR as u32 {
                    if let Some(error) = netlink_error(&buf[offset..offset + nlmsg_len]) {
                        return Err(VesselError::Network(format!(
                            "netlink error bringing bridge up: {error}"
                        )));
                    }
                    break;
                }
                offset += nlmsg_len;
            }
            break;
        }
        Ok(())
    }

    fn configure_veth(
        &self,
        bridge: &str,
        host_if: &str,
        container_if: &str,
        netns_pid: i32,
        address: &str,
        prefix: u8,
        gateway: &str,
    ) -> Result<(), VesselError> {
        let socket = self.socket.lock().unwrap();

        // 1. Create veth pair: RTM_NEWLINK with IFLA_LINKINFO(kind="veth")
        let host_bytes = host_if.as_bytes();
        let peer_bytes = container_if.as_bytes();
        let peer_attr = build_rtattr(1, peer_bytes); // IFLA_VETH_PEER = 1
        let kind_attr = build_rtattr(IFLA_INFO_KIND, b"veth\0");
        let data_attr = build_rtattr(IFLA_INFO_DATA, &peer_attr);
        let mut linkinfo_payload = Vec::new();
        linkinfo_payload.extend_from_slice(&kind_attr);
        linkinfo_payload.extend_from_slice(&data_attr);
        let mut payload = build_ifinfomsg();
        payload.extend_from_slice(&build_rtattr(IFLA_IFNAME, host_bytes));
        payload.extend_from_slice(&build_rtattr(IFLA_LINKINFO, &linkinfo_payload));

        let seq = socket.seq.fetch_add(1, Ordering::Relaxed);
        let total_len = NLMSG_HDR_SIZE + payload.len();
        let mut buf = build_nlmsg_hdr(
            total_len,
            RTM_NEWLINK as c_uint,
            (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL) as c_uint,
            seq,
        )
        .to_vec();
        buf.extend_from_slice(&payload);

        let ret = unsafe {
            send(
                socket.fd.as_raw_fd(),
                buf.as_ptr() as *const _,
                buf.len(),
                0,
            )
        };
        if ret < 0 {
            return Err(VesselError::Network(format!(
                "cannot send netlink message: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut buf = [0u8; 65536];
        loop {
            let ret = unsafe {
                recv(
                    socket.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(VesselError::Network(format!(
                    "cannot receive netlink message: {err}"
                )));
            }
            if ret == 0 {
                break;
            }
            let mut offset = 0;
            while offset + NLMSG_HDR_SIZE <= ret as usize {
                let hdr = &buf[offset..offset + NLMSG_HDR_SIZE];
                let nlmsg_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let nlmsg_type = u16::from_le_bytes([hdr[4], hdr[5]]) as c_uint;
                let nlmsg_seq = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                if nlmsg_seq != seq {
                    offset += nlmsg_len;
                    continue;
                }
                if nlmsg_type == NLMSG_DONE as u32 {
                    break;
                }
                if nlmsg_type == NLMSG_ERROR as u32 {
                    if let Some(error) = netlink_error(&buf[offset..offset + nlmsg_len]) {
                        return Err(VesselError::Network(format!(
                            "netlink error creating veth: {error}"
                        )));
                    }
                    break;
                }
                offset += nlmsg_len;
            }
            break;
        }
        drop(socket);

        // 2. Set host_if master = bridge (use ip subprocess; looking up the
        //    bridge index via netlink is possible but adds complexity)
        std::process::Command::new("ip")
            .args(["link", "set", host_if, "master", bridge])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run ip: {error}")))?;

        // 3. Set host_if up via netlink
        let socket = self.socket.lock().unwrap();
        let seq = socket.seq.fetch_add(1, Ordering::Relaxed);
        let mut payload = build_ifinfomsg_up();
        payload.extend_from_slice(&build_rtattr(IFLA_IFNAME, host_bytes));
        // IFF_UP is set in the ifinfomsg flags; operstate is derived by the
        // kernel.
        let total_len = NLMSG_HDR_SIZE + payload.len();
        let mut buf = build_nlmsg_hdr(
            total_len,
            RTM_NEWLINK as c_uint,
            (NLM_F_REQUEST | NLM_F_ACK) as c_uint,
            seq,
        )
        .to_vec();
        buf.extend_from_slice(&payload);

        let ret = unsafe {
            send(
                socket.fd.as_raw_fd(),
                buf.as_ptr() as *const _,
                buf.len(),
                0,
            )
        };
        if ret < 0 {
            return Err(VesselError::Network(format!(
                "cannot send netlink message: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut buf = [0u8; 65536];
        loop {
            let ret = unsafe {
                recv(
                    socket.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(VesselError::Network(format!(
                    "cannot receive netlink message: {err}"
                )));
            }
            if ret == 0 {
                break;
            }
            let mut offset = 0;
            while offset + NLMSG_HDR_SIZE <= ret as usize {
                let hdr = &buf[offset..offset + NLMSG_HDR_SIZE];
                let nlmsg_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let nlmsg_type = u16::from_le_bytes([hdr[4], hdr[5]]) as c_uint;
                let nlmsg_seq = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                if nlmsg_seq != seq {
                    offset += nlmsg_len;
                    continue;
                }
                if nlmsg_type == NLMSG_DONE as u32 {
                    break;
                }
                if nlmsg_type == NLMSG_ERROR as u32 {
                    if let Some(error) = netlink_error(&buf[offset..offset + nlmsg_len]) {
                        return Err(VesselError::Network(format!(
                            "netlink error setting host_if up: {error}"
                        )));
                    }
                    break;
                }
                offset += nlmsg_len;
            }
            break;
        }
        drop(socket);

        // 4. Move container_if to netns: use `ip` subprocess (netlink would
        //    require IFLA_LINK_NETNSID which needs the netns ID from the PID)
        std::process::Command::new("ip")
            .args(["link", "set", container_if, "netns", &netns_pid.to_string()])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run ip: {error}")))?;

        // 5. Container-side address and route: use nsenter subprocess
        let pid = netns_pid.to_string();
        let addr_cidr = format!("{address}/{prefix}");
        std::process::Command::new("nsenter")
            .args([
                "--target",
                &pid,
                "--net",
                "ip",
                "addr",
                "add",
                &addr_cidr,
                "dev",
                container_if,
            ])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run nsenter: {error}")))?;

        std::process::Command::new("nsenter")
            .args([
                "--target",
                &pid,
                "--net",
                "ip",
                "link",
                "set",
                container_if,
                "up",
            ])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run nsenter: {error}")))?;

        std::process::Command::new("nsenter")
            .args([
                "--target", &pid, "--net", "ip", "route", "add", "default", "via", gateway,
            ])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run nsenter: {error}")))?;

        Ok(())
    }

    fn delete_interface(&self, name: &str) -> Result<(), VesselError> {
        let name_bytes = name.as_bytes();
        let mut payload = build_ifinfomsg();
        payload.extend_from_slice(&build_rtattr(IFLA_IFNAME, name_bytes));

        let socket = self.socket.lock().unwrap();
        let seq = socket.seq.fetch_add(1, Ordering::Relaxed);
        let total_len = NLMSG_HDR_SIZE + payload.len();
        let mut buf = build_nlmsg_hdr(
            total_len,
            RTM_DELLINK as c_uint,
            (NLM_F_REQUEST | NLM_F_ACK) as c_uint,
            seq,
        )
        .to_vec();
        buf.extend_from_slice(&payload);

        let ret = unsafe {
            send(
                socket.fd.as_raw_fd(),
                buf.as_ptr() as *const _,
                buf.len(),
                0,
            )
        };
        if ret < 0 {
            return Err(VesselError::Network(format!(
                "cannot send netlink message: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut buf = [0u8; 65536];
        loop {
            let ret = unsafe {
                recv(
                    socket.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(VesselError::Network(format!(
                    "cannot receive netlink message: {err}"
                )));
            }
            if ret == 0 {
                break;
            }
            let mut offset = 0;
            while offset + NLMSG_HDR_SIZE <= ret as usize {
                let hdr = &buf[offset..offset + NLMSG_HDR_SIZE];
                let nlmsg_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let nlmsg_type = u16::from_le_bytes([hdr[4], hdr[5]]) as c_uint;
                let nlmsg_seq = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                if nlmsg_seq != seq {
                    offset += nlmsg_len;
                    continue;
                }
                if nlmsg_type == NLMSG_DONE as u32 {
                    break;
                }
                if nlmsg_type == NLMSG_ERROR as u32 {
                    // Interface may not exist; that's OK for delete
                    return Ok(());
                }
                offset += nlmsg_len;
            }
            break;
        }
        Ok(())
    }

    fn enable_forwarding(&self) -> Result<(), VesselError> {
        let path = "/proc/sys/net/ipv4/ip_forward";
        std::fs::write(path, b"1\n").map_err(|error| {
            VesselError::Network(format!("cannot enable IPv4 forwarding ({path}): {error}"))
        })
    }

    fn default_interface(&self) -> Result<String, VesselError> {
        let payload = vec![0u8; 12];

        let socket = self.socket.lock().unwrap();
        let seq = socket.seq.fetch_add(1, Ordering::Relaxed);
        let total_len = NLMSG_HDR_SIZE + payload.len();
        let mut buf = build_nlmsg_hdr(
            total_len,
            RTM_GETROUTE as c_uint,
            (NLM_F_REQUEST | NLM_F_DUMP) as c_uint,
            seq,
        )
        .to_vec();
        buf.extend_from_slice(&payload);

        let ret = unsafe {
            send(
                socket.fd.as_raw_fd(),
                buf.as_ptr() as *const _,
                buf.len(),
                0,
            )
        };
        if ret < 0 {
            return Err(VesselError::Network(format!(
                "cannot send netlink message: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut buf = [0u8; 65536];
        loop {
            let ret = unsafe {
                recv(
                    socket.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(VesselError::Network(format!(
                    "cannot receive netlink message: {err}"
                )));
            }
            if ret == 0 {
                break;
            }
            let mut offset = 0;
            while offset + NLMSG_HDR_SIZE <= ret as usize {
                let hdr = &buf[offset..offset + NLMSG_HDR_SIZE];
                let nlmsg_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let nlmsg_type = u16::from_le_bytes([hdr[4], hdr[5]]) as c_uint;
                let nlmsg_seq = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                if nlmsg_seq != seq {
                    offset += nlmsg_len;
                    continue;
                }
                if nlmsg_type == NLMSG_DONE as u32 {
                    break;
                }
                if nlmsg_type == NLMSG_ERROR as u32 {
                    return Err(VesselError::Network(
                        "netlink error getting route".to_string(),
                    ));
                }
                if nlmsg_type == RTM_NEWROUTE as u32 {
                    let payload_start = offset + NLMSG_HDR_SIZE;
                    let payload_end = offset + nlmsg_len;
                    let route_payload = &buf[payload_start..payload_end];
                    if route_payload.len() >= 8 {
                        for (attr_type, attr_val) in parse_rtattrs(&route_payload[8..]) {
                            if attr_type == RTA_OIF {
                                let ifindex = i32::from_le_bytes([
                                    attr_val[0],
                                    attr_val[1],
                                    attr_val[2],
                                    attr_val[3],
                                ]);
                                if let Some(name) =
                                    NetlinkOpsImpl::interface_name_by_index(self, ifindex)?
                                {
                                    return Ok(name);
                                }
                            }
                        }
                    }
                }
                offset += nlmsg_len;
            }
        }
        Err(VesselError::Network(
            "no default route; cannot configure bridge NAT".to_string(),
        ))
    }

    fn ensure_masquerade(&self, subnet: &str, outbound: &str) -> Result<(), VesselError> {
        NetlinkOpsImpl::ensure_masquerade_nft(self, subnet, outbound)
    }

    fn remove_masquerade(&self, subnet: &str, outbound: &str) {
        NetlinkOpsImpl::remove_masquerade_nft(self, subnet, outbound);
    }

    fn sync_port_rules(&self, state: &NetworkState) -> Result<(), VesselError> {
        NetlinkOpsImpl::sync_port_rules_nft(self, state)
    }

    fn bring_up_loopback(&self) -> Result<(), VesselError> {
        let socket = self.socket.lock().unwrap();
        let seq = socket.seq.fetch_add(1, Ordering::Relaxed);
        let mut payload = build_ifinfomsg_up();
        payload.extend_from_slice(&build_rtattr(IFLA_IFNAME, b"lo\0"));
        // IFF_UP is set in the ifinfomsg flags; operstate is derived by the
        // kernel.
        let total_len = NLMSG_HDR_SIZE + payload.len();
        let mut buf = build_nlmsg_hdr(
            total_len,
            RTM_NEWLINK as c_uint,
            (NLM_F_REQUEST | NLM_F_ACK) as c_uint,
            seq,
        )
        .to_vec();
        buf.extend_from_slice(&payload);

        let ret = unsafe {
            send(
                socket.fd.as_raw_fd(),
                buf.as_ptr() as *const _,
                buf.len(),
                0,
            )
        };
        if ret < 0 {
            return Err(VesselError::Network(format!(
                "cannot send netlink message: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut buf = [0u8; 65536];
        loop {
            let ret = unsafe {
                recv(
                    socket.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(VesselError::Network(format!(
                    "cannot receive netlink message: {err}"
                )));
            }
            if ret == 0 {
                break;
            }
            let mut offset = 0;
            while offset + NLMSG_HDR_SIZE <= ret as usize {
                let hdr = &buf[offset..offset + NLMSG_HDR_SIZE];
                let nlmsg_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let nlmsg_type = u16::from_le_bytes([hdr[4], hdr[5]]) as c_uint;
                let nlmsg_seq = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                if nlmsg_seq != seq {
                    offset += nlmsg_len;
                    continue;
                }
                if nlmsg_type == NLMSG_DONE as u32 {
                    break;
                }
                if nlmsg_type == NLMSG_ERROR as u32 {
                    if let Some(error) = netlink_error(&buf[offset..offset + nlmsg_len]) {
                        return Err(VesselError::Network(format!(
                            "netlink error bringing up loopback: {error}"
                        )));
                    }
                    break;
                }
                offset += nlmsg_len;
            }
            break;
        }
        Ok(())
    }
}

// --- nftables helper implementations (called from the trait impl above) ---

impl NetlinkOpsImpl {
    fn ensure_masquerade_nft(&self, subnet: &str, outbound: &str) -> Result<(), VesselError> {
        if !self.table_exists()? {
            std::process::Command::new("nft")
                .args(["add", "table", "ip", "vessel"])
                .output()
                .map_err(|error| VesselError::Network(format!("cannot run nft: {error}")))?;
        }
        self.ensure_nat_chain("postrouting", "postrouting", 100)?;
        let listing = self.nft_list_chain("postrouting")?;
        let needle = format!("ip saddr {subnet} oifname \"{outbound}\" masquerade");
        if listing.lines().any(|line| line.contains(&needle)) {
            return Ok(());
        }
        std::process::Command::new("nft")
            .args([
                "add",
                "rule",
                "ip",
                "vessel",
                "postrouting",
                "ip",
                "saddr",
                subnet,
                "oifname",
                &format!("\"{outbound}\""),
                "masquerade",
            ])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run nft: {error}")))?;
        Ok(())
    }

    fn remove_masquerade_nft(&self, subnet: &str, outbound: &str) {
        let Ok(listing) = self.nft_list_chain("postrouting") else {
            return;
        };
        let needle = format!("ip saddr {subnet} oifname \"{outbound}\" masquerade");
        for line in listing.lines() {
            if !line.contains(&needle) {
                continue;
            }
            let handle = line
                .split("handle ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next());
            let Some(handle) = handle else { continue };
            let _ = std::process::Command::new("nft")
                .args([
                    "delete",
                    "rule",
                    "ip",
                    "vessel",
                    "postrouting",
                    "handle",
                    handle,
                ])
                .output();
        }
        let _ = std::process::Command::new("iptables")
            .args([
                "-t",
                "nat",
                "-D",
                "POSTROUTING",
                "-s",
                subnet,
                "-o",
                outbound,
                "-j",
                "MASQUERADE",
            ])
            .output();
    }

    fn sync_port_rules_nft(&self, state: &NetworkState) -> Result<(), VesselError> {
        if !self.table_exists()? {
            if state.allocations.is_empty() {
                return Ok(());
            }
            std::process::Command::new("nft")
                .args(["add", "table", "ip", "vessel"])
                .output()
                .map_err(|error| VesselError::Network(format!("cannot run nft: {error}")))?;
        }
        self.ensure_nat_chain("prerouting", "prerouting", -100)?;
        self.ensure_nat_chain("output", "output", -100)?;
        self.nft_flush_chain("prerouting")?;
        self.nft_flush_chain("output")?;
        for allocation in state.allocations.values() {
            for port in &allocation.ports {
                self.add_dnat("prerouting", allocation, port, false)?;
                self.add_dnat("output", allocation, port, true)?;
            }
        }
        Ok(())
    }
}
