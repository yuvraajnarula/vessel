//! Tiny userland port proxy (roadmap 7.4).
//!
//! nftables DNAT covers connections that arrive from outside the host, but
//! locally generated traffic to `127.0.0.1` never traverses the prerouting
//! hook. Docker solves this with a userland proxy; this module is the same
//! idea, deliberately small and synchronous so the shim can own it.

use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub struct Proxy {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Proxy {
    /// Starts a TCP proxy on `host_ip:host_port` forwarding to
    /// `target_ip:target_port`.
    pub fn start_tcp(
        host_ip: &str,
        host_port: u16,
        target_ip: &str,
        target_port: u16,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind((host_ip, host_port))?;
        listener.set_nonblocking(true)?;
        let target = format!("{target_ip}:{target_port}");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let handle = thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let target = target.clone();
                        thread::spawn(move || {
                            let _ = forward_tcp(stream, &target);
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Proxy {
            stop,
            handle: Some(handle),
        })
    }

    /// Starts a UDP proxy. The single receive loop forwards each datagram and
    /// returns the first reply to the client it came from.
    pub fn start_udp(
        host_ip: &str,
        host_port: u16,
        target_ip: &str,
        target_port: u16,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind((host_ip, host_port))?;
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let target = SocketAddr::new(
            target_ip
                .parse()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
            target_port,
        );
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let handle = thread::spawn(move || {
            let mut buffer = [0_u8; 65535];
            while !flag.load(Ordering::Relaxed) {
                match socket.recv_from(&mut buffer) {
                    Ok((length, client)) => {
                        if socket.send_to(&buffer[..length], target).is_err() {
                            continue;
                        }
                        if let Ok((reply_length, _)) = socket.recv_from(&mut buffer) {
                            let _ = socket.send_to(&buffer[..reply_length], client);
                        }
                    }
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            || error.kind() == io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Proxy {
            stop,
            handle: Some(handle),
        })
    }

    /// Stops accepting new connections. Existing proxied connections are left
    /// to finish.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop();
    }
}

fn forward_tcp(stream: TcpStream, target: &str) -> io::Result<()> {
    let mut upstream = TcpStream::connect(target)?;
    let mut stream = stream;
    let mut downstream = stream.try_clone()?;
    let mut reader = upstream.try_clone()?;
    let sender = thread::spawn(move || {
        let _ = io::copy(&mut reader, &mut downstream);
        let _ = downstream.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut upstream, &mut stream);
    let _ = stream.shutdown(Shutdown::Write);
    let _ = sender.join();
    Ok(())
}
