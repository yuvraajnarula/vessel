# 0018: Local HTTPS reverse proxy with local CA (DG8)

## Status

Accepted for Phase 18. Implemented in `crates/vessel-core/src/tls.rs`
(Ed25519 CA, leaf cert signing, `.vessel.local` suffix, `ProxyState`/`ProxyRoute`),
`crates/vesseld/src/proxy.rs` (Rustls HTTPS reverse proxy, SNI routing, TCP byte
proxy), `crates/vessel/src/commands/network.rs` (`vessel network proxy
{ca,enable,add,rm,ls}` + `dns`), and `crates/vesseld/src/lib.rs` (proxy starts as
a background task on daemon startup).

## Context

Phase 18 gives multiple local containers clean hostnames and automatic HTTPS
without an external reverse proxy. Two approaches were considered:

- **Built-in reverse proxy + local CA**: Vessel owns a local CA, signs leaf
  certs for `<container>.<network>.vessel.local` hostnames, and runs a Rustls
  HTTPS reverse proxy that terminates TLS for published ports and forwards to
  container ports via SNI routing. Opt-in; agent/untrusted profiles denied by
  default.
- **External reverse proxy**: User brings their own (Traefik, Caddy, nginx).
  Does not meet the phase 18 goal of "built-in" discovery and automatic HTTPS.

The domain suffix must be Vessel-owned, not the host's `.local`, to avoid
colliding with mDNS / local network resolution. `.vessel.local` was chosen.

## Decision

Use the **built-in reverse proxy + local CA** with the `.vessel.local` suffix
(as already implemented). The proxy is opt-in; default-deny for agent/untrusted
profiles; certificates live under the data root, never in the image, and are
never readable from inside a container.

## Consequences

- Local CA cert (Ed25519, self-signed X.509, 10-year validity) and leaf certs
  (1-year validity) are generated under `$HOME/.config/vessel/tls/` (or
  `VESSEL_TLS_DIR`).
- `vessel proxy ca` prints the CA cert path; `vessel proxy add
  <container>:<port>` creates a route and signs a leaf cert.
- `vessel network proxy {ca,enable,add,rm,ls}` and `vessel network dns` support
  `--json`.
- HTTP/1.1 first; HTTP/2 and WebSocket upgrade are stretch.
- The host's `.local` domain is untouched; `.vessel.local` does not collide
  with mDNS.
- Cleanup on container/network removal and daemon reconciliation (7.7) removes
  DNS records, certificates and proxy routes.
