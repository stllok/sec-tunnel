use crate::auth::AuthFailure;
use crate::config::CompiledConfig;
use crate::rules::{AccountId, Action, Decision, canonical_ip};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::future::poll_fn;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream, lookup_host};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::time::timeout;
use tracing::{Level, debug, enabled, error, info, trace, warn};

const INITIAL_BUF_SIZE: usize = 2048;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const RELAY_BUF_SIZE: usize = 64 * 1024;
const MAX_OVERFLOW_BUFS: usize = 32;
const LISTEN_BACKLOG: u32 = 4096;

const DNS_SHARDS: usize = 16;
const DNS_MAX_PER_SHARD: usize = 32;
const DNS_TTL: Duration = Duration::from_secs(5);

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);
static OVERFLOW_BUFS: Mutex<Vec<Box<[u8; RELAY_BUF_SIZE]>>> = Mutex::new(Vec::new());

thread_local! {
    static TLS_RELAY_BUF: Cell<Option<Box<[u8; RELAY_BUF_SIZE]>>> = const { Cell::new(None) };
}

#[inline]
fn take_relay_buf() -> Box<[u8; RELAY_BUF_SIZE]> {
    if let Some(b) = TLS_RELAY_BUF.with(|c| c.take()) {
        return b;
    }
    if let Ok(mut pool) = OVERFLOW_BUFS.lock()
        && let Some(b) = pool.pop()
    {
        return b;
    }
    vec![0u8; RELAY_BUF_SIZE]
        .into_boxed_slice()
        .try_into()
        .unwrap()
}

#[inline]
fn put_relay_buf(buf: Box<[u8; RELAY_BUF_SIZE]>) {
    let leftover = TLS_RELAY_BUF.with(|c| {
        if let Some(existing) = c.take() {
            c.set(Some(existing));
            Some(buf)
        } else {
            c.set(Some(buf));
            None
        }
    });
    if let Some(b) = leftover
        && let Ok(mut pool) = OVERFLOW_BUFS.lock()
        && pool.len() < MAX_OVERFLOW_BUFS
    {
        pool.push(b);
    }
}

#[allow(clippy::vec_box)]
static OVERFLOW_HS_BUFS: Mutex<Vec<Box<[u8; INITIAL_BUF_SIZE]>>> = Mutex::new(Vec::new());

thread_local! {
    static TLS_HS_BUF: Cell<Option<Box<[u8; INITIAL_BUF_SIZE]>>> = const { Cell::new(None) };
}

struct HsBufGuard(Option<Box<[u8; INITIAL_BUF_SIZE]>>);

impl HsBufGuard {
    #[inline]
    fn acquire() -> Self {
        if let Some(b) = TLS_HS_BUF.with(|c| c.take()) {
            return Self(Some(b));
        }
        if let Ok(mut pool) = OVERFLOW_HS_BUFS.lock()
            && let Some(b) = pool.pop()
        {
            return Self(Some(b));
        }
        let fresh: Box<[u8; INITIAL_BUF_SIZE]> = vec![0u8; INITIAL_BUF_SIZE]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        Self(Some(fresh))
    }

    #[inline]
    fn as_mut(&mut self) -> &mut [u8; INITIAL_BUF_SIZE] {
        self.0.as_mut().unwrap()
    }
}

impl Drop for HsBufGuard {
    #[inline]
    fn drop(&mut self) {
        let Some(buf) = self.0.take() else { return };
        let leftover = TLS_HS_BUF.with(|c| {
            if let Some(existing) = c.take() {
                c.set(Some(existing));
                Some(buf)
            } else {
                c.set(Some(buf));
                None
            }
        });
        if let Some(b) = leftover
            && let Ok(mut pool) = OVERFLOW_HS_BUFS.lock()
            && pool.len() < MAX_OVERFLOW_BUFS * 2
        {
            pool.push(b);
        }
    }
}

const HTTP_400: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_407: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"sec-tunnel\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_431: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_502: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_200_CONNECT: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

type DnsEntry = (Instant, Arc<[IpAddr]>);

pub struct DnsCache {
    shards: [RwLock<HashMap<Box<str>, DnsEntry>>; DNS_SHARDS],
    miss_locks: [AsyncMutex<()>; DNS_SHARDS],
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsCache {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::new(HashMap::with_capacity(8))),
            miss_locks: std::array::from_fn(|_| AsyncMutex::new(())),
        }
    }

    #[inline]
    fn shard_idx(domain: &str) -> usize {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        domain.hash(&mut h);
        (h.finish() as usize) & (DNS_SHARDS - 1)
    }

    #[inline]
    fn shard_for(&self, domain: &str) -> &RwLock<HashMap<Box<str>, DnsEntry>> {
        &self.shards[Self::shard_idx(domain)]
    }

    #[inline]
    fn miss_lock(&self, domain: &str) -> &AsyncMutex<()> {
        &self.miss_locks[Self::shard_idx(domain)]
    }

    #[inline]
    fn get(&self, domain: &str) -> Option<Arc<[IpAddr]>> {
        let shard = self.shard_for(domain).read().ok()?;
        let (expires, ips) = shard.get(domain)?;
        if Instant::now() < *expires {
            Some(ips.clone())
        } else {
            None
        }
    }

    fn insert(&self, domain: &str, ips: Arc<[IpAddr]>) {
        let Ok(mut shard) = self.shard_for(domain).write() else {
            return;
        };
        let now = Instant::now();
        if shard.len() >= DNS_MAX_PER_SHARD {
            shard.retain(|_, (exp, _)| *exp > now);
            if shard.len() >= DNS_MAX_PER_SHARD {
                shard.clear();
            }
        }
        shard.insert(domain.into(), (now + DNS_TTL, ips));
    }
}

/// Compact domain name: domains <= 63 bytes stay inline on the stack (zero heap alloc,
/// small async Future footprint); longer RFC 1035 names up to 253 bytes spill to `Box<str>`.
#[derive(Clone)]
enum InlineDomain {
    Small { bytes: [u8; 63], len: u8 },
    Long(Box<str>),
}

impl InlineDomain {
    #[inline]
    fn parse(s: &str) -> Result<Self, &'static str> {
        let raw = s.as_bytes();
        if raw.is_empty() || raw.len() > 253 {
            return Err("invalid domain length");
        }
        if raw
            .iter()
            .any(|&b| b <= 0x20 || b >= 0x7f || b == b'[' || b == b']')
        {
            return Err("invalid domain character");
        }
        if raw.len() <= 63 {
            let mut bytes = [0u8; 63];
            for (i, &b) in raw.iter().enumerate() {
                bytes[i] = b.to_ascii_lowercase();
            }
            Ok(Self::Small {
                bytes,
                len: raw.len() as u8,
            })
        } else {
            Ok(Self::Long(s.to_ascii_lowercase().into_boxed_str()))
        }
    }

    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Small { bytes, len } => {
                std::str::from_utf8(&bytes[..*len as usize]).unwrap_or("")
            }
            Self::Long(s) => s,
        }
    }
}

impl fmt::Debug for InlineDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone)]
enum TargetHost {
    Ip(IpAddr),
    Domain(InlineDomain),
}

impl TargetHost {
    #[inline]
    fn parse(raw: &str) -> Result<Self, &'static str> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty target host");
        }
        let unbracketed = s
            .strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
            .unwrap_or(s);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            return Ok(Self::Ip(canonical_ip(ip)));
        }
        Ok(Self::Domain(InlineDomain::parse(s)?))
    }
}

impl fmt::Display for TargetHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Domain(d) => f.write_str(d.as_str()),
        }
    }
}

enum ConnectOutcome {
    Connected(TcpStream, SocketAddr),
    Blocked,
    DnsFailed,
    ConnectFailed,
}

struct DebugMeta {
    conn_id: u64,
    peer: SocketAddr,
    proto: &'static str,
    account_id: AccountId,
    target: TargetHost,
    resolved_dst: SocketAddr,
}

struct TunnelSession {
    client: TcpStream,
    upstream: TcpStream,
    debug_meta: Option<Box<DebugMeta>>,
}

impl TunnelSession {
    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn new(
        client: TcpStream,
        upstream: TcpStream,
        conn_id: u64,
        peer: SocketAddr,
        proto: &'static str,
        account_id: AccountId,
        target: TargetHost,
        resolved_dst: SocketAddr,
    ) -> Self {
        let debug_meta = enabled!(Level::DEBUG).then(|| {
            Box::new(DebugMeta {
                conn_id,
                peer,
                proto,
                account_id,
                target,
                resolved_dst,
            })
        });
        Self {
            client,
            upstream,
            debug_meta,
        }
    }
}

struct ServerState {
    cfg: CompiledConfig,
    dns: DnsCache,
    active_conns: AtomicUsize,
}

struct ConnGuard {
    state: Arc<ServerState>,
}

impl Drop for ConnGuard {
    #[inline]
    fn drop(&mut self) {
        self.state.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

pub async fn run_server(
    cfg: Arc<CompiledConfig>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let socket = match cfg.listen {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    let _ = socket.set_reuseaddr(true);
    socket.bind(cfg.listen)?;
    let listener = socket.listen(LISTEN_BACKLOG)?;
    run_with_listener(listener, cfg, &mut shutdown).await
}

pub async fn run_with_listener(
    listener: TcpListener,
    cfg: Arc<CompiledConfig>,
    shutdown: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    let local_addr = listener.local_addr()?;
    let max_conns = cfg.max_connections;
    let state = Arc::new(ServerState {
        cfg: (*cfg).clone(),
        dns: DnsCache::new(),
        active_conns: AtomicUsize::new(0),
    });
    info!(listen = %local_addr, max_connections = max_conns, "sec-tunnel listening");

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("shutdown signal received, stopping listener");
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        error!(error = %e, "accept failed");
                        continue;
                    }
                };
                let peer = SocketAddr::new(canonical_ip(peer.ip()), peer.port());
                let prev = state.active_conns.fetch_add(1, Ordering::Relaxed);
                if prev >= max_conns {
                    state.active_conns.fetch_sub(1, Ordering::Relaxed);
                    warn!(src = %peer, "max_connections reached, dropping connection");
                    continue;
                }
                let guard = ConnGuard { state: state.clone() };
                let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = stream.set_nodelay(true);
                    if let Err(e) = handle_connection(stream, peer, conn_id, &guard.state).await {
                        debug!(id = conn_id, src = %peer, error = %e, "connection closed with error");
                    }
                });
            }
        }
    }
    Ok(())
}

async fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    conn_id: u64,
    state: &ServerState,
) -> io::Result<()> {
    let Some(session) = establish_tunnel(stream, peer, conn_id, &state.cfg, &state.dns).await?
    else {
        return Ok(());
    };

    relay_streams(session, state.cfg.idle_timeout, &state.cfg).await
}

async fn establish_tunnel(
    mut stream: TcpStream,
    peer: SocketAddr,
    conn_id: u64,
    cfg: &CompiledConfig,
    dns: &DnsCache,
) -> io::Result<Option<TunnelSession>> {
    let mut hs_guard = HsBufGuard::acquire();
    let buf = hs_guard.as_mut();
    let n = match timeout(cfg.connect_timeout, stream.read(&mut buf[..])).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            debug!(id = conn_id, src = %peer, "initial read timed out");
            return Ok(None);
        }
    };
    if n == 0 {
        return Ok(None);
    }

    match buf[0] {
        0x05 => establish_socks5(stream, peer, conn_id, buf, n, cfg, dns).await,
        b'A'..=b'Z' => establish_http(stream, peer, conn_id, &buf[..n], cfg, dns).await,
        other => {
            debug!(id = conn_id, src = %peer, first_byte = other, "unsupported protocol byte");
            Ok(None)
        }
    }
}

async fn ensure_bytes(
    stream: &mut TcpStream,
    buf: &mut [u8; INITIAL_BUF_SIZE],
    start: &mut usize,
    end: &mut usize,
    needed: usize,
) -> io::Result<()> {
    if *end - *start >= needed {
        return Ok(());
    }
    if *start > 0 {
        buf.copy_within(*start..*end, 0);
        *end -= *start;
        *start = 0;
    }
    while *end < needed {
        let n = stream.read(&mut buf[*end..]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in SOCKS5 frame",
            ));
        }
        *end += n;
    }
    Ok(())
}

async fn establish_socks5(
    mut stream: TcpStream,
    peer: SocketAddr,
    conn_id: u64,
    buf: &mut [u8; INITIAL_BUF_SIZE],
    mut end: usize,
    cfg: &CompiledConfig,
    dns: &DnsCache,
) -> io::Result<Option<TunnelSession>> {
    let mut start = 0usize;

    let handshake_res = timeout(
        cfg.connect_timeout,
        socks5_handshake_and_request(&mut stream, peer, conn_id, buf, &mut start, &mut end, cfg),
    )
    .await;

    let (account_id, target, dst_port) = match handshake_res {
        Ok(Ok(Some(v))) => v,
        Ok(Ok(None)) => return Ok(None),
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            debug!(id = conn_id, src = %peer, proto = "socks5", "handshake/request timed out");
            return Ok(None);
        }
    };

    match authorize_and_connect(
        cfg, dns, "socks5", conn_id, peer, account_id, &target, dst_port,
    )
    .await
    {
        ConnectOutcome::Connected(mut upstream, resolved_dst) => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            if start < end {
                upstream.write_all(&buf[start..end]).await?;
            }
            Ok(Some(TunnelSession::new(
                stream,
                upstream,
                conn_id,
                peer,
                "socks5",
                account_id,
                target,
                resolved_dst,
            )))
        }
        ConnectOutcome::Blocked => {
            let _ = stream
                .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Ok(None)
        }
        ConnectOutcome::DnsFailed => {
            let _ = stream
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Ok(None)
        }
        ConnectOutcome::ConnectFailed => {
            let _ = stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Ok(None)
        }
    }
}

async fn socks5_handshake_and_request(
    stream: &mut TcpStream,
    peer: SocketAddr,
    conn_id: u64,
    buf: &mut [u8; INITIAL_BUF_SIZE],
    start: &mut usize,
    end: &mut usize,
    cfg: &CompiledConfig,
) -> io::Result<Option<(AccountId, TargetHost, u16)>> {
    ensure_bytes(stream, buf, start, end, 2).await?;
    let nmethods = buf[*start + 1] as usize;
    if nmethods == 0 {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Ok(None);
    }
    ensure_bytes(stream, buf, start, end, 2 + nmethods).await?;
    let methods = &buf[*start + 2..*start + 2 + nmethods];
    let has_userpass = methods.contains(&0x02);
    let has_noauth = methods.contains(&0x00);
    *start += 2 + nmethods;

    let account_id = if has_userpass {
        stream.write_all(&[0x05, 0x02]).await?;
        ensure_bytes(stream, buf, start, end, 2).await?;
        if buf[*start] != 0x01 {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Ok(None);
        }
        let ulen = buf[*start + 1] as usize;
        ensure_bytes(stream, buf, start, end, 2 + ulen + 1).await?;
        let plen = buf[*start + 2 + ulen] as usize;
        ensure_bytes(stream, buf, start, end, 2 + ulen + 1 + plen).await?;

        let u_slice = &buf[*start + 2..*start + 2 + ulen];
        let p_slice = &buf[*start + 2 + ulen + 1..*start + 2 + ulen + 1 + plen];

        let Ok(username) = std::str::from_utf8(u_slice) else {
            warn!(id = conn_id, src = %peer, proto = "socks5", "invalid UTF-8 username in auth");
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Ok(None);
        };

        match cfg.auth.verify_credentials(username, p_slice, peer.ip()) {
            Ok(id) => {
                *start += 2 + ulen + 1 + plen;
                stream.write_all(&[0x01, 0x00]).await?;
                id
            }
            Err(reason) => {
                warn!(id = conn_id, src = %peer, proto = "socks5", user = %username, ?reason, "authentication failed");
                let _ = stream.write_all(&[0x01, 0x01]).await;
                return Ok(None);
            }
        }
    } else if !cfg.auth.require_auth && has_noauth {
        match cfg.auth.verify_anonymous(peer.ip()) {
            Ok(id) => {
                stream.write_all(&[0x05, 0x00]).await?;
                id
            }
            Err(reason) => {
                warn!(id = conn_id, src = %peer, proto = "socks5", user = "anonymous", ?reason, "anonymous access denied");
                let _ = stream.write_all(&[0x05, 0xFF]).await;
                return Ok(None);
            }
        }
    } else {
        debug!(id = conn_id, src = %peer, proto = "socks5", "no acceptable auth method");
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Ok(None);
    };

    ensure_bytes(stream, buf, start, end, 4).await?;
    if buf[*start] != 0x05 {
        return Ok(None);
    }
    if buf[*start + 1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(None);
    }

    let atyp = buf[*start + 3];
    let (target, frame_len) = match atyp {
        0x01 => {
            ensure_bytes(stream, buf, start, end, 10).await?;
            let raw: [u8; 4] = buf[*start + 4..*start + 8].try_into().unwrap();
            (TargetHost::Ip(IpAddr::V4(Ipv4Addr::from(raw))), 10usize)
        }
        0x03 => {
            ensure_bytes(stream, buf, start, end, 5).await?;
            let dlen = buf[*start + 4] as usize;
            if dlen == 0 {
                let _ = stream
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(None);
            }
            let total = 5 + dlen + 2;
            ensure_bytes(stream, buf, start, end, total).await?;
            let Ok(s) = std::str::from_utf8(&buf[*start + 5..*start + 5 + dlen]) else {
                let _ = stream
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(None);
            };
            let Ok(parsed) = TargetHost::parse(s) else {
                let _ = stream
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(None);
            };
            (parsed, total)
        }
        0x04 => {
            ensure_bytes(stream, buf, start, end, 22).await?;
            let raw: [u8; 16] = buf[*start + 4..*start + 20].try_into().unwrap();
            (
                TargetHost::Ip(canonical_ip(IpAddr::V6(Ipv6Addr::from(raw)))),
                22usize,
            )
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(None);
        }
    };

    let dst_port = u16::from_be_bytes([buf[*start + frame_len - 2], buf[*start + frame_len - 1]]);
    *start += frame_len;

    if dst_port == 0 {
        let _ = stream
            .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(None);
    }

    Ok(Some((account_id, target, dst_port)))
}

enum SyncHttpParsed<'a> {
    ReplyAndClose(&'static [u8]),
    Connect {
        account_id: AccountId,
        target: TargetHost,
        dst_port: u16,
        parsed_len: usize,
    },
    Forward {
        account_id: AccountId,
        target: TargetHost,
        dst_port: u16,
        method: &'a str,
        origin_path: &'a str,
        authority_host: &'a str,
    },
}

/// Synchronous HTTP header parser so `[httparse::EMPTY_HEADER; 64]` stays off the async state machine.
fn parse_http_request_sync<'a>(
    raw_buf: &'a [u8],
    header_end: usize,
    peer: SocketAddr,
    conn_id: u64,
    cfg: &CompiledConfig,
) -> SyncHttpParsed<'a> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let parsed_len = match req.parse(&raw_buf[..header_end]) {
        Ok(httparse::Status::Complete(len)) => len,
        _ => return SyncHttpParsed::ReplyAndClose(HTTP_400),
    };

    let (Some(method), Some(raw_path)) = (req.method, req.path) else {
        return SyncHttpParsed::ReplyAndClose(HTTP_400);
    };

    let proxy_auth = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))
        .map(|h| h.value);

    let account_id = match authenticate_http(proxy_auth, peer, conn_id, cfg) {
        Ok(id) => id,
        Err(AuthFailure::AuthRequired | AuthFailure::InvalidCredentials) => {
            return SyncHttpParsed::ReplyAndClose(HTTP_407);
        }
        Err(AuthFailure::IpNotAllowed) => {
            return SyncHttpParsed::ReplyAndClose(HTTP_403);
        }
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let Ok((target, dst_port)) = parse_authority(raw_path, None) else {
            return SyncHttpParsed::ReplyAndClose(HTTP_400);
        };
        SyncHttpParsed::Connect {
            account_id,
            target,
            dst_port,
            parsed_len,
        }
    } else {
        let host_hdr = req
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("host"))
            .and_then(|h| std::str::from_utf8(h.value).ok());

        let Ok((target, dst_port, origin_path, authority_host)) =
            parse_http_forward_target(raw_path, host_hdr)
        else {
            return SyncHttpParsed::ReplyAndClose(HTTP_400);
        };

        SyncHttpParsed::Forward {
            account_id,
            target,
            dst_port,
            method,
            origin_path,
            authority_host,
        }
    }
}

async fn establish_http(
    mut stream: TcpStream,
    peer: SocketAddr,
    conn_id: u64,
    initial: &[u8],
    cfg: &CompiledConfig,
    dns: &DnsCache,
) -> io::Result<Option<TunnelSession>> {
    let mut spill: Vec<u8> = Vec::new();
    let (raw_buf, header_end): (&[u8], usize) = if let Some(end) = find_header_end(initial) {
        (initial, end)
    } else {
        spill.reserve(4096);
        spill.extend_from_slice(initial);
        match timeout(
            cfg.connect_timeout,
            read_http_header_slow(&mut stream, &mut spill),
        )
        .await
        {
            Ok(Ok(Some(end))) => (&spill, end),
            Ok(Ok(None)) => {
                let _ = stream.write_all(HTTP_431).await;
                return Ok(None);
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                debug!(id = conn_id, src = %peer, proto = "http", "request header timed out");
                return Ok(None);
            }
        }
    };

    match parse_http_request_sync(raw_buf, header_end, peer, conn_id, cfg) {
        SyncHttpParsed::ReplyAndClose(bytes) => {
            let _ = stream.write_all(bytes).await;
            Ok(None)
        }
        SyncHttpParsed::Connect {
            account_id,
            target,
            dst_port,
            parsed_len,
        } => {
            match authorize_and_connect(
                cfg,
                dns,
                "http-connect",
                conn_id,
                peer,
                account_id,
                &target,
                dst_port,
            )
            .await
            {
                ConnectOutcome::Connected(mut upstream, resolved_dst) => {
                    stream.write_all(HTTP_200_CONNECT).await?;
                    if parsed_len < raw_buf.len() {
                        upstream.write_all(&raw_buf[parsed_len..]).await?;
                    }
                    Ok(Some(TunnelSession::new(
                        stream,
                        upstream,
                        conn_id,
                        peer,
                        "http-connect",
                        account_id,
                        target,
                        resolved_dst,
                    )))
                }
                ConnectOutcome::Blocked => {
                    let _ = stream.write_all(HTTP_403).await;
                    Ok(None)
                }
                ConnectOutcome::DnsFailed | ConnectOutcome::ConnectFailed => {
                    let _ = stream.write_all(HTTP_502).await;
                    Ok(None)
                }
            }
        }
        SyncHttpParsed::Forward {
            account_id,
            target,
            dst_port,
            method,
            origin_path,
            authority_host,
        } => {
            match authorize_and_connect(
                cfg, dns, "http", conn_id, peer, account_id, &target, dst_port,
            )
            .await
            {
                ConnectOutcome::Connected(mut upstream, resolved_dst) => {
                    let mut scratch = take_relay_buf();
                    let out_len = serialize_forwarded_http_sync(
                        raw_buf,
                        header_end,
                        method,
                        origin_path,
                        authority_host,
                        &mut scratch,
                    );
                    let write_res = upstream.write_all(&scratch[..out_len]).await;
                    put_relay_buf(scratch);
                    write_res?;
                    Ok(Some(TunnelSession::new(
                        stream,
                        upstream,
                        conn_id,
                        peer,
                        "http",
                        account_id,
                        target,
                        resolved_dst,
                    )))
                }
                ConnectOutcome::Blocked => {
                    let _ = stream.write_all(HTTP_403).await;
                    Ok(None)
                }
                ConnectOutcome::DnsFailed | ConnectOutcome::ConnectFailed => {
                    let _ = stream.write_all(HTTP_502).await;
                    Ok(None)
                }
            }
        }
    }
}

async fn read_http_header_slow(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> io::Result<Option<usize>> {
    let mut scratch_guard = HsBufGuard::acquire();
    let scratch = scratch_guard.as_mut();
    loop {
        let scan_from = buf.len().saturating_sub(3);
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Ok(None);
        }
        let max_read = scratch.len().min(MAX_HTTP_HEADER_BYTES - buf.len());
        let n = stream.read(&mut scratch[..max_read]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before end of HTTP headers",
            ));
        }
        buf.extend_from_slice(&scratch[..n]);
        if let Some(rel) = find_header_end(&buf[scan_from..]) {
            return Ok(Some(scan_from + rel));
        }
    }
}

#[inline]
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn authenticate_http(
    header: Option<&[u8]>,
    peer: SocketAddr,
    conn_id: u64,
    cfg: &CompiledConfig,
) -> Result<AccountId, AuthFailure> {
    let Some(raw) = header else {
        let res = cfg.auth.verify_anonymous(peer.ip());
        if let Err(AuthFailure::IpNotAllowed) = res {
            warn!(id = conn_id, src = %peer, proto = "http", user = "anonymous", "anonymous IP not allowed");
        }
        return res;
    };

    let Ok(s) = std::str::from_utf8(raw) else {
        warn!(id = conn_id, src = %peer, proto = "http", "non-UTF8 Proxy-Authorization header");
        return Err(AuthFailure::InvalidCredentials);
    };
    let s = s.trim();
    let Some((scheme, token)) = s.split_once(char::is_whitespace) else {
        warn!(id = conn_id, src = %peer, proto = "http", "malformed Proxy-Authorization header");
        return Err(AuthFailure::InvalidCredentials);
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        warn!(id = conn_id, src = %peer, proto = "http", scheme = %scheme, "unsupported Proxy-Authorization scheme");
        return Err(AuthFailure::InvalidCredentials);
    }

    let token = token.trim();
    let mut stack_dec = [0u8; 512];
    let heap_dec: Vec<u8>;
    let decoded: &[u8] = if token.len() <= 680 {
        let Ok(len) = BASE64.decode_slice(token, &mut stack_dec) else {
            warn!(id = conn_id, src = %peer, proto = "http", "invalid base64 in Proxy-Authorization");
            return Err(AuthFailure::InvalidCredentials);
        };
        &stack_dec[..len]
    } else {
        let Ok(v) = BASE64.decode(token) else {
            warn!(id = conn_id, src = %peer, proto = "http", "invalid base64 in Proxy-Authorization");
            return Err(AuthFailure::InvalidCredentials);
        };
        heap_dec = v;
        &heap_dec
    };

    let Ok(creds) = std::str::from_utf8(decoded) else {
        warn!(id = conn_id, src = %peer, proto = "http", "non-UTF8 credentials in Proxy-Authorization");
        return Err(AuthFailure::InvalidCredentials);
    };
    let Some((user, pass)) = creds.split_once(':') else {
        warn!(id = conn_id, src = %peer, proto = "http", "missing ':' in Basic credentials");
        return Err(AuthFailure::InvalidCredentials);
    };

    let res = cfg
        .auth
        .verify_credentials(user, pass.as_bytes(), peer.ip());
    if let Err(reason) = res {
        warn!(id = conn_id, src = %peer, proto = "http", user = %user, ?reason, "authentication failed");
    }
    res
}

fn parse_authority(authority: &str, default_port: Option<u16>) -> Result<(TargetHost, u16), ()> {
    let authority = authority.trim();
    let (host_str, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let (v6, after) = rest.split_once(']').ok_or(())?;
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err(());
        };
        (v6, port)
    } else if let Some((h, p)) = authority.rsplit_once(':')
        && !h.contains(':')
    {
        (h, Some(p))
    } else {
        (authority, None)
    };

    let port = match (port_opt, default_port) {
        (Some(p), _) => {
            let parsed: u16 = p.parse().map_err(|_| ())?;
            if parsed == 0 {
                return Err(());
            }
            parsed
        }
        (None, Some(d)) => d,
        (None, None) => return Err(()),
    };

    let host = TargetHost::parse(host_str).map_err(|_| ())?;
    Ok((host, port))
}

fn parse_http_forward_target<'a>(
    raw_path: &'a str,
    host_hdr: Option<&'a str>,
) -> Result<(TargetHost, u16, &'a str, &'a str), ()> {
    if let Some(rest) = strip_ascii_prefix_ignore_case(raw_path, "http://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (target, port) = parse_authority(authority, Some(80))?;
        Ok((target, port, path, authority))
    } else if raw_path.starts_with('/') {
        let authority = host_hdr.ok_or(())?.trim();
        let (target, port) = parse_authority(authority, Some(80))?;
        Ok((target, port, raw_path, authority))
    } else {
        Err(())
    }
}

#[inline]
fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

#[inline]
fn is_in_connection_header(headers: &[httparse::Header<'_>], target_name: &str) -> bool {
    headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("connection"))
        .filter_map(|h| std::str::from_utf8(h.value).ok())
        .flat_map(|v| v.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case(target_name))
}

fn serialize_forwarded_http_sync(
    raw_buf: &[u8],
    header_end: usize,
    method: &str,
    origin_path: &str,
    authority_host: &str,
    out: &mut [u8; RELAY_BUF_SIZE],
) -> usize {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let parsed_len = match req.parse(&raw_buf[..header_end]) {
        Ok(httparse::Status::Complete(len)) => len,
        _ => header_end,
    };

    let mut pos = 0usize;
    let mut push = |bytes: &[u8]| {
        let end = pos + bytes.len();
        out[pos..end].copy_from_slice(bytes);
        pos = end;
    };

    push(method.as_bytes());
    push(b" ");
    push(origin_path.as_bytes());
    push(b" HTTP/1.1\r\n");

    let hdrs: &[httparse::Header<'_>] = req.headers;
    let has_conn_hdr = hdrs
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("connection"));

    let mut has_host = false;
    for h in hdrs {
        let name = h.name;
        if name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("keep-alive")
            || name.eq_ignore_ascii_case("te")
            || name.eq_ignore_ascii_case("trailer")
            || name.eq_ignore_ascii_case("upgrade")
            || (has_conn_hdr && is_in_connection_header(hdrs, name))
        {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        push(name.as_bytes());
        push(b": ");
        push(h.value);
        push(b"\r\n");
    }

    if !has_host {
        push(b"Host: ");
        push(authority_host.as_bytes());
        push(b"\r\n");
    }
    push(b"Connection: close\r\n\r\n");

    let tail = &raw_buf[parsed_len..];
    if !tail.is_empty() {
        push(tail);
    }
    pos
}

#[allow(clippy::too_many_arguments)]
async fn authorize_and_connect(
    cfg: &CompiledConfig,
    dns: &DnsCache,
    proto: &'static str,
    conn_id: u64,
    peer: SocketAddr,
    account_id: AccountId,
    target: &TargetHost,
    dst_port: u16,
) -> ConnectOutcome {
    let account_name = cfg.auth.account_name(account_id);

    // 1. Pre-DNS Input Chain
    let in_dec = cfg.input.eval_input(peer.ip(), peer.port(), account_id);
    if in_dec.action == Action::Drop {
        if in_dec.log {
            log_decision(
                conn_id,
                "input",
                in_dec,
                proto,
                account_name,
                peer,
                None,
                dst_port,
                target,
            );
        }
        return ConnectOutcome::Blocked;
    }
    if in_dec.log {
        log_decision(
            conn_id,
            "input",
            in_dec,
            proto,
            account_name,
            peer,
            None,
            dst_port,
            target,
        );
    }

    // 2. Controlled DNS Resolution (bounded 5s singleflight cache; Output ACL runs on every IP)
    let mut single_ip = [IpAddr::V4(Ipv4Addr::UNSPECIFIED); 1];
    let cached_ips: Arc<[IpAddr]>;
    let candidates: &[IpAddr] = match target {
        TargetHost::Ip(ip) => {
            single_ip[0] = canonical_ip(*ip);
            &single_ip
        }
        TargetHost::Domain(domain) => {
            let domain_str = domain.as_str();
            if let Some(hit) = dns.get(domain_str) {
                cached_ips = hit;
                &cached_ips
            } else {
                let _miss_guard = dns.miss_lock(domain_str).lock().await;
                if let Some(hit) = dns.get(domain_str) {
                    cached_ips = hit;
                    &cached_ips
                } else {
                    trace!(
                        id = conn_id,
                        proto,
                        domain = domain_str,
                        dst_port,
                        "resolving target domain"
                    );
                    match timeout(cfg.connect_timeout, lookup_host((domain_str, dst_port))).await {
                        Ok(Ok(addrs)) => {
                            let mut ips = Vec::with_capacity(4);
                            for addr in addrs {
                                let ip = canonical_ip(addr.ip());
                                if !ips.contains(&ip) {
                                    ips.push(ip);
                                }
                            }
                            if ips.is_empty() {
                                debug!(
                                    id = conn_id,
                                    proto,
                                    domain = domain_str,
                                    "DNS returned no addresses"
                                );
                                return ConnectOutcome::DnsFailed;
                            }
                            let arc_ips: Arc<[IpAddr]> = ips.into();
                            dns.insert(domain_str, arc_ips.clone());
                            cached_ips = arc_ips;
                            &cached_ips
                        }
                        Ok(Err(e)) => {
                            debug!(id = conn_id, proto, domain = domain_str, error = %e, "DNS lookup failed");
                            return ConnectOutcome::DnsFailed;
                        }
                        Err(_) => {
                            debug!(
                                id = conn_id,
                                proto,
                                domain = domain_str,
                                "DNS lookup timed out"
                            );
                            return ConnectOutcome::DnsFailed;
                        }
                    }
                }
            }
        }
    };

    // 3. Post-DNS Output Chain + Immediate Connect for single-IP fast path
    if candidates.len() == 1 {
        let ip = candidates[0];
        let out_dec = cfg
            .output
            .eval_output(peer.ip(), peer.port(), ip, dst_port, account_id);
        if out_dec.action == Action::Drop {
            if out_dec.log {
                log_decision(
                    conn_id,
                    "output",
                    out_dec,
                    proto,
                    account_name,
                    peer,
                    Some(ip),
                    dst_port,
                    target,
                );
            }
            return ConnectOutcome::Blocked;
        }
        let dst_addr = SocketAddr::new(ip, dst_port);
        return match timeout(cfg.connect_timeout, TcpStream::connect(dst_addr)).await {
            Ok(Ok(upstream)) => {
                let _ = upstream.set_nodelay(true);
                if out_dec.log {
                    log_decision(
                        conn_id,
                        "output",
                        out_dec,
                        proto,
                        account_name,
                        peer,
                        Some(ip),
                        dst_port,
                        target,
                    );
                }
                ConnectOutcome::Connected(upstream, dst_addr)
            }
            Ok(Err(e)) => {
                debug!(id = conn_id, proto, dst = %dst_addr, error = %e, "upstream connect failed");
                ConnectOutcome::ConnectFailed
            }
            Err(_) => {
                debug!(id = conn_id, proto, dst = %dst_addr, "upstream connect timed out");
                ConnectOutcome::ConnectFailed
            }
        };
    }

    // Multi-record DNS evaluation
    let mut allowed: Vec<(IpAddr, Decision<'_>)> = Vec::with_capacity(candidates.len());
    let mut first_drop: Option<(IpAddr, Decision<'_>)> = None;

    for &ip in candidates {
        let out_dec = cfg
            .output
            .eval_output(peer.ip(), peer.port(), ip, dst_port, account_id);
        match out_dec.action {
            Action::Accept => allowed.push((ip, out_dec)),
            Action::Drop => {
                if first_drop.is_none() {
                    first_drop = Some((ip, out_dec));
                } else if out_dec.log {
                    debug!(
                        id = conn_id,
                        chain = "output",
                        proto,
                        account = account_name,
                        src = %peer,
                        dst = %SocketAddr::new(ip, dst_port),
                        target = %target,
                        "filtered disallowed resolved address"
                    );
                }
            }
        }
    }

    if allowed.is_empty() {
        if let Some((ip, dec)) = first_drop
            && dec.log
        {
            log_decision(
                conn_id,
                "output",
                dec,
                proto,
                account_name,
                peer,
                Some(ip),
                dst_port,
                target,
            );
        }
        return ConnectOutcome::Blocked;
    }

    if let Some((dropped_ip, dec)) = first_drop
        && dec.log
    {
        log_decision(
            conn_id,
            "output",
            dec,
            proto,
            account_name,
            peer,
            Some(dropped_ip),
            dst_port,
            target,
        );
    }

    for (ip, dec) in allowed {
        let dst_addr = SocketAddr::new(ip, dst_port);
        match timeout(cfg.connect_timeout, TcpStream::connect(dst_addr)).await {
            Ok(Ok(upstream)) => {
                let _ = upstream.set_nodelay(true);
                if dec.log {
                    log_decision(
                        conn_id,
                        "output",
                        dec,
                        proto,
                        account_name,
                        peer,
                        Some(ip),
                        dst_port,
                        target,
                    );
                }
                return ConnectOutcome::Connected(upstream, dst_addr);
            }
            Ok(Err(e)) => {
                debug!(id = conn_id, proto, dst = %dst_addr, error = %e, "upstream connect attempt failed");
            }
            Err(_) => {
                debug!(id = conn_id, proto, dst = %dst_addr, "upstream connect attempt timed out");
            }
        }
    }

    ConnectOutcome::ConnectFailed
}

#[allow(clippy::too_many_arguments)]
fn log_decision(
    conn_id: u64,
    chain: &'static str,
    dec: Decision<'_>,
    proto: &'static str,
    account: &str,
    src: SocketAddr,
    dst_ip: Option<IpAddr>,
    dst_port: u16,
    target: &TargetHost,
) {
    let rule_label = match (dec.rule_index, dec.rule_name) {
        (Some(idx), Some(name)) => format!("#{idx}:{name}"),
        (Some(idx), None) => format!("#{idx}"),
        (None, _) => "default".to_string(),
    };
    let dst_display = match dst_ip {
        Some(ip) => SocketAddr::new(ip, dst_port).to_string(),
        None => format!("{target}:{dst_port}"),
    };

    match dec.action {
        Action::Drop => {
            warn!(
                id = conn_id,
                chain,
                action = "drop",
                rule = %rule_label,
                proto,
                account,
                src = %src,
                dst = %dst_display,
                target = %target,
                "packet dropped by ruleset"
            );
        }
        Action::Accept => {
            info!(
                id = conn_id,
                chain,
                action = "accept",
                rule = %rule_label,
                proto,
                account,
                src = %src,
                dst = %dst_display,
                target = %target,
                "connection accepted by ruleset"
            );
        }
    }
}

/// Opportunistic zero-allocation one-way pipe: borrows a worker thread-local 64 KiB
/// L2-hot scratch buffer during active poll cycles and immediately releases it when
/// empty (`pos == cap`), holding a buffer across `Poll::Pending` only under socket
/// write backpressure (`pos < cap`).
struct ZeroAllocHalfPipe {
    held: Option<Box<[u8; RELAY_BUF_SIZE]>>,
    pos: usize,
    cap: usize,
    read_done: bool,
    done: bool,
    amt: u64,
}

impl ZeroAllocHalfPipe {
    #[inline]
    const fn new() -> Self {
        Self {
            held: None,
            pos: 0,
            cap: 0,
            read_done: false,
            done: false,
            amt: 0,
        }
    }

    #[inline]
    fn touch(active: &AtomicBool) {
        if !active.load(Ordering::Relaxed) {
            active.store(true, Ordering::Relaxed);
        }
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
        active: &AtomicBool,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        if self.done {
            return Poll::Ready(Ok(()));
        }

        let mut buf = match self.held.take() {
            Some(b) => b,
            None => take_relay_buf(),
        };

        loop {
            while self.pos < self.cap {
                match writer.as_mut().poll_write(cx, &buf[self.pos..self.cap]) {
                    Poll::Pending => {
                        self.held = Some(buf);
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        put_relay_buf(buf);
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(0)) => {
                        put_relay_buf(buf);
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into tunnel",
                        )));
                    }
                    Poll::Ready(Ok(w)) => {
                        self.pos += w;
                        self.amt += w as u64;
                        Self::touch(active);
                    }
                }
            }

            if self.read_done {
                match writer.as_mut().poll_flush(cx) {
                    Poll::Pending => {
                        put_relay_buf(buf);
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        put_relay_buf(buf);
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(())) => {}
                }
                match writer.as_mut().poll_shutdown(cx) {
                    Poll::Pending => {
                        put_relay_buf(buf);
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        put_relay_buf(buf);
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(())) => {
                        put_relay_buf(buf);
                        self.done = true;
                        return Poll::Ready(Ok(()));
                    }
                }
            }

            let mut rbuf = ReadBuf::new(&mut *buf);
            match reader.as_mut().poll_read(cx, &mut rbuf) {
                Poll::Pending => {
                    put_relay_buf(buf);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    put_relay_buf(buf);
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        self.read_done = true;
                    } else {
                        self.pos = 0;
                        self.cap = n;
                        Self::touch(active);
                    }
                }
            }
        }
    }
}

impl Drop for ZeroAllocHalfPipe {
    #[inline]
    fn drop(&mut self) {
        if let Some(buf) = self.held.take() {
            put_relay_buf(buf);
        }
    }
}

async fn copy_bidirectional_zero_alloc(
    mut client: TcpStream,
    mut upstream: TcpStream,
    active: &AtomicBool,
) -> io::Result<(u64, u64)> {
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let mut c_to_u = ZeroAllocHalfPipe::new();
    let mut u_to_c = ZeroAllocHalfPipe::new();

    poll_fn(|cx| {
        let r1 = c_to_u.poll_copy(cx, Pin::new(&mut cr), Pin::new(&mut uw), active)?;
        let r2 = u_to_c.poll_copy(cx, Pin::new(&mut ur), Pin::new(&mut cw), active)?;
        if r1.is_ready() && r2.is_ready() {
            Poll::Ready(Ok((c_to_u.amt, u_to_c.amt)))
        } else {
            Poll::Pending
        }
    })
    .await
}

async fn relay_streams(
    session: TunnelSession,
    idle_timeout: Duration,
    cfg: &CompiledConfig,
) -> io::Result<()> {
    let TunnelSession {
        client,
        upstream,
        debug_meta,
    } = session;
    let start_time = debug_meta.is_some().then(Instant::now);
    let active = AtomicBool::new(false);

    let idle_watchdog = async {
        loop {
            tokio::time::sleep(idle_timeout).await;
            if !active.swap(false, Ordering::Relaxed) {
                return;
            }
        }
    };

    tokio::select! {
        res = copy_bidirectional_zero_alloc(client, upstream, &active) => {
            let (tx_bytes, rx_bytes) = res?;
            if let (Some(meta), Some(t0)) = (debug_meta, start_time) {
                debug!(
                    id = meta.conn_id,
                    src = %meta.peer,
                    proto = meta.proto,
                    account = cfg.auth.account_name(meta.account_id),
                    target = %meta.target,
                    dst = %meta.resolved_dst,
                    tx_bytes,
                    rx_bytes,
                    duration_ms = t0.elapsed().as_millis() as u64,
                    "tunnel finished"
                );
            }
            Ok(())
        }
        _ = idle_watchdog => {
            if let Some(meta) = debug_meta {
                debug!(
                    id = meta.conn_id,
                    src = %meta.peer,
                    proto = meta.proto,
                    account = cfg.auth.account_name(meta.account_id),
                    target = %meta.target,
                    dst = %meta.resolved_dst,
                    idle_secs = idle_timeout.as_secs(),
                    "closing idle tunnel"
                );
            }
            Ok(())
        }
    }
}
