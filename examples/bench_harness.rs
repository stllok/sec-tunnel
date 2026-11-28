use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use std::env;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const BULK_TOTAL: usize = 64 * 1024 * 1024; // 64 MiB per stream
static CHUNK_128K: [u8; 131_072] = [b'X'; 131_072];

#[tokio::main]
async fn main() -> io::Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("server") => run_upstream_server(&args[1..]).await,
        Some("bench") => run_bench_client(&args[1..]).await,
        _ => {
            eprintln!(
                "Usage:\n  bench_harness server <http_addr> <tcp_addr> <forbidden_addr>\n  bench_harness bench <mode> <proxy_or_target> <target_host_port> <user:pass> <concurrency> <secs_or_streams>"
            );
            std::process::exit(2);
        }
    }
}

async fn run_upstream_server(args: &[String]) -> io::Result<()> {
    let http_addr: SocketAddr = args
        .first()
        .map_or("0.0.0.0:18080", String::as_str)
        .parse()
        .unwrap();
    let tcp_addr: SocketAddr = args
        .get(1)
        .map_or("0.0.0.0:18081", String::as_str)
        .parse()
        .unwrap();
    let forbidden_addr: SocketAddr = args
        .get(2)
        .map_or("0.0.0.0:18082", String::as_str)
        .parse()
        .unwrap();

    let http_l = TcpListener::bind(http_addr).await?;
    let tcp_l = TcpListener::bind(tcp_addr).await?;
    let forb_l = TcpListener::bind(forbidden_addr).await?;
    let forbidden_hits = Arc::new(AtomicU64::new(0));

    println!("UPSTREAM READY http={http_addr} tcp={tcp_addr} forbidden={forbidden_addr}");

    let fh = forbidden_hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, peer)) = forb_l.accept().await {
            let count = fh.fetch_add(1, Ordering::Relaxed) + 1;
            eprintln!("SECURITY VIOLATION: forbidden listener hit #{count} from {peer}");
            let _ = s.write_all(b"FORBIDDEN_REACHED\n").await;
        }
    });

    let fh_report = forbidden_hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = http_l.accept().await {
            let fh_inner = fh_report.clone();
            tokio::spawn(async move {
                let _ = s.set_nodelay(true);
                let mut buf = [0u8; 2048];
                let mut filled = 0usize;
                loop {
                    let Ok(n) = s.read(&mut buf[filled..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    filled += n;
                    if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") || filled == buf.len() {
                        break;
                    }
                }
                let req = std::str::from_utf8(&buf[..filled]).unwrap_or("");
                if req.to_ascii_lowercase().contains("proxy-authorization:") {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 6\r\nConnection: close\r\n\r\nLEAKED",
                        )
                        .await;
                    return;
                }
                if req.starts_with("GET /bulk64m ") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {BULK_TOTAL}\r\nConnection: close\r\n\r\n"
                    );
                    if s.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut rem = BULK_TOTAL;
                    while rem > 0 {
                        let step = rem.min(CHUNK_128K.len());
                        if s.write_all(&CHUNK_128K[..step]).await.is_err() {
                            return;
                        }
                        rem -= step;
                    }
                } else if req.starts_with("GET /forbidden_hits ") {
                    let body = format!("{}", fh_inner.load(Ordering::Relaxed));
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .await;
                }
            });
        }
    });

    loop {
        let (mut s, _) = tcp_l.accept().await?;
        tokio::spawn(async move {
            let _ = s.set_nodelay(true);
            let Ok(cmd) = s.read_u8().await else { return };
            match cmd {
                b'P' => {
                    let mut payload = [0u8; 15];
                    if s.read_exact(&mut payload).await.is_ok() {
                        let _ = s.write_all(b"PONG_1234567890\n").await;
                    }
                }
                b'B' => {
                    let mut rem = BULK_TOTAL;
                    while rem > 0 {
                        let step = rem.min(CHUNK_128K.len());
                        if s.write_all(&CHUNK_128K[..step]).await.is_err() {
                            return;
                        }
                        rem -= step;
                    }
                }
                _ => {
                    let mut buf = [0u8; 16384];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
}

async fn run_bench_client(args: &[String]) -> io::Result<()> {
    let mode = args[0].as_str();
    let proxy_addr: SocketAddr = args[1].parse().expect("invalid proxy/target socket addr");
    let target = args[2].clone();
    let creds = args[3].clone();
    let concurrency: usize = args[4].parse().unwrap();
    let param: u64 = args[5].parse().unwrap();

    let (user, pass) = creds
        .split_once(':')
        .map(|(u, p)| (u.to_string(), p.to_string()))
        .unwrap_or_default();
    let basic_b64 = BASE64.encode(&creds);

    if mode.ends_with("-bulk") {
        let streams = concurrency;
        let rounds = param.max(1) as usize;
        let start = Instant::now();
        let mut handles = Vec::with_capacity(streams);
        for _ in 0..streams {
            let mode_s = mode.to_string();
            let target_s = target.clone();
            let user_s = user.clone();
            let pass_s = pass.clone();
            let basic_s = basic_b64.clone();
            handles.push(tokio::spawn(async move {
                let mut bytes = 0u64;
                for _ in 0..rounds {
                    bytes += match mode_s.as_str() {
                        "direct-bulk" => direct_bulk(proxy_addr).await?,
                        "http-bulk" => http_bulk(proxy_addr, &target_s, &basic_s).await?,
                        "connect-bulk" => connect_bulk(proxy_addr, &target_s, &basic_s).await?,
                        "socks5-bulk" => {
                            socks5_bulk(proxy_addr, &target_s, &user_s, &pass_s).await?
                        }
                        other => panic!("unknown mode {other}"),
                    };
                }
                Ok::<u64, io::Error>(bytes)
            }));
        }
        let mut total_bytes = 0u64;
        for h in handles {
            total_bytes += h.await.unwrap()?;
        }
        let elapsed = start.elapsed().as_secs_f64();
        let mib_s = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed;
        let gbps = (total_bytes as f64 * 8.0 / 1e9) / elapsed;
        println!(
            "RESULT mode={mode} streams={streams} rounds={rounds} total_mib={:.1} secs={:.3} mib_s={:.2} gbps={:.3}",
            total_bytes as f64 / (1024.0 * 1024.0),
            elapsed,
            mib_s,
            gbps
        );
        return Ok(());
    }

    // CPS / Latency benchmark
    let stop = Arc::new(AtomicBool::new(false));
    let errors = Arc::new(AtomicU64::new(0));
    let start = Instant::now();

    let stop_timer = stop.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(param)).await;
        stop_timer.store(true, Ordering::Relaxed);
    });

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let stop_c = stop.clone();
        let err_c = errors.clone();
        let mode_s = mode.to_string();
        let target_s = target.clone();
        let user_s = user.clone();
        let pass_s = pass.clone();
        let basic_s = basic_b64.clone();
        handles.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(8192);
            while !stop_c.load(Ordering::Relaxed) {
                let t0 = Instant::now();
                let res = match mode_s.as_str() {
                    "direct-cps" => direct_ping(proxy_addr).await,
                    "http-cps" => http_ping(proxy_addr, &target_s, &basic_s).await,
                    "connect-cps" => connect_ping(proxy_addr, &target_s, &basic_s).await,
                    "socks5-cps" => {
                        socks5_ping(proxy_addr, &target_s, &user_s, &pass_s, false).await
                    }
                    "socks5h-cps" => {
                        socks5_ping(proxy_addr, &target_s, &user_s, &pass_s, true).await
                    }
                    other => panic!("unknown mode {other}"),
                };
                match res {
                    Ok(()) => lats.push(t0.elapsed().as_micros() as u64),
                    Err(_) => {
                        err_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            lats
        }));
    }

    let mut all_lats = Vec::new();
    for h in handles {
        all_lats.extend(h.await.unwrap());
    }
    let elapsed = start.elapsed().as_secs_f64();
    all_lats.sort_unstable();
    let ops = all_lats.len();
    let errs = errors.load(Ordering::Relaxed);
    let rps = ops as f64 / elapsed;
    let pct = |p: f64| -> u64 {
        if ops == 0 {
            0
        } else {
            let idx = ((ops as f64 * p) as usize).min(ops - 1);
            all_lats[idx]
        }
    };
    println!(
        "RESULT mode={mode} c={concurrency} ops={ops} errs={errs} rps={:.1} p50_us={} p95_us={} p99_us={}",
        rps,
        pct(0.50),
        pct(0.95),
        pct(0.99)
    );
    Ok(())
}

async fn drain_exact(s: &mut TcpStream, mut rem: usize) -> io::Result<u64> {
    let mut buf = vec![0u8; 65536];
    let total = rem as u64;
    while rem > 0 {
        let cap = rem.min(buf.len());
        let n = s.read(&mut buf[..cap]).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short bulk"));
        }
        rem -= n;
    }
    Ok(total)
}

async fn direct_ping(target: SocketAddr) -> io::Result<()> {
    let mut s = TcpStream::connect(target).await?;
    let _ = s.set_nodelay(true);
    s.write_all(b"PPING_1234567890").await?;
    let mut resp = [0u8; 16];
    s.read_exact(&mut resp).await?;
    Ok(())
}

async fn direct_bulk(target: SocketAddr) -> io::Result<u64> {
    let mut s = TcpStream::connect(target).await?;
    let _ = s.set_nodelay(true);
    s.write_all(b"B").await?;
    drain_exact(&mut s, BULK_TOTAL).await
}

async fn http_ping(proxy: SocketAddr, target: &str, basic_b64: &str) -> io::Result<()> {
    let mut s = TcpStream::connect(proxy).await?;
    let _ = s.set_nodelay(true);
    let req = format!(
        "GET http://{target}/ping HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {basic_b64}\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut buf = [0u8; 256];
    let mut n = 0;
    loop {
        let r = s.read(&mut buf[n..]).await?;
        if r == 0 {
            break;
        }
        n += r;
        if buf[..n].ends_with(b"OK") {
            break;
        }
    }
    if !buf[..n].starts_with(b"HTTP/1.1 200") {
        return Err(io::Error::other("non-200"));
    }
    Ok(())
}

async fn http_bulk(proxy: SocketAddr, target: &str, basic_b64: &str) -> io::Result<u64> {
    let mut s = TcpStream::connect(proxy).await?;
    let _ = s.set_nodelay(true);
    let req = format!(
        "GET http://{target}/bulk64m HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {basic_b64}\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut hdr = Vec::with_capacity(256);
    let mut scratch = [0u8; 512];
    let body_already = loop {
        let n = s.read(&mut scratch).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof in hdr"));
        }
        hdr.extend_from_slice(&scratch[..n]);
        if let Some(pos) = hdr.windows(4).position(|w| w == b"\r\n\r\n") {
            if !hdr.starts_with(b"HTTP/1.1 200") {
                return Err(io::Error::other("non-200 bulk"));
            }
            break hdr.len() - (pos + 4);
        }
    };
    drain_exact(&mut s, BULK_TOTAL - body_already).await?;
    Ok(BULK_TOTAL as u64)
}

async fn open_connect_tunnel(
    proxy: SocketAddr,
    target: &str,
    basic_b64: &str,
) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await?;
    let _ = s.set_nodelay(true);
    let req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {basic_b64}\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut buf = [0u8; 128];
    let mut n = 0;
    loop {
        let r = s.read(&mut buf[n..]).await?;
        if r == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connect eof"));
        }
        n += r;
        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    if !buf[..n].starts_with(b"HTTP/1.1 200") {
        return Err(io::Error::other("CONNECT non-200"));
    }
    Ok(s)
}

async fn connect_ping(proxy: SocketAddr, target: &str, basic_b64: &str) -> io::Result<()> {
    let mut s = open_connect_tunnel(proxy, target, basic_b64).await?;
    s.write_all(b"PPING_1234567890").await?;
    let mut resp = [0u8; 16];
    s.read_exact(&mut resp).await?;
    Ok(())
}

async fn connect_bulk(proxy: SocketAddr, target: &str, basic_b64: &str) -> io::Result<u64> {
    let mut s = open_connect_tunnel(proxy, target, basic_b64).await?;
    s.write_all(b"B").await?;
    drain_exact(&mut s, BULK_TOTAL).await
}

async fn open_socks5_tunnel(
    proxy: SocketAddr,
    target: &str,
    user: &str,
    pass: &str,
    domain_mode: bool,
) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await?;
    let _ = s.set_nodelay(true);

    // Greeting
    s.write_all(&[0x05, 0x01, 0x02]).await?;
    let mut sel = [0u8; 2];
    s.read_exact(&mut sel).await?;
    if sel != [0x05, 0x02] {
        return Err(io::Error::other("socks5 bad method"));
    }

    // Auth
    let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
    auth.push(0x01);
    auth.push(user.len() as u8);
    auth.extend_from_slice(user.as_bytes());
    auth.push(pass.len() as u8);
    auth.extend_from_slice(pass.as_bytes());
    s.write_all(&auth).await?;
    let mut arep = [0u8; 2];
    s.read_exact(&mut arep).await?;
    if arep != [0x01, 0x00] {
        return Err(io::Error::other("socks5 auth rejected"));
    }

    let (host, port_s) = target.rsplit_once(':').unwrap();
    let port: u16 = port_s.parse().unwrap();
    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if !domain_mode && let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else {
        req.push(0x03);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;

    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await?;
    if rep[1] != 0x00 {
        return Err(io::Error::other("socks5 connect rejected"));
    }
    Ok(s)
}

async fn socks5_ping(
    proxy: SocketAddr,
    target: &str,
    user: &str,
    pass: &str,
    domain_mode: bool,
) -> io::Result<()> {
    let mut s = open_socks5_tunnel(proxy, target, user, pass, domain_mode).await?;
    s.write_all(b"PPING_1234567890").await?;
    let mut resp = [0u8; 16];
    s.read_exact(&mut resp).await?;
    Ok(())
}

async fn socks5_bulk(proxy: SocketAddr, target: &str, user: &str, pass: &str) -> io::Result<u64> {
    let mut s = open_socks5_tunnel(proxy, target, user, pass, false).await?;
    s.write_all(b"B").await?;
    drain_exact(&mut s, BULK_TOTAL).await
}
