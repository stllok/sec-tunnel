use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use sec_tunnel::config::CompiledConfig;
use sec_tunnel::proxy::run_with_listener;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

struct CountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn steady_state_zero_buffer_allocations() {
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = up_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if buf[..n].starts_with(b"GET ") {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .await;
                } else {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let cfg_toml = format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [log]
        level = "info"
        [[auth.accounts]]
        username = "u"
        password = "p"
        [[input.rules]]
        action = "accept"
        [[output.rules]]
        action = "accept"
        dstport = "{}"
        "#,
        up_addr.port()
    );

    let cfg = Arc::new(CompiledConfig::from_toml_str(&cfg_toml).unwrap());
    let listener = TcpListener::bind(cfg.listen).await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (_tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = run_with_listener(listener, cfg, &mut rx).await;
    });

    let auth_b64 = BASE64.encode("u:p");
    let http_req = format!(
        "GET http://{up_addr}/ping HTTP/1.1\r\nHost: {up_addr}\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
    );

    // Warm up worker thread-local 64 KiB scratch buffers and DNS cache ("localhost")
    for _ in 0..8 {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(http_req.as_bytes()).await.unwrap();
        let mut out = [0u8; 128];
        let _ = c.read(&mut out).await.unwrap();

        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut r2 = [0u8; 2];
        s.read_exact(&mut r2).await.unwrap();
        s.write_all(b"\x01\x01u\x01p").await.unwrap();
        s.read_exact(&mut r2).await.unwrap();
        let mut sreq = vec![0x05, 0x01, 0x00, 0x03, 9];
        sreq.extend_from_slice(b"localhost");
        sreq.extend_from_slice(&up_addr.port().to_be_bytes());
        s.write_all(&sreq).await.unwrap();
        let mut r10 = [0u8; 10];
        s.read_exact(&mut r10).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        s.read_exact(&mut r2).await.unwrap();
    }

    // Measure 100 full HTTP forward + SOCKS5h domain roundtrips (includes client + mock server + proxy in same process!)
    let mut sreq = [0u8; 16];
    sreq[..5].copy_from_slice(&[0x05, 0x01, 0x00, 0x03, 9]);
    sreq[5..14].copy_from_slice(b"localhost");
    sreq[14..16].copy_from_slice(&up_addr.port().to_be_bytes());

    let before_bytes = ALLOC_BYTES.load(Ordering::Relaxed);
    let before_count = ALLOC_COUNT.load(Ordering::Relaxed);

    let iters = 100usize;
    for _ in 0..iters {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(http_req.as_bytes()).await.unwrap();
        let mut out = [0u8; 128];
        let mut n = 0;
        loop {
            let r = c.read(&mut out[n..]).await.unwrap();
            if r == 0 {
                break;
            }
            n += r;
        }
        assert!(out[..n].ends_with(b"OK"));

        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut r2 = [0u8; 2];
        s.read_exact(&mut r2).await.unwrap();
        s.write_all(b"\x01\x01u\x01p").await.unwrap();
        s.read_exact(&mut r2).await.unwrap();
        s.write_all(&sreq).await.unwrap();
        let mut r10 = [0u8; 10];
        s.read_exact(&mut r10).await.unwrap();
        assert_eq!(r10[1], 0x00);
        s.write_all(b"hi").await.unwrap();
        s.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2, b"hi");
    }

    let delta_bytes = ALLOC_BYTES.load(Ordering::Relaxed) - before_bytes;
    let delta_count = ALLOC_COUNT.load(Ordering::Relaxed) - before_count;
    let bytes_per_tunnel = delta_bytes / (iters * 2);
    let allocs_per_tunnel = delta_count / (iters * 2);

    println!(
        "ZERO-ALLOC AUDIT: {allocs_per_tunnel} allocs / {bytes_per_tunnel} bytes per full e2e tunnel (client + proxy + upstream combined)"
    );
    // Previously each tunnel allocated >= 65,536+ bytes for relay/header/domain buffers;
    // now client + proxy + mock upstream combined allocate only Tokio's own task/TcpStream nodes!
    let limit = if cfg!(debug_assertions) { 6144 } else { 4608 };
    assert!(
        bytes_per_tunnel < limit,
        "expected zero relay/header/domain heap allocations (<{limit} B), got {bytes_per_tunnel} B/tunnel"
    );
}
