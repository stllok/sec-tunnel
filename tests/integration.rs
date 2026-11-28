use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use sec_tunnel::config::CompiledConfig;
use sec_tunnel::proxy::run_with_listener;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

async fn spawn_http_inspect_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let leaked_auth = req.to_ascii_lowercase().contains("proxy-authorization");
                let body = if leaked_auth { "LEAKED" } else { "CLEAN_OK" };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

async fn spawn_echo_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_proxy(toml_cfg: &str) -> (std::net::SocketAddr, watch::Sender<bool>) {
    let cfg = Arc::new(CompiledConfig::from_toml_str(toml_cfg).unwrap());
    let listener = TcpListener::bind(cfg.listen).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = run_with_listener(listener, cfg, &mut rx).await;
    });
    (addr, tx)
}

fn basic_header(user: &str, pass: &str) -> String {
    let tok = BASE64.encode(format!("{user}:{pass}"));
    format!("Proxy-Authorization: Basic {tok}\r\n")
}

#[test]
fn sample_config_compiles() {
    let cfg = CompiledConfig::from_file(Path::new("config.example.toml"))
        .expect("config.example.toml must compile cleanly");
    assert_eq!(cfg.input.rules.len(), 1);
    assert_eq!(cfg.output.rules.len(), 4);
}

#[tokio::test]
async fn full_proxy_auth_chains_and_protocols() {
    let http_srv = spawn_http_inspect_server().await;
    let echo_ok = spawn_echo_server().await;
    let echo_blocked = spawn_echo_server().await;

    let cfg_toml = format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        connect_timeout_secs = 5
        idle_timeout_secs = 10

        [log]
        level = "warn"

        [auth]
        require_auth = true

        [[auth.accounts]]
        username = "app_ok"
        password = "pw1"
        allow_ips = "127.0.0.0/8"

        [[auth.accounts]]
        username = "app_wrong_ip"
        password = "pw2"
        allow_ips = "10.99.0.0/16"

        [[auth.accounts]]
        username = "app_in_drop"
        password = "pw3"
        allow_ips = "127.0.0.0/8"

        [input]
        default_action = "drop"
        log_default_drop = false

        [[input.rules]]
        action = "accept"
        srcip = "127.0.0.1"
        account = "!app_in_drop"

        [output]
        default_action = "drop"
        log_default_drop = true

        [[output.rules]]
        action = "accept"
        account = "app_ok"
        dstip = "!127.0.0.1:{blocked_port},192.168.0.0/16"
        dstport = "{http_port},{echo_port},{blocked_port}"
        "#,
        blocked_port = echo_blocked.port(),
        http_port = http_srv.port(),
        echo_port = echo_ok.port(),
    );

    let (proxy_addr, _shutdown) = spawn_proxy(&cfg_toml).await;

    // 1. Missing auth -> 407
    {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!("GET http://{http_srv}/test HTTP/1.1\r\nHost: {http_srv}\r\n\r\n");
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 407 "), "got: {resp}");
    }

    // 2. Account IP allowlist mismatch -> 403
    {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://{http_srv}/test HTTP/1.1\r\nHost: {http_srv}\r\n{}\r\n",
            basic_header("app_wrong_ip", "pw2")
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 "), "got: {resp}");
    }

    // 3. Input chain drop (!app_in_drop) -> 403
    {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT {echo_ok} HTTP/1.1\r\nHost: {echo_ok}\r\n{}\r\n",
            basic_header("app_in_drop", "pw3")
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 "), "got: {resp}");
    }

    // 4. Plain HTTP forward with valid auth -> 200 OK + Proxy-Authorization stripped
    {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://{http_srv}/hello HTTP/1.1\r\nHost: {http_srv}\r\n{}\r\n",
            basic_header("app_ok", "pw1")
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.ends_with("CLEAN_OK"), "got: {resp}");
    }

    // 5. HTTP CONNECT tunnel -> 200 + bidirectional echo
    {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT {echo_ok} HTTP/1.1\r\nHost: {echo_ok}\r\n{}\r\n",
            basic_header("app_ok", "pw1")
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut hdr = [0u8; 64];
        let n = c.read(&mut hdr).await.unwrap();
        assert!(
            std::str::from_utf8(&hdr[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200 ")
        );
        c.write_all(b"ping-https-tunnel").await.unwrap();
        let mut pong = [0u8; 17];
        c.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"ping-https-tunnel");
    }

    // 6. Output chain ip:port negation block (127.0.0.1:blocked_port) -> HTTP 403 & SOCKS5 0x02
    {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT {echo_blocked} HTTP/1.1\r\nHost: {echo_blocked}\r\n{}\r\n",
            basic_header("app_ok", "pw1")
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 "), "got: {resp}");
    }

    // 7. SOCKS5 with RFC1929 auth: allowed target succeeds, blocked ip:port returns 0x02
    {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        // Greeting: VER=5, NMETHODS=1, METHOD=0x02 (user/pass)
        c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut sel = [0u8; 2];
        c.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel, [0x05, 0x02]);

        // RFC1929: VER=1, ULEN=6 "app_ok", PLEN=3 "pw1"
        c.write_all(b"\x01\x06app_ok\x03pw1").await.unwrap();
        let mut auth_rep = [0u8; 2];
        c.read_exact(&mut auth_rep).await.unwrap();
        assert_eq!(auth_rep, [0x01, 0x00]);

        // CONNECT 127.0.0.1:echo_ok
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_ok.port().to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        c.write_all(b"socks5-payload").await.unwrap();
        let mut echoed = [0u8; 14];
        c.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"socks5-payload");
    }

    {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut sel = [0u8; 2];
        c.read_exact(&mut sel).await.unwrap();
        c.write_all(b"\x01\x06app_ok\x03pw1").await.unwrap();
        let mut auth_rep = [0u8; 2];
        c.read_exact(&mut auth_rep).await.unwrap();
        assert_eq!(auth_rep, [0x01, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_blocked.port().to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x02, "expected ruleset denial 0x02");
    }
}

#[tokio::test]
async fn post_dns_blocks_private_domain_and_anonymous_mode() {
    let echo = spawn_echo_server().await;

    // Anonymous mode enabled, but Output blocks loopback/private IPs even when requested via "localhost" domain!
    let cfg_toml = r#"
        [server]
        listen = "127.0.0.1:0"

        [auth]
        require_auth = false
        anonymous_allow_ips = "127.0.0.0/8"

        [input]
        default_action = "drop"
        [[input.rules]]
        action = "accept"
        account = "anonymous"

        [output]
        default_action = "drop"
        [[output.rules]]
        action = "accept"
        dstip = "!127.0.0.0/8,::1/128,10.0.0.0/8,192.168.0.0/16"
    "#;

    let (proxy_addr, _shutdown) = spawn_proxy(cfg_toml).await;

    // HTTP CONNECT to "localhost" resolves to 127.0.0.1 / ::1 -> must be dropped post-DNS!
    {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT localhost:{} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
            echo.port(),
            echo.port()
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 "), "got: {resp}");
    }

    // SOCKS5 anonymous (0x00) domain CONNECT to "localhost" -> must return 0x02 ruleset blocked!
    {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut sel = [0u8; 2];
        c.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x03, 9];
        req.extend_from_slice(b"localhost");
        req.extend_from_slice(&echo.port().to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x02);
    }
}
