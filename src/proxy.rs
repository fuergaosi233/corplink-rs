/// SOCKS5 proxy server (RFC 1928)
///
/// Listens on a local port, accepts SOCKS5 CONNECT requests,
/// and forwards traffic through the WireGuard interface (via OS routing).
///
/// Also provides a basic HTTP CONNECT proxy on an optional port.
use std::net::SocketAddr;

use anyhow::{bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// SOCKS5 constants
const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_AUTH_NO_ACCEPT: u8 = 0xFF;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;
const SOCKS5_REP_SUCCESS: u8 = 0x00;
const SOCKS5_REP_GENERAL_FAILURE: u8 = 0x01;
const SOCKS5_REP_CONN_REFUSED: u8 = 0x05;
const SOCKS5_REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const SOCKS5_REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

async fn handle_socks5(mut stream: TcpStream) -> Result<()> {
    // --- Auth negotiation ---
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS5_VERSION {
        bail!("not socks5");
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if !methods.contains(&SOCKS5_AUTH_NONE) {
        stream.write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPT]).await?;
        bail!("no acceptable auth method");
    }
    stream.write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NONE]).await?;

    // --- Request ---
    let mut req_header = [0u8; 4];
    stream.read_exact(&mut req_header).await?;
    if req_header[0] != SOCKS5_VERSION {
        bail!("invalid version in request");
    }
    if req_header[1] != SOCKS5_CMD_CONNECT {
        let reply = build_reply(SOCKS5_REP_CMD_NOT_SUPPORTED, "0.0.0.0:0".parse().unwrap());
        stream.write_all(&reply).await?;
        bail!("unsupported command");
    }
    // req_header[2] is RSV (ignored)
    let atyp = req_header[3];

    let target_addr: SocketAddr = match atyp {
        SOCKS5_ATYP_IPV4 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            let mut port_buf = [0u8; 2];
            stream.read_exact(&mut port_buf).await?;
            let port = u16::from_be_bytes(port_buf);
            SocketAddr::from((addr, port))
        }
        SOCKS5_ATYP_IPV6 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            let mut port_buf = [0u8; 2];
            stream.read_exact(&mut port_buf).await?;
            let port = u16::from_be_bytes(port_buf);
            SocketAddr::from((addr, port))
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let dlen = len_buf[0] as usize;
            let mut domain_buf = vec![0u8; dlen];
            stream.read_exact(&mut domain_buf).await?;
            let domain = String::from_utf8(domain_buf)?;
            let mut port_buf = [0u8; 2];
            stream.read_exact(&mut port_buf).await?;
            let port = u16::from_be_bytes(port_buf);

            // resolve via OS (which uses our DNS proxy or system DNS)
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host(format!("{}:{}", domain, port))
                .await?
                .collect();
            if addrs.is_empty() {
                let reply = build_reply(SOCKS5_REP_GENERAL_FAILURE, "0.0.0.0:0".parse().unwrap());
                stream.write_all(&reply).await?;
                bail!("could not resolve {}", domain);
            }
            log::debug!("[socks5] resolved {} → {}", domain, addrs[0]);
            addrs[0]
        }
        _ => {
            let reply = build_reply(SOCKS5_REP_ATYP_NOT_SUPPORTED, "0.0.0.0:0".parse().unwrap());
            stream.write_all(&reply).await?;
            bail!("unsupported atyp {}", atyp);
        }
    };

    // --- Connect ---
    match TcpStream::connect(target_addr).await {
        Ok(mut upstream) => {
            let local = upstream
                .local_addr()
                .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
            let reply = build_reply(SOCKS5_REP_SUCCESS, local);
            stream.write_all(&reply).await?;
            log::debug!("[socks5] connected to {}", target_addr);
            // bidirectional copy
            let (mut cr, mut cw) = stream.split();
            let (mut ur, mut uw) = upstream.split();
            tokio::select! {
                _ = tokio::io::copy(&mut cr, &mut uw) => {},
                _ = tokio::io::copy(&mut ur, &mut cw) => {},
            }
        }
        Err(e) => {
            let code = if e.kind() == std::io::ErrorKind::ConnectionRefused {
                SOCKS5_REP_CONN_REFUSED
            } else {
                SOCKS5_REP_GENERAL_FAILURE
            };
            let reply = build_reply(code, "0.0.0.0:0".parse().unwrap());
            stream.write_all(&reply).await?;
            bail!("connect to {} failed: {}", target_addr, e);
        }
    }
    Ok(())
}

fn build_reply(rep: u8, addr: SocketAddr) -> Vec<u8> {
    let mut buf = vec![SOCKS5_VERSION, rep, 0x00];
    match addr {
        SocketAddr::V4(a) => {
            buf.push(SOCKS5_ATYP_IPV4);
            buf.extend_from_slice(&a.ip().octets());
            buf.extend_from_slice(&a.port().to_be_bytes());
        }
        SocketAddr::V6(a) => {
            buf.push(SOCKS5_ATYP_IPV6);
            buf.extend_from_slice(&a.ip().octets());
            buf.extend_from_slice(&a.port().to_be_bytes());
        }
    }
    buf
}

pub async fn run_socks5_proxy(listen_addr: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    log::info!("[socks5] Listening on {}", listen_addr);
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                log::debug!("[socks5] connection from {}", peer);
                tokio::spawn(async move {
                    if let Err(e) = handle_socks5(stream).await {
                        log::debug!("[socks5] {} error: {}", peer, e);
                    }
                });
            }
            Err(e) => {
                log::warn!("[socks5] accept error: {}", e);
            }
        }
    }
}

// ---- HTTP CONNECT proxy ----

async fn handle_http_connect(mut stream: TcpStream) -> Result<()> {
    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await?;
    let request = String::from_utf8_lossy(&buf[..n]);

    // parse CONNECT host:port
    let first_line = request.lines().next().unwrap_or("");
    // "CONNECT host:port HTTP/1.1"
    if !first_line.to_uppercase().starts_with("CONNECT ") {
        stream
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            .await?;
        bail!("not a CONNECT request");
    }
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await?;
        bail!("malformed CONNECT");
    }
    let target = parts[1];

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(target).await?.collect();
    if addrs.is_empty() {
        stream
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            .await?;
        bail!("could not resolve {}", target);
    }

    match TcpStream::connect(addrs[0]).await {
        Ok(mut upstream) => {
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            log::debug!("[http-proxy] CONNECT {} → {}", target, addrs[0]);
            let (mut cr, mut cw) = stream.split();
            let (mut ur, mut uw) = upstream.split();
            tokio::select! {
                _ = tokio::io::copy(&mut cr, &mut uw) => {},
                _ = tokio::io::copy(&mut ur, &mut cw) => {},
            }
        }
        Err(e) => {
            stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await?;
            bail!("connect to {} failed: {}", target, e);
        }
    }
    Ok(())
}

pub async fn run_http_proxy(listen_addr: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    log::info!("[http-proxy] Listening on {}", listen_addr);
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                log::debug!("[http-proxy] connection from {}", peer);
                tokio::spawn(async move {
                    if let Err(e) = handle_http_connect(stream).await {
                        log::debug!("[http-proxy] {} error: {}", peer, e);
                    }
                });
            }
            Err(e) => {
                log::warn!("[http-proxy] accept error: {}", e);
            }
        }
    }
}

/// Print Clash-compatible proxy config snippet
pub fn print_clash_proxy_config(socks5_port: u16, http_port: Option<u16>) {
    println!("# ===== Clash proxy config (copy into your Clash config) =====");
    println!("proxies:");
    println!("  - name: \"corplink\"");
    println!("    type: socks5");
    println!("    server: 127.0.0.1");
    println!("    port: {}", socks5_port);
    if let Some(hp) = http_port {
        println!("  - name: \"corplink-http\"");
        println!("    type: http");
        println!("    server: 127.0.0.1");
        println!("    port: {}", hp);
    }
    println!("# =============================================================");
}
