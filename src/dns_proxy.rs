/// DNS proxy that forwards specific domains to VPN DNS, rest to public DNS
///
/// Default domains forwarded to VPN DNS (10.8.8.18):
///   *.bytedance.com, *.byted.org, *.feishu.cn, *.larkoffice.com, *.byteintl.net
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;

const DEFAULT_VPN_DNS: &str = "10.8.8.18:53";
const DEFAULT_PUBLIC_DNS: &str = "8.8.8.8:53";
const DEFAULT_PROXY_DOMAINS: &[&str] = &[
    ".bytedance.com",
    ".byted.org",
    ".feishu.cn",
    ".larkoffice.com",
    ".byteintl.net",
    ".byteoversea.com",
    ".toutiaoapi.com",
];

/// Extract domain name from a raw DNS query packet.
/// DNS wire format: 2B txid + 2B flags + 4x2B counts + QNAME (labels) + 2B type + 2B class
fn extract_domain(packet: &[u8]) -> Option<String> {
    // minimum: 12 bytes header
    if packet.len() < 13 {
        return None;
    }
    let mut pos = 12; // skip fixed header (12 bytes)
    let mut labels = Vec::new();
    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos] as usize;
        if len == 0 {
            break;
        }
        // pointer compression not expected in queries
        if len & 0xc0 == 0xc0 {
            break;
        }
        pos += 1;
        if pos + len > packet.len() {
            return None;
        }
        labels.push(std::str::from_utf8(&packet[pos..pos + len]).ok()?.to_lowercase());
        pos += len;
    }
    if labels.is_empty() {
        return None;
    }
    Some(labels.join("."))
}

fn should_use_vpn_dns(domain: &str, proxy_domains: &[String]) -> bool {
    let domain_lower = domain.to_lowercase();
    // check user-configured domains first
    for suffix in proxy_domains {
        let s = if suffix.starts_with('.') {
            suffix.as_str()
        } else {
            suffix.as_str()
        };
        if domain_lower == s.trim_start_matches('.') || domain_lower.ends_with(s) {
            return true;
        }
    }
    // check defaults
    for suffix in DEFAULT_PROXY_DOMAINS {
        if domain_lower == suffix.trim_start_matches('.') || domain_lower.ends_with(suffix) {
            return true;
        }
    }
    false
}

pub async fn run_dns_proxy(
    listen_addr: SocketAddr,
    vpn_dns: String,
    proxy_domains: Vec<String>,
) -> anyhow::Result<()> {
    let socket = Arc::new(UdpSocket::bind(listen_addr).await?);
    log::info!("[dns-proxy] Listening on {}", listen_addr);
    log::info!("[dns-proxy] VPN DNS: {}", vpn_dns);
    log::info!("[dns-proxy] Proxy domains: {:?} + defaults", proxy_domains);

    let proxy_domains = Arc::new(proxy_domains);
    let vpn_dns = Arc::new(vpn_dns);

    let mut buf = vec![0u8; 4096];
    loop {
        let (n, client_addr) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(e) => {
                log::warn!("[dns-proxy] recv_from error: {}", e);
                continue;
            }
        };
        let packet = buf[..n].to_vec();

        // determine upstream
        let domain = extract_domain(&packet);
        let upstream: SocketAddr = if let Some(ref d) = domain {
            if should_use_vpn_dns(d, &proxy_domains) {
                log::debug!("[dns-proxy] {} → VPN DNS", d);
                match vpn_dns.as_str().parse() {
                    Ok(a) => a,
                    Err(_) => DEFAULT_VPN_DNS.parse().unwrap(),
                }
            } else {
                log::debug!("[dns-proxy] {} → public DNS", d.as_str());
                DEFAULT_PUBLIC_DNS.parse().unwrap()
            }
        } else {
            DEFAULT_PUBLIC_DNS.parse().unwrap()
        };

        let reply_sock = Arc::clone(&socket);
        tokio::spawn(async move {
            if let Err(e) = forward_dns(reply_sock, client_addr, upstream, packet).await {
                log::warn!("[dns-proxy] forward error: {}", e);
            }
        });
    }
}

async fn forward_dns(
    reply_sock: Arc<UdpSocket>,
    client_addr: SocketAddr,
    upstream: SocketAddr,
    packet: Vec<u8>,
) -> anyhow::Result<()> {
    // bind to ephemeral port for upstream
    let bind_addr: SocketAddr = if upstream.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let up_sock = UdpSocket::bind(bind_addr).await?;
    up_sock.send_to(&packet, upstream).await?;

    let mut resp_buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        up_sock.recv_from(&mut resp_buf),
    )
    .await??;

    reply_sock.send_to(&resp_buf[..n], client_addr).await?;
    Ok(())
}

/// Print Clash-compatible DNS config snippet
pub fn print_clash_dns_config(listen_port: u16, proxy_domains: &[String]) {
    println!("\n# ===== Clash DNS config (copy into your Clash config) =====");
    println!("dns:");
    println!("  enable: true");
    println!("  listen: 0.0.0.0:53");
    println!("  nameserver-policy:");
    let all_domains: Vec<&str> = DEFAULT_PROXY_DOMAINS
        .iter()
        .map(|s| *s)
        .chain(proxy_domains.iter().map(|s| s.as_str()))
        .collect();
    for d in &all_domains {
        let pattern = if d.starts_with('.') {
            format!("+{}", d)
        } else {
            format!("+.{}", d)
        };
        println!("    \"{}\": \"127.0.0.1:{}\"", pattern, listen_port);
    }
    println!("# ========================================================\n");
}
