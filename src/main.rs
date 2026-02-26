mod api;
mod client;
mod config;
mod dns;
mod dns_proxy;
mod proxy;
mod qrcode;
mod resp;
mod state;
mod template;
mod totp;
mod utils;
mod wg;

#[cfg(windows)]
use is_elevated;

#[cfg(target_os = "macos")]
use dns::DNSManager;

use std::env;
use std::net::SocketAddr;
use std::process::exit;

use anyhow::{Context, Result};
use tokio::time::{sleep, Duration};

use client::Client;
use config::{Config, WgConf};

fn print_usage_and_exit(name: &str, conf: &str) {
    println!("usage:\n\t{} {}", name, conf);
    exit(1);
}

struct Args {
    conf_file: String,
    proxy_only: bool,
}

fn parse_arg() -> Args {
    let conf_file = String::from("config.json");
    let mut args = env::args();
    let name = args.next().unwrap();
    let rest: Vec<String> = args.collect();

    if rest.iter().any(|a| a == "-h" || a == "--help") {
        println!("usage:\n\t{} [config.json] [--proxy-only]", name);
        println!("\n  --proxy-only   Start SOCKS5/DNS proxy only (no WG, no root needed)");
        exit(0);
    }

    let proxy_only = rest.iter().any(|a| a == "--proxy-only");
    let conf_file = rest
        .iter()
        .find(|a| !a.starts_with('-'))
        .cloned()
        .unwrap_or(conf_file);

    Args { conf_file, proxy_only }
}

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ETIMEDOUT: i32 = 110;

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        log::error!("{:#}", err);
        exit(EPERM);
    }
}

/// Connect (or reconnect) to VPN: login if needed, then connect and return WgConf
async fn connect_with_retry(c: &mut Client, max_retries: u32) -> Result<WgConf> {
    let mut logout_retry = true;
    let mut attempt = 0u32;
    loop {
        if c.need_login() {
            log::info!("not logged in, trying to login...");
            c.login().await.context("login failed")?;
            log::info!("login success");
        }
        log::info!("trying to connect VPN (attempt {})...", attempt + 1);
        match c.connect_vpn().await {
            Ok(conf) => return Ok(conf),
            Err(e) => {
                let msg = e.to_string();
                if logout_retry && msg.contains("logout") {
                    log::warn!("session expired, retrying login: {}", e);
                    logout_retry = false;
                    continue;
                }
                attempt += 1;
                if max_retries > 0 && attempt >= max_retries {
                    return Err(e);
                }
                log::warn!("connect failed (attempt {}): {}, retrying in 5s...", attempt, e);
                sleep(Duration::from_secs(5)).await;
                // reset logout_retry for next cycle
                logout_retry = true;
            }
        }
    }
}

async fn run() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    print_version();

    let args = parse_arg();

    if args.proxy_only {
        return run_proxy_only(&args.conf_file).await;
    }

    check_privilege();

    let conf_file = args.conf_file;
    let mut conf = Config::from_file(&conf_file)
        .await
        .context("failed to load config")?;
    let name = conf
        .interface_name
        .clone()
        .context("interface name missing in config")?;

    // proxy + dns config
    let socks5_port = conf.proxy_port.unwrap_or(1080);
    let http_port = conf.http_proxy_port;
    let dns_port = conf.dns_port.unwrap_or(15353);
    let proxy_domains = conf.proxy_domains.clone().unwrap_or_default();
    let auto_reconnect = conf.auto_reconnect.unwrap_or(true);

    #[cfg(target_os = "macos")]
    let use_vpn_dns = conf.use_vpn_dns.unwrap_or(false);

    if conf.server.is_none() {
        let resp = client::get_company_url(conf.company_name.as_str())
            .await
            .with_context(|| {
                format!(
                    "failed to fetch company server from company name {}",
                    conf.company_name
                )
            })?;
        log::info!(
            "company name is {}(zh)/{}(en) server is {}",
            resp.zh_name,
            resp.en_name,
            resp.domain
        );
        conf.server = Some(resp.domain);
        conf.save().await.context("failed to persist company server")?;
    }

    let with_wg_log = conf.debug_wg.unwrap_or_default();
    let notify_url = conf.notify_url.clone();
    let macos_resolver = conf.macos_resolver.unwrap_or(false);
    let extra_routes = conf.extra_routes.clone().unwrap_or_default();

    let mut c = Client::new(conf).context("failed to initialize client")?;

    // ---- Initial connect ----
    let mut wg_conf = connect_with_retry(&mut c, 5).await?;

    // Append any extra routes from config (e.g. ByteDance ranges not pushed by server)
    for r in &extra_routes {
        if !wg_conf.route.contains(r) {
            log::info!("adding extra route from config: {}", r);
            wg_conf.route.push(r.clone());
        }
    }

    // ---- Start WG ----
    log::info!("starting wg-corplink for {}", &name);
    wg::start_wg_go(&name, wg_conf.protocol, with_wg_log)
        .with_context(|| format!("failed to start wg-corplink for {}", name))?;

    let mut uapi = wg::UAPIClient { name: name.clone() };
    uapi.config_wg(&wg_conf)
        .await
        .with_context(|| format!("failed to config wg interface for {name}"))?;

    // On macOS, UAPI may fail before adding routes (e.g. IPv6 ifconfig error).
    // Add IPv4 routes manually to ensure traffic reaches the VPN.
    add_routes_macos(&name, &wg_conf.route).await;

    // Write /etc/resolver/ entries so macOS routes ByteDance domain DNS to VPN DNS
    // Only enabled if explicitly set in config (macos_resolver: true)
    if macos_resolver {
        setup_macos_resolver(&wg_conf.dns, &proxy_domains).await;
    }

    #[cfg(target_os = "macos")]
    let mut dns_manager = DNSManager::new();

    #[cfg(target_os = "macos")]
    if use_vpn_dns {
        if let Err(err) = dns_manager.set_dns(vec![&wg_conf.dns], vec![]) {
            log::warn!("failed to set dns: {}", err);
        }
    }

    // ---- Start proxy services ----
    let vpn_dns = wg_conf.dns.clone();
    let dns_listen: SocketAddr = format!("127.0.0.1:{}", dns_port).parse().unwrap();
    // Bind SOCKS5/HTTP to all interfaces so LAN devices can use it
    let socks5_listen: SocketAddr = format!("0.0.0.0:{}", socks5_port).parse().unwrap();

    {
        let proxy_domains_clone = proxy_domains.clone();
        let vpn_dns_clone = vpn_dns.clone();
        tokio::spawn(async move {
            if let Err(e) = dns_proxy::run_dns_proxy(dns_listen, vpn_dns_clone, proxy_domains_clone).await {
                log::error!("[dns-proxy] error: {}", e);
            }
        });
    }

    tokio::spawn(async move {
        if let Err(e) = proxy::run_socks5_proxy(socks5_listen).await {
            log::error!("[socks5] error: {}", e);
        }
    });

    if let Some(hp) = http_port {
        let http_listen: SocketAddr = format!("0.0.0.0:{}", hp).parse().unwrap();
        tokio::spawn(async move {
            if let Err(e) = proxy::run_http_proxy(http_listen).await {
                log::error!("[http-proxy] error: {}", e);
            }
        });
    }

    // ---- Print Clash config ----
    proxy::print_clash_proxy_config(socks5_port, http_port);
    dns_proxy::print_clash_dns_config(dns_port, &proxy_domains);

    // ---- Main loop with reconnect ----
    let mut current_wg_conf = wg_conf;
    loop {
        let wg_timed_out = tokio::select! {
            _ = async {
                match tokio::signal::ctrl_c().await {
                    Ok(_) => {},
                    Err(e) => log::warn!("failed to receive signal: {}", e),
                }
                log::info!("ctrl+c received");
            } => {
                false // clean exit
            },
            _ = async {
                uapi.check_wg_connection().await;
                log::warn!("WG handshake timeout");
            } => {
                true // need reconnect
            },
        };

        if !wg_timed_out {
            // clean shutdown (Ctrl+C)
            log::info!("disconnecting vpn...");
            if let Err(e) = c.disconnect_vpn(&current_wg_conf).await {
                log::warn!("failed to disconnect vpn: {}", e);
            }
            if macos_resolver {
                cleanup_macos_resolver(&proxy_domains).await;
            }
            wg::stop_wg_go();
            #[cfg(target_os = "macos")]
            if use_vpn_dns {
                if let Err(err) = dns_manager.restore_dns() {
                    log::warn!("failed to restore dns: {}", err);
                }
            }
            log::info!("graceful exit");
            return Ok(());
        }

        // WG timed out
        if !auto_reconnect {
            log::error!("WG connection lost, auto_reconnect is disabled, exiting");
            wg::stop_wg_go();
            exit(ETIMEDOUT);
        }

        log::info!("WG connection lost, attempting reconnect...");

        // Try to disconnect cleanly
        if let Err(e) = c.disconnect_vpn(&current_wg_conf).await {
            log::warn!("disconnect before reconnect failed: {}", e);
        }

        // Send webhook notification if configured
        if let Some(ref url) = notify_url {
            send_webhook_notify(url, "reconnecting").await;
        }

        // Reconnect loop
        let mut new_conf = loop {
            match connect_with_retry(&mut c, 3).await {
                Ok(conf) => break conf,
                Err(e) => {
                    log::warn!("reconnect failed: {}, retrying in 10s...", e);
                    sleep(Duration::from_secs(10)).await;
                }
            }
        };
        // Re-apply extra routes
        for r in &extra_routes {
            if !new_conf.route.contains(r) {
                new_conf.route.push(r.clone());
            }
        }

        // Reconfigure WG with new keys/addresses (stop and restart)
        wg::stop_wg_go();
        sleep(Duration::from_secs(1)).await;

        if let Err(e) = wg::start_wg_go(&name, new_conf.protocol, with_wg_log) {
            log::error!("failed to restart wg-corplink: {}", e);
            sleep(Duration::from_secs(5)).await;
            continue;
        }

        uapi = wg::UAPIClient { name: name.clone() };
        if let Err(e) = uapi.config_wg(&new_conf).await {
            log::error!("failed to reconfigure wg: {}", e);
            wg::stop_wg_go();
            sleep(Duration::from_secs(5)).await;
            continue;
        }
        add_routes_macos(&name, &new_conf.route).await;

        log::info!("reconnected successfully!");
        current_wg_conf = new_conf;
    }
}

/// Run proxy-only mode: no WireGuard, no root required.
/// Reads proxy/dns port config from config.json, then starts SOCKS5 + DNS proxy.
/// Assumes WG tunnel (or any route) is already established by other means.
async fn run_proxy_only(conf_file: &str) -> Result<()> {
    // Try to load config for port/domain settings; fall back to defaults
    let (socks5_port, http_port, dns_port, proxy_domains, vpn_dns) =
        match Config::from_file(conf_file).await {
            Ok(conf) => {
                let vpn_dns = format!(
                    "{}:53",
                    conf.server
                        .as_deref()
                        .unwrap_or("10.8.8.18")
                        .trim_start_matches("https://")
                        .trim_start_matches("http://")
                        .split(':')
                        .next()
                        .unwrap_or("10.8.8.18")
                );
                // Default VPN DNS for bytedance
                let vpn_dns = "10.8.8.18:53".to_string();
                (
                    conf.proxy_port.unwrap_or(1080),
                    conf.http_proxy_port,
                    conf.dns_port.unwrap_or(15353),
                    conf.proxy_domains.unwrap_or_default(),
                    vpn_dns,
                )
            }
            Err(e) => {
                log::warn!("could not load config ({}), using defaults", e);
                (1080, None, 5353, vec![], "10.8.8.18:53".to_string())
            }
        };

    let socks5_listen: SocketAddr = format!("0.0.0.0:{}", socks5_port).parse().unwrap();
    let dns_listen: SocketAddr = format!("127.0.0.1:{}", dns_port).parse().unwrap();

    // Print Clash config snippet
    proxy::print_clash_proxy_config(socks5_port, http_port);
    dns_proxy::print_clash_dns_config(dns_port, &proxy_domains);

    // Start DNS proxy
    {
        let pd = proxy_domains.clone();
        let vd = vpn_dns.clone();
        tokio::spawn(async move {
            if let Err(e) = dns_proxy::run_dns_proxy(dns_listen, vd, pd).await {
                log::error!("[dns-proxy] {}", e);
            }
        });
    }

    // Start HTTP proxy (optional)
    if let Some(hp) = http_port {
        let http_listen: SocketAddr = format!("0.0.0.0:{}", hp).parse().unwrap();
        tokio::spawn(async move {
            if let Err(e) = proxy::run_http_proxy(http_listen).await {
                log::error!("[http-proxy] {}", e);
            }
        });
    }

    // Start SOCKS5 proxy (blocking)
    log::info!("proxy-only mode: SOCKS5 on {} (no WG, no root needed)", socks5_listen);
    proxy::run_socks5_proxy(socks5_listen).await?;
    Ok(())
}

const MACOS_RESOLVER_DOMAINS: &[&str] = &[
    "bytedance.com",
    "byted.org",
    "feishu.cn",
    "larkoffice.com",
    "byteintl.net",
    "byteoversea.com",
    "toutiaoapi.com",
];

/// Write /etc/resolver/<domain> files to route ByteDance DNS to VPN DNS server on macOS
async fn setup_macos_resolver(vpn_dns: &str, extra_domains: &[String]) {
    let dns_ip = vpn_dns.split(':').next().unwrap_or(vpn_dns);
    let mut all_domains: Vec<&str> = MACOS_RESOLVER_DOMAINS.to_vec();
    let extra_refs: Vec<&str> = extra_domains.iter().map(|s| s.trim_start_matches('.')).collect();
    all_domains.extend(extra_refs.iter().copied());

    // Create /etc/resolver/ directory if it doesn't exist
    if let Err(e) = tokio::fs::create_dir_all("/etc/resolver").await {
        log::warn!("[resolver] failed to create /etc/resolver/: {}", e);
        return;
    }

    for domain in &all_domains {
        let path = format!("/etc/resolver/{}", domain);
        let content = format!("nameserver {}\n", dns_ip);
        match tokio::fs::write(&path, &content).await {
            Ok(_) => log::info!("[resolver] {} → {}", domain, dns_ip),
            Err(e) => log::warn!("[resolver] failed to write {}: {}", path, e),
        }
    }
}

async fn cleanup_macos_resolver(extra_domains: &[String]) {
    let mut all_domains: Vec<&str> = MACOS_RESOLVER_DOMAINS.to_vec();
    let extra_refs: Vec<&str> = extra_domains.iter().map(|s| s.trim_start_matches('.')).collect();
    all_domains.extend(extra_refs.iter().copied());

    for domain in &all_domains {
        let path = format!("/etc/resolver/{}", domain);
        let _ = tokio::fs::remove_file(&path).await;
    }
    log::info!("[resolver] cleaned up /etc/resolver/ entries");
}

/// Manually add routes via macOS `route` command.
/// Needed when wg-corplink's UAPI fails mid-way (e.g. IPv6 ifconfig not in PATH)
/// and the `route=` UAPI commands are never executed.
async fn add_routes_macos(interface: &str, routes: &[String]) {
    for route in routes {
        // skip IPv6 routes (contain ':')
        if route.contains(':') {
            continue;
        }
        let net = if route.contains('/') {
            route.clone()
        } else {
            format!("{}/32", route)
        };

        let output = tokio::process::Command::new("/sbin/route")
            .args(["add", "-net", &net, "-interface", interface])
            .output()
            .await;

        match output {
            Ok(o) if o.status.success() => {
                log::debug!("[route] added {} → {}", net, interface);
            }
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                // "entry exists" is OK (route already there)
                if stderr.contains("exists") || stderr.contains("File exists") {
                    log::debug!("[route] {} already exists", net);
                } else {
                    log::warn!("[route] failed to add {} → {}: {}", net, interface, stderr.trim());
                }
            }
            Err(e) => {
                log::warn!("[route] error adding {}: {}", net, e);
            }
        }
    }
    log::info!("[route] IPv4 routes added for {}", interface);
}

async fn send_webhook_notify(url: &str, action: &str) {
    let body = format!("{{\"action\": \"{}\"}}", action);
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(5))
        .build();
    if let Ok(c) = client {
        match c.post(url).body(body).send().await {
            Ok(_) => log::info!("webhook notified: {}", action),
            Err(e) => log::warn!("webhook notify failed: {}", e),
        }
    }
}

fn check_privilege() {
    #[cfg(unix)]
    match sudo::escalate_if_needed() {
        Ok(_) => {}
        Err(_) => {
            log::error!("please run as root");
            exit(EPERM);
        }
    }

    #[cfg(windows)]
    if !is_elevated::is_elevated() {
        log::error!("please run as administrator");
        exit(EPERM);
    }
}

fn print_version() {
    let pkg_name = env!("CARGO_PKG_NAME");
    let pkg_version = env!("CARGO_PKG_VERSION");
    log::info!("running {}@{}", pkg_name, pkg_version);
}
