# Clash 集成指南

## 新增配置字段

在 `config.json` 中可以加入以下新字段：

```json
{
  "company_name": "bytedance",
  "username": "gaopengyang@bytedance.com",
  "platform": "lark",
  "code": "LWMZQV5CCQEF2YZWKQRAW4N7LREZ4VV2",
  "interface_name": "utun18",
  "vpn_server_name": "CN-LF2",
  "vpn_select_strategy": "latency",

  // ===== 新增代理配置 =====
  "proxy_port": 1080,          // SOCKS5 代理端口（默认 1080）
  "http_proxy_port": 8080,     // HTTP 代理端口（可选）
  "dns_port": 5353,            // DNS 转发端口（默认 5353）
  "proxy_domains": [           // 额外走 VPN DNS 的域名（已内置 bytedance.com/byted.org 等）
    ".example-internal.com"
  ],
  "notify_url": "http://your-webhook/notify",  // Auth 过期时通知（可选）
  "auto_reconnect": true       // WG 断开时自动重连（默认 true）
}
```

## 内置 VPN DNS 域名

以下域名会自动走 VPN DNS（10.8.8.18）：
- `*.bytedance.com`
- `*.byted.org`
- `*.feishu.cn`
- `*.larkoffice.com`
- `*.byteintl.net`
- `*.byteoversea.com`
- `*.toutiaoapi.com`

## Clash 配置

启动 corplink-rs 后会自动打印 Clash 配置片段。手动配置如下：

### proxies 部分
```yaml
proxies:
  - name: "corplink"
    type: socks5
    server: 127.0.0.1
    port: 1080
    # 可选 HTTP 代理
  - name: "corplink-http"
    type: http
    server: 127.0.0.1
    port: 8080
```

### proxy-groups 部分（示例）
```yaml
proxy-groups:
  - name: "ByteDance"
    type: select
    proxies:
      - corplink
      - DIRECT

  - name: "GLOBAL"
    type: select
    proxies:
      - DIRECT
      - corplink
      - ByteDance
```

### rules 部分（添加到规则头部）
```yaml
rules:
  - DOMAIN-SUFFIX,bytedance.com,ByteDance
  - DOMAIN-SUFFIX,byted.org,ByteDance
  - DOMAIN-SUFFIX,feishu.cn,ByteDance
  - DOMAIN-SUFFIX,larkoffice.com,ByteDance
  - DOMAIN-SUFFIX,byteintl.net,ByteDance
  # code.byted.org 走 corplink
  - DOMAIN,code.byted.org,ByteDance
  # ... 其他规则
```

### DNS 部分（让 Clash 把字节域名 DNS 查询路由到本地 DNS proxy）
```yaml
dns:
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip  # 或 redir-host
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - 223.5.5.5
    - 8.8.8.8
  nameserver-policy:
    "+.bytedance.com": "127.0.0.1:5353"
    "+.byted.org": "127.0.0.1:5353"
    "+.feishu.cn": "127.0.0.1:5353"
    "+.larkoffice.com": "127.0.0.1:5353"
    "+.byteintl.net": "127.0.0.1:5353"
    "+.byteoversea.com": "127.0.0.1:5353"
    "+.toutiaoapi.com": "127.0.0.1:5353"
```

## 运行

```bash
# 需要 root（WG 需要）
sudo ./corplink-rs config.json

# 或者用 systemd（如果在 Linux）
sudo systemctl start corplink-rs
```

## Auth 过期处理

1. **自动检测**：WG 断开后自动重连，如果 session 过期会重新走 lark 登录流程
2. **QR 码保存**：需要扫码时，URL 会保存到 `/tmp/corplink-qr.txt`，终端也会显示 ASCII 二维码
3. **Webhook 通知**：设置 `notify_url` 后，会 POST `{"action": "qr_needed", "url": "...", "token": "..."}` 到你的 webhook
4. **自动轮询**：不需要手动按回车，程序每 5 秒自动检查扫码状态

## 访问 code.byted.org

1. 启动 corplink-rs（自动建立 WG 隧道 + 启动 SOCKS5:1080 + DNS:5353）
2. Clash 配置 ByteDance 规则组走 `corplink` proxy
3. DNS nameserver-policy 把 `*.byted.org` 解析到本地 DNS proxy → VPN DNS 10.8.8.18
4. 访问 `code.byted.org` → Clash 匹配规则 → SOCKS5 代理 → 走 WG 隧道
