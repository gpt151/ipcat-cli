# IPCat CLI

**One-line VPS & network health check — a single bash script for Linux.**

`cli.sh` inspects your server's exit IP and prints a human-readable report: IP purity, network type, ASN, DNSBL blacklists, streaming & AI service reachability, mail port connectivity and latency. At the end of a text run it also creates a **shareable online report** (e.g. `https://ipcat.bid/r/xxxxxxxxxx`, kept for 30 days).

It calls the free [IPCat](https://ipcat.bid) open API for attribution / ASN / purity data, and probes streaming, AI, mail and latency locally from the machine itself.

## Requirements

- Linux, bash 4+, and either `curl` or `wget`
- No `python3`, `jq` or `bc` required (`dig` / `host` / `getent` / `nc` / `timeout` are used when available and degrade gracefully)

## Quick start

```bash
# Full report (interactive-friendly, creates a shareable report link)
curl -fsSL https://ipcat.bid/cli.sh | bash

# Brief report
curl -fsSL https://ipcat.bid/cli.sh | bash -s -- --brief

# Deep scan: more DNSBL sources, IPv6, multi-point latency, outbound 25/465/587, clock skew
curl -fsSL https://ipcat.bid/cli.sh | bash -s -- --deep

# JSON output (does not upload unless --share is given)
curl -fsSL https://ipcat.bid/cli.sh | bash -s -- --json --share

# Check a specific IP (attribution / risk / DNSBL only)
curl -fsSL https://ipcat.bid/cli.sh | bash -s -- --brief 1.1.1.1

# Preview with offline demo data
curl -fsSL https://ipcat.bid/cli.sh -o ipcat.sh && bash ipcat.sh --demo
```

You can also download it once and run it from disk:

```bash
curl -fsSL https://ipcat.bid/cli.sh -o ipcat.sh
bash ipcat.sh
```

## What it checks

| Section | Contents |
| --- | --- |
| Basic info | Exit IP, ASN, organization, location, timezone, multi-source consistency |
| IP type | Network type (residential / datacenter / proxy …) per source, ASN cross-check |
| Risk | Purity / risk score, risk flags, DNSBL, confidence |
| Risk factors | Proxy / VPN / Tor / datacenter / region flags across providers |
| Streaming & AI | Netflix, Disney+, YouTube, Prime Video, TikTok, Reddit; ChatGPT, Claude, Gemini, Copilot, Perplexity |
| Mail | Local port 25, outbound 25/465/587, remote MX, DNSBL |
| Host | Distro, kernel, CPU, memory, disk, NIC, DNS, protocol stack, latency |

> Streaming and AI results describe the exit IP's region classification and page reachability, **not** whether an account can log in or content can be played. "Blocked" usually reflects a provider's risk control against datacenter IPs rather than a hard failure.

## Options

| Option | Description |
| --- | --- |
| `[IP]`, `--ip IP` | Check a given IP (attribution / risk / DNSBL only) |
| `-4`, `--ipv4` / `-6`, `--ipv6` | Force IPv4 / IPv6 exit |
| `-b`, `--brief` | Brief report |
| `--fast` | Skip streaming, AI and mail probes |
| `--deep` | Deeper scan: more DNSBL, IPv6, multi-point latency, 25/465/587 outbound, clock skew |
| `--json` | JSON output (includes raw API responses) |
| `--raw` | Only print raw open API JSON |
| `--ping` / `--info` | API liveness check / API field list |
| `--demo` | Offline demo data |
| `-f`, `--full-ip` | Show the full IP (masked by default) |
| `--share` | Create an online report even in JSON mode |
| `--no-share` | Do not upload (or `IPCAT_NO_SHARE=1`) |
| `--no-ad` | Hide the ad line |
| `--key KEY` | Paid API key (or `IPCAT_KEY`), removes the free 2/min limit |
| `--base URL` | Point at another instance (default `https://ipcat.bid`) |
| `--no-color` / `--color` | Disable / force colors (`NO_COLOR` also works) |
| `-q`, `--quiet` | Hide progress |
| `-h`, `--help` / `-v`, `--version` | Help / version |

## Shareable report & privacy

- In text mode, the report summary is uploaded and a short link `https://ipcat.bid/r/<id>` is printed at the end (valid 30 days).
- **The IP is masked by default** in the online report; add `-f` only if you want the full address shown.
- `--json` does not upload by default; pass `--share` explicitly.
- `--no-share` or `IPCAT_NO_SHARE=1` disables the upload entirely. Nothing else is uploaded (no gateway, private IPs, DNS config, proxy vars or API keys).
- Example report: <https://ipcat.bid/r/242828f7fb>

## Links

- Website: <https://ipcat.bid>
- CLI docs: <https://ipcat.bid/cli>
- Open API docs: <https://ipcat.bid/api-docs>
- Embeddable IP card / forum signature: <https://ipcat.bid/embed/guide>
- Guides (IP purity, Claude/ChatGPT checks, DNSBL): <https://ipcat.bid/guide/>
- ASN lookup pages: <https://ipcat.bid/asn/>

## 中文说明

`cli.sh` 是一个**单文件 bash 脚本**，用于 Linux 服务器的网络体检：通过 IPCat 开放 API 获取 IP 归属 / ASN / 纯净度数据，并在本机探测流媒体、AI 服务、邮局端口与延迟；文本模式下会在结尾生成一个 30 天有效的在线报告链接（`https://ipcat.bid/r/<id>`）。

- 依赖：仅需 `curl` 或 `wget`；不依赖 `python3` / `jq` / `bc`
- 默认对 IP 打码，`-f` 才显示完整 IP；`--no-share` 可完全关闭上传
- `--json` 默认不上传，需配合 `--share`
- 流媒体与 AI 检测反映的是出口 IP 的地区判定与页面可达性，不等于账号可登录或内容可播放

```bash
curl -fsSL https://ipcat.bid/cli.sh | bash
curl -fsSL https://ipcat.bid/cli.sh | bash -s -- --brief
curl -fsSL https://ipcat.bid/cli.sh | bash -s -- --deep
```

示例报告：<https://ipcat.bid/r/242828f7fb>

## License

[MIT](./LICENSE)
