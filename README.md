# Clash Sub Manager

Lightweight Dockerized Clash/Mihomo subscription & rule management center.

## Features
- **Node Management**: Add, edit, reuse/clone, enable/disable, and delete Clash proxy nodes (`VLESS + Reality`, `Hysteria 2`, `Shadowsocks`, etc.).
- **Rule Editor**: Quick-prepend rules or edit the full Clash ruleset online.
- **Subscription URL**: Dynamically serves a complete Clash/Mihomo YAML with `keep-alive`, `sniffer`, `dns` (`fake-ip-filter` & `nameserver-policy`), `proxy-groups`, and `rules`.

## Quick Start
```bash
docker compose up -d --build
```
