<div align="center">

# Tundock

**Route individual Linux apps and Flatpaks through a private `TUN` tunnel — switchable between Proxy and Direct without restarting the app.**

[![Linux](https://img.shields.io/badge/Platform-Linux%20x86__64-2ea44f?style=flat-square&logo=linux&logoColor=white)](https://github.com/seyalco/TUN-dock/releases)
[![Release](https://img.shields.io/github/v/release/seyalco/TUN-dock?style=flat-square&label=Latest%20Release)](https://github.com/seyalco/TUN-dock/releases/latest)
[![License](https://img.shields.io/badge/License-GPL--3.0--or--later-blue?style=flat-square)](LICENSE)

</div>

<p align="center">
  <img src="https://github.com/seyalco/TUN-dock/releases/download/media/tundock-main.png" alt="Tundock window showing verified proxy metrics and prepared apps" width="760" />
</p>

Tundock gives selected desktop apps, Flatpaks, and shell commands their own private Linux network namespace and `sing-box` virtual `TUN` device (`tundock0`). Your system-wide routing table stays untouched, programs stay isolated even if the proxy stops, and new connections can switch live between your proxy (such as [VPN Dock](https://github.com/seyalco/VPN-dock)) and Direct access.

---

## How it works

```mermaid
flowchart LR
    App["Selected Apps & Commands<br/>(Firefox · Carburetor · CLI)"] --> NS["Private Network Namespace<br/>+ Virtual TUN (tundock0)"]
    NS --> Engine["sing-box Engine<br/>(TCP · Verified UDP · DoH DNS)"]
    Engine --> Route{"Use upstream proxy"}
    Route -->|"ON"| Upstream["SOCKS5 / HTTP(S) Proxy<br/>(e.g. VPN Dock 127.0.0.1:1089)"]
    Route -->|"OFF"| Direct["Direct Host Access<br/>(Live Route Switch)"]
```

---

## Download & Install

Download the package for your distribution from the [**Releases page**](https://github.com/seyalco/TUN-dock/releases/latest) (all packages already include `sing-box` `1.14.4` with Clash API support):

| Distribution | File to download | Install & run |
| :--- | :--- | :--- |
| **Debian / Ubuntu / Linux Mint** | `tundock_1.5.2-1_amd64.deb` | `sudo apt install ./tundock_1.5.2-1_amd64.deb` *(adds to app menu)* |
| **Fedora / RHEL / openSUSE** | `tundock-1.5.2-1.x86_64.rpm` | `sudo dnf install ./tundock-1.5.2-1.x86_64.rpm` *(adds to app menu)* |
| **Any Linux x86-64 (Portable)** | `Tundock-1.5.2-linux-x86_64` | `chmod +x Tundock-1.5.2-linux-x86_64 && ./Tundock-1.5.2-linux-x86_64` |

---

## Quick Start

1. **Set & test your proxy** — Enter a `socks5://`, `http://`, or `https://` proxy address (e.g., `socks5://127.0.0.1:1089` from VPN Dock) and click **Test connection** to verify TUN, HTTPS, Encrypted DNS, UDP, and IPv6 support.
2. **Prepare applications** — Add apps with **Installed apps**, **Browse**, or **Add Command**. Standard **Flatpak** applications work automatically inside the private network namespace.
3. **Start Session & Run** — Click **Start Session** to create the private `TUN`, then click **Run** next to any prepared app.
4. **Live switch & exit checks** — Toggle **Use upstream proxy** off/on at any time to switch new connections cleanly between Proxy and Direct while apps stay open, and use **Check exit IP** under **Sessions** to verify active egress.

### Everyday Features

- **Pair with VPN Dock**: Start [VPN Dock](https://github.com/seyalco/VPN-dock) until it shows **Ready**, enter its `socks5://127.0.0.1:1089` address in Tundock, and route only your chosen apps through that isolated VPN.
- **Stop vs. Quit cleanly**: **Stop Session** takes tunneled apps offline (leaving their processes open so they never leak onto your host network) until you click **Start Session** again. Closing the window with apps running offers **Keep running** (background tray/management) or **Stop and quit**. Pass `--new-instance` to run multiple independent Tundock windows.
- **Saved proxies & presets**: Save addresses independently with **Save proxy**, or store full app + proxy + DNS/UDP/IPv6 configurations with **Save preset** (proxy credentials stay in memory only and are never written to disk).
- **Single-instance apps**: Close existing host windows of browsers (or similar single-instance apps) before launching them with **Run** so they don't hand off new tabs to the non-tunneled host process.

---

## Technical Details & Developing

<details>
<summary><strong>Proxy Capabilities, DNS, UDP & IPv6 Matrix</strong></summary>

| Setting | Behavior |
| :--- | :--- |
| `socks5://host:port` | SOCKS5 (optional username/password in **Connection options**). Bare `host:port` defaults to SOCKS5. |
| `http://host:port` · `https://host:port` | HTTP CONNECT (HTTPS verifies TLS certificates). Carries TCP only (`UDP` blocked). |
| **Encrypted DNS** | UDP/TCP port 53 requests inside the namespace are hijacked and forwarded via DNS-over-HTTPS (`Cloudflare`, `Google`, or `Quad9`) through the active route. |
| **UDP** | **Automatic** enables UDP only after an end-to-end NTP check passes over SOCKS5; **Allow** forces UDP for SOCKS5; HTTP(S) CONNECT always blocks UDP. |
| **IPv6** | **Automatic** enables global IPv6 routing only after an IPv6 HTTPS probe succeeds; loopback IPv6 remains available. |

</details>

<details>
<summary><strong>Isolation Model, Host Requirements & Portable Menu Setup</strong></summary>

- **Network-only isolation**: Tundock creates an isolated Linux network namespace with its own loopback and `TUN` (`tundock0`), plus isolated `/etc/resolv.conf` and D-Bus blocking (unless **Share desktop services** is enabled for desktop sign-ins/portals). Programs share your host filesystem and display — Tundock is for per-app routing of trusted apps, not sandboxing untrusted software.
- **Flatpak launchers**: `flatpak run` entries (including D-Bus `gapplication launch` desktop entries) are rewritten to inherit the private session network via `--share=network`.
- **Host requirements**: Python 3.10+, GTK 4, libadwaita 1.2+, PyGObject, `bubblewrap`, `util-linux` (`nsenter`), `iproute2`, `/dev/net/tun`, and unprivileged user namespaces. On Fedora:
  `sudo dnf install python3-gobject gtk4 libadwaita bubblewrap util-linux iproute`
- **Portable menu registration**: From a source checkout, run `./install.sh --use-portable /absolute/path/to/Tundock` to add the portable binary and icon to your app menu.

</details>

<details>
<summary><strong>Develop, Build Packages & Run Tests</strong></summary>

Run `./run-tundock` from a source checkout (requires `sing-box` 1.14+ with `with_clash_api` in tags, e.g. at `~/.local/bin/sing-box`). Engine resolution order:

1. `TUNDOCK_SING_BOX` environment variable
2. `bin/sing-box` or `sing-box` next to the launcher / checkout
3. `${XDG_DATA_HOME:-$HOME/.local/share}/tundock/bin/sing-box`, then `~/.local/bin/sing-box`
4. `sing-box` on `$PATH`

Check runtime readiness, run unit/integration tests, and build packages:

```sh
./run-tundock --check-runtime
/usr/bin/python3 -m unittest discover -s tests -p 'test_*.py' -v
TUNDOCK_SING_BOX=/path/to/sing-box /usr/bin/python3 tests/integration.py

# Build single-file portable + .deb + .rpm
./packaging/make-portable.sh --engine /path/to/sing-box --engine-license /path/to/LICENSE \
  --engine-source https://github.com/SagerNet/sing-box/tree/v1.14.4 /tmp/Tundock-1.5.2-linux-x86_64
/usr/bin/python3 packaging/make-packages.py --engine /path/to/sing-box --engine-license /path/to/LICENSE \
  --engine-source https://github.com/SagerNet/sing-box/tree/v1.14.4 --output-dir /tmp
```

</details>

---

## راهنمای سریع

۱. بستهٔ `.rpm` (فدورا)، `.deb` (اوبونتو/دبیان) یا نسخهٔ قابل‌حمل را از [صفحهٔ Release](https://github.com/seyalco/TUN-dock/releases/latest) نصب یا اجرا کنید.
۲. آدرس پروکسی را وارد کنید (مثلاً خروجی `socks5://127.0.0.1:1089` از **VPN Dock**) و با **Test connection** آن را بسنجید.
۳. با **Installed apps** یا **Browse** برنامه‌های دلخواه (حتی اپ‌های Flatpak مثل Carburetor) را به فهرست اضافه کنید.
۴. **Start Session** و سپس **Run** کنار هر برنامه را بزنید. برای رفتن به اتصال مستقیم بدون بستن برنامه‌ها، کلید **Use upstream proxy** را خاموش کنید.

---

## License

Tundock is licensed under [GPL-3.0-or-later](LICENSE). Portable and binary packages bundle `sing-box` by SagerNet under GPL-3.0-or-later with upstream additional terms — run with `--portable-notices` to view full license notices and matching engine source links. · [Third-party notices](THIRD-PARTY-NOTICES) · [Releases](https://github.com/seyalco/TUN-dock/releases)
