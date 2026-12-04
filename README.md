# kinveil

A local encrypted CLI control plane for running an anti-censorship, DPI-resistant VPN for a private group across disposable Debian servers—with no web panels, agent daemons, or databases running on your VPSes.

One encrypted local vault (`~/.local/share/kinveil/state.enc` on Linux/macOS, `%LOCALAPPDATA%\kinveil\state.enc` on Windows; **Argon2id + AES-256-GCM**) holds all inventory, credentials, your vault-wide admin SSH key, and commented TOML configuration—so `state.enc` plus your passphrase is all you need to manage, deploy, or shell into your fleet from any workstation. Deployments stream over pinned-host-key SSH, and each user imports a single auto-updating subscription URL or QR code.

## How It Works

```mermaid
flowchart LR
    Admin["Admin Workstation\n(state.enc + kinveil CLI)"] -->|"SSH tar bundle\n(pinned host key)"| VPS["VPN Nodes (Debian 12/13 x86_64)\nVLESS REALITY + Hysteria2\nAmneziaWG 3.1 + SSH fwd"]
    Admin -->|"SSH + optional\nCloudflare DNS"| Sub["Subscription Host\n(Caddy HTTPS + Let's Encrypt)"]
    Users["Client Devices\n(Happ / Throne)"] -->|"HTTPS subscription URL\n(refreshes every 12h)"| Sub
    Users -->|"Multi-protocol traffic"| VPS
```

| Alternative | How `kinveil` differs |
| --- | --- |
| **3x-ui / Marzban** | Zero server-side control panel, database, or Docker daemon—no panel fingerprinting or remote admin CVEs. |
| **Tailscale / `wg-easy`** | Combines VLESS REALITY XHTTP (`stream-up` & `packet-up`), Hysteria2 + Salamander, AmneziaWG 3.1 obfuscation (`RandomTrailers`, `DisableCookies`, CPS `I1`..`I5`, per-peer PSK), and optional SSH forwarding behind one subscription link. |
| **Disposable VPS fleet** | Servers hold no authoritative state: replace a throttled VPS, run `kinveil deploy`, and client links stay unchanged. |

## Install

Download a release archive (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, or `x86_64-pc-windows-msvc`) from [GitHub Releases](https://github.com/manul17/kinveil/releases) (includes SHA-256 checksums, build provenance attestation, and preverified `xray` and `amneziawg-go` server binaries), or build from source on Linux, macOS, or Windows (`cargo build --release --locked`, Rust >= 1.89):

```bash
# Linux (x86_64 / aarch64):
tar -xzf kinveil-v0.1.0-<target>.tar.gz
./kinveil-v0.1.0-<target>/install.sh
```

```powershell
# Windows (x86_64): extract kinveil-v0.1.0-x86_64-pc-windows-msvc.zip,
# keep the bundled artifacts\ folder next to kinveil.exe, and add that folder to PATH.
```

- **Workstation:** Linux (`x86_64`/`aarch64`), macOS (`x86_64`/`arm64`, build from source), or Windows (`x86_64`, Windows 10/11 with built-in OpenSSH `ssh`). Neither Go nor `git` is needed in normal use (preverified binaries are bundled or downloaded via SHA-256).
- **Target VPS(es):** Dedicated **Debian 12 or Debian 13** (`x86_64`, `/dev/net/tun` enabled for AmneziaWG) with key-based SSH login as `root` (or passwordless `sudo`).

> [!WARNING]
> **Dedicated VPS policy:** `kinveil deploy` owns `/etc/nftables.conf` (default-`drop` `input` and `forward` policies) and disables `ufw`. Initial deployments abort if Docker, web proxies, or custom firewalls are detected unless `--takeover` is passed (see [Admin Guide §1](docs/admin-guide.md#1-prerequisites)).

## Quickstart

1. Initialize the vault (this also generates a dedicated vault admin SSH Ed25519 keypair—pass `--ssh-key <path>` to import an existing one, and paste the printed public key into your VPS provider when creating servers):

   ```bash
   kinveil init --domain sub.example.com
   export KINVEIL_PASSPHRASE_COMMAND="pass show kinveil/vault"
   ```

2. Add a VPS (verify host key fingerprint via `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`; choose a nearby TLS 1.3 + `h2` domain for `--vless-sni`, never your `subscription` domain):

   ```bash
   kinveil server add 203.0.113.10 --label "DE Germany" --vless-sni dl.google.com
   ```

   If the VPS was provisioned with an older SSH key before you added the vault's admin public key, pass `--ssh-key <path>` once on `kinveil deploy` (or `kinveil deploy --server <id> --ssh-key <path>` in a multi-server fleet) and `kinveil` will automatically authorize its vault key on the server. Open an interactive admin shell anytime from any machine with `kinveil server ssh <id>`.

   Hysteria2 defaults to `443/udp` alongside Caddy HTTPS on `443/tcp`. On dedicated `vpn` nodes (without `subscription`), pass `--vless-port 443` to serve VLESS on `443/tcp` too.

3. Point unproxied `A`/`AAAA` DNS for `sub.example.com` to the server IP, or enable Cloudflare DNS automation:

   ```bash
   kinveil subscription cloudflare set --zone-id <CLOUDFLARE_ZONE_ID>
   ```

4. Open `22/tcp`, `8443/tcp`, `443/udp`, `7443/udp`, `80,443/tcp` (and `2222/tcp` if `ssh-forwarding` is enabled) in your cloud firewall, then add users, preview, deploy, and verify:

   ```bash
   kinveil user add alice bob
   kinveil deploy --dry-run
   kinveil deploy
   kinveil check --ssh
   kinveil user share alice
   ```

Inspect vault readiness anytime with `kinveil show` (or `kinveil server show <id>` / `kinveil user show <name>`), opt specific capped servers into UID-only byte accounting via `--traffic` (`kinveil traffic --from YYYY-MM-DD --to YYYY-MM-DD`), and edit global defaults or AmneziaWG CPS `I1`..`I5` overrides safely via `kinveil config` (RAM-backed `/dev/shm` on Linux, private temp directory on macOS/Windows).

Recommended clients: **Happ** (iOS, Android, macOS, Windows) and **Throne** (Windows, macOS, Linux; also imports SSH forwarding). Avoid Karing `1.2.25` (`X25519MLKEM768` handshake bug), and connect at most 1 simultaneous device per user on `amneziawg` (`vless-*` and `hysteria2` allow multiple devices).

## Documentation & Security

- [Admin Guide](docs/admin-guide.md) — Port `443` topologies, `kinveil subscription`, REALITY SNI & AmneziaWG `I1`..`I5` tuning, VPS footprint, credential export, key rotation, `KINVEIL_*` env vars, and troubleshooting.
- [Configuration Reference](config.example.toml) — All commented global defaults and optional override sections (firewall, DNS, subscriptions, protocols, traffic, sysctl, and pinned artifacts).
- [Security Policy](SECURITY.md) — Vault encryption, isolated editing & ephemeral SSH keys, binary/SSH verification, and SSRF isolation boundaries.

Licensed under the **MIT License** ([LICENSE](LICENSE)).
