use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ipnet::{Ipv4Net, Ipv6Net};
use rand::RngExt;
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use ureq::Agent;
use zeroize::Zeroizing;

use crate::crypto::{derive_x25519_public_awg, generate_x25519_awg_private_key};
use crate::deploy::remote::remote_bash_stdin_cmd;
use crate::deploy::ssh::{SshAuth, run_ssh};
use crate::state::{SecretString, Server, ServerWarp};
use crate::validate::validate_target_host_port;

const WARP_API_BASE: &str = "https://api.cloudflareclient.com/v0a5641";
const WARP_CLIENT_VERSION: &str = "a-6.38.9-5641";
const WARP_USER_AGENT: &str = "1.1.1.1/6.38.9-5641 (Android 16.0.0)";
const DEFAULT_WARP_PORT: u16 = 2408;

fn warp_agent(https_only: bool) -> Agent {
    Agent::config_builder()
        .https_only(https_only)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into()
}

fn random_alnum(len: usize) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::rng();
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = rng.random_range(0..ALPHABET.len());
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn format_warp_tos_utc(now: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
    )
}

pub fn format_warp_reserved(reserved: [u8; 3]) -> String {
    format!("{},{},{}", reserved[0], reserved[1], reserved[2])
}

/// Parses a comma-separated 3-byte WireGuard reserved value (`"b0,b1,b2"`).
pub fn parse_warp_reserved_csv(raw: &str) -> Result<[u8; 3]> {
    let trimmed = raw.trim().trim_matches(['[', ']']);
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() != 3 {
        bail!("WARP reserved bytes must be 3 comma-separated integers 0..=255 (e.g. '12,34,56')");
    }
    let mut out = [0u8; 3];
    for (slot, part) in out.iter_mut().zip(parts) {
        *slot = part.parse::<u8>().map_err(|_| {
            anyhow!("invalid WARP reserved byte '{part}' (expected integer 0..=255)")
        })?;
    }
    Ok(out)
}

/// Decodes Cloudflare WARP's Base64 `config.client_id` into its 3 reserved header bytes.
pub fn decode_warp_client_id(raw: &str) -> Result<[u8; 3]> {
    let clean = raw.trim();
    let bytes = STANDARD
        .decode(clean)
        .or_else(|_| STANDARD_NO_PAD.decode(clean))
        .map_err(|_| anyhow!("invalid base64 WARP client_id '{clean}'"))?;
    let arr: [u8; 3] = bytes.try_into().map_err(|v: Vec<u8>| {
        anyhow!(
            "WARP client_id decoded to {} byte(s), expected exactly 3",
            v.len()
        )
    })?;
    Ok(arr)
}

#[derive(Debug, Deserialize)]
struct WarpRegResponse {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    warp_enabled: Option<bool>,
    #[serde(default)]
    config: Option<WarpDeviceConfig>,
}

#[derive(Debug, Deserialize)]
struct WarpDeviceConfig {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    peers: Vec<WarpPeer>,
    #[serde(default)]
    interface: Option<WarpInterface>,
}

#[derive(Debug, Deserialize)]
struct WarpPeer {
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    endpoint: Option<WarpEndpoint>,
}

#[derive(Debug, Deserialize)]
struct WarpEndpoint {
    #[serde(default)]
    v4: Option<String>,
    #[serde(default)]
    host: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WarpInterface {
    #[serde(default)]
    addresses: Option<WarpAddresses>,
}

#[derive(Debug, Deserialize)]
struct WarpAddresses {
    #[serde(default)]
    v4: Option<String>,
    #[serde(default)]
    v6: Option<String>,
}

fn extract_port_from_host_port(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    let (_, port_str) = trimmed.rsplit_once(':')?;
    let port: u16 = port_str.parse().ok()?;
    (port > 0).then_some(port)
}

fn resolve_warp_endpoint(
    ep: Option<&WarpEndpoint>,
    endpoint_override: Option<String>,
) -> Result<String> {
    if let Some(raw) = endpoint_override {
        let clean = raw.trim().to_ascii_lowercase();
        validate_target_host_port(&clean, "warp.endpoint")?;
        return Ok(clean);
    }
    if let Some(ep) = ep {
        let fallback_port = ep
            .host
            .as_deref()
            .and_then(extract_port_from_host_port)
            .unwrap_or(DEFAULT_WARP_PORT);
        if let Some(v4_raw) = ep.v4.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let (host_part, port_opt) = match v4_raw.rsplit_once(':') {
                Some((h, p)) => (h, p.parse::<u16>().ok().filter(|&n| n > 0)),
                None => (v4_raw, None),
            };
            if let Ok(ip4) = host_part.parse::<Ipv4Addr>() {
                let candidate = format!("{ip4}:{}", port_opt.unwrap_or(fallback_port));
                validate_target_host_port(&candidate, "warp.endpoint")?;
                return Ok(candidate);
            }
        }
        if let Some(host_raw) = ep
            .host
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            let candidate = if host_raw.contains(':') {
                host_raw
            } else {
                format!("{host_raw}:{DEFAULT_WARP_PORT}")
            };
            validate_target_host_port(&candidate, "warp.endpoint")?;
            return Ok(candidate);
        }
    }
    Ok(ServerWarp::DEFAULT_ENDPOINT.to_owned())
}

/// Parses an IPv4 address or valid IPv4 CIDR and returns its host address.
pub fn parse_warp_ipv4(raw: &str, field: &str) -> Result<Ipv4Addr> {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    if let Ok(net) = trimmed.parse::<Ipv4Net>() {
        return Ok(net.addr());
    }
    bail!("invalid {field} IPv4 address '{raw}'")
}

/// Parses an IPv6 address or valid IPv6 CIDR and returns its host address.
pub fn parse_warp_ipv6(raw: &str, field: &str) -> Result<Ipv6Addr> {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<Ipv6Addr>() {
        return Ok(ip);
    }
    if let Ok(net) = trimmed.parse::<Ipv6Net>() {
        return Ok(net.addr());
    }
    bail!("invalid {field} IPv6 address '{raw}'")
}

fn build_server_warp_from_responses(
    private_key: SecretString,
    reg: &WarpRegResponse,
    patched: Option<&WarpRegResponse>,
    endpoint_override: Option<String>,
    mtu: u16,
) -> Result<ServerWarp> {
    let cfg = patched
        .and_then(|r| r.config.as_ref())
        .or(reg.config.as_ref())
        .ok_or_else(|| anyhow!("Cloudflare WARP response missing 'config' block"))?;
    let client_id = cfg
        .client_id
        .as_deref()
        .ok_or_else(|| anyhow!("Cloudflare WARP response missing config.client_id"))?;
    let reserved = decode_warp_client_id(client_id)?;
    let peer = cfg
        .peers
        .first()
        .ok_or_else(|| anyhow!("Cloudflare WARP response missing config.peers[0]"))?;
    let peer_public_key = peer
        .public_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(ServerWarp::DEFAULT_PEER_PUBLIC_KEY)
        .to_owned();
    let endpoint = resolve_warp_endpoint(peer.endpoint.as_ref(), endpoint_override)?;
    let addresses = cfg
        .interface
        .as_ref()
        .and_then(|i| i.addresses.as_ref())
        .ok_or_else(|| anyhow!("Cloudflare WARP response missing config.interface.addresses"))?;
    let v4_raw = addresses
        .v4
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("Cloudflare WARP response missing interface IPv4 address"))?;
    let ipv4 = parse_warp_ipv4(v4_raw, "WARP interface")?;
    let ipv6 = addresses
        .v6
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_warp_ipv6(s, "WARP interface"))
        .transpose()?;

    Ok(ServerWarp {
        enabled: true,
        private_key,
        peer_public_key,
        endpoint,
        ipv4,
        ipv6,
        reserved,
        mtu,
    })
}

fn build_register_body(public_key: &str) -> Result<String> {
    let install_id = random_alnum(22);
    let fcm_token = format!("{install_id}:APA91b{}", random_alnum(134));
    let tos = format_warp_tos_utc(OffsetDateTime::now_utc());
    serde_json::to_string(&json!({
        "key": public_key,
        "install_id": install_id,
        "fcm_token": fcm_token,
        "tos": tos,
        "model": "Android",
        "type": "Android",
        "locale": "en_US"
    }))
    .context("serializing Cloudflare WARP registration JSON")
}

fn parse_warp_http_json(status: u16, body: &str, op: &str) -> Result<WarpRegResponse> {
    if !(200..300).contains(&status) {
        let preview: String = body.trim().chars().take(240).collect();
        bail!("Cloudflare WARP {op} failed with HTTP {status}: {preview}");
    }
    serde_json::from_str::<WarpRegResponse>(body)
        .with_context(|| format!("failed parsing Cloudflare WARP {op} JSON response"))
}

fn validate_warp_device_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        bail!("Cloudflare WARP registration returned invalid device id");
    }
    Ok(())
}

/// Registers a new Cloudflare WARP WireGuard profile against `api_base` (testable with a mock server).
pub fn register_warp_with_base(
    api_base: &str,
    https_only: bool,
    endpoint_override: Option<String>,
    mtu: u16,
) -> Result<ServerWarp> {
    if !(1280..=1500).contains(&mtu) {
        bail!("WARP mtu must be in 1280..=1500");
    }
    let private_key = generate_x25519_awg_private_key();
    let public_key = derive_x25519_public_awg(private_key.as_str())?;
    let body = build_register_body(&public_key)?;
    let agent = warp_agent(https_only);
    let reg_url = format!("{}/reg", api_base.trim_end_matches('/'));

    let mut resp = agent
        .post(&reg_url)
        .header("User-Agent", WARP_USER_AGENT)
        .header("CF-Client-Version", WARP_CLIENT_VERSION)
        .header("Content-Type", "application/json; charset=UTF-8")
        .send(body.as_bytes())
        .context("Cloudflare WARP registration request failed")?;
    let reg_status = resp.status().as_u16();
    let reg_raw = resp
        .body_mut()
        .read_to_string()
        .context("failed reading Cloudflare WARP registration response")?;
    let reg = parse_warp_http_json(reg_status, &reg_raw, "register")?;

    let patched = if reg.warp_enabled != Some(true)
        && let (Some(id), Some(token)) = (reg.id.as_deref(), reg.token.as_deref())
    {
        validate_warp_device_id(id)?;
        let patch_url = format!("{reg_url}/{id}");
        let mut patch_resp = agent
            .patch(&patch_url)
            .header("Authorization", &format!("Bearer {token}"))
            .header("User-Agent", WARP_USER_AGENT)
            .header("CF-Client-Version", WARP_CLIENT_VERSION)
            .header("Content-Type", "application/json; charset=UTF-8")
            .send(br#"{"warp_enabled":true}"#)
            .context("Cloudflare WARP enable request failed")?;
        let patch_status = patch_resp.status().as_u16();
        let patch_raw = patch_resp
            .body_mut()
            .read_to_string()
            .context("failed reading Cloudflare WARP enable response")?;
        Some(parse_warp_http_json(patch_status, &patch_raw, "enable")?)
    } else {
        None
    };

    build_server_warp_from_responses(private_key, &reg, patched.as_ref(), endpoint_override, mtu)
}

/// Registers a new Cloudflare WARP profile directly from the local workstation.
pub fn register_warp_local(endpoint_override: Option<String>, mtu: u16) -> Result<ServerWarp> {
    register_warp_with_base(WARP_API_BASE, true, endpoint_override, mtu).map_err(|e| {
        anyhow!(
            "{e:#}\nHint: if api.cloudflareclient.com is blocked on this workstation, retry with `--via-ssh` to register through the server."
        )
    })
}

fn split_curl_status_output<'a>(stdout: &'a str, op: &str) -> Result<(u16, &'a str)> {
    let trimmed = stdout.trim_end_matches(['\r', '\n']);
    let (body, status_str) = trimmed
        .rsplit_once('\n')
        .ok_or_else(|| anyhow!("unexpected curl output during WARP {op}"))?;
    let status: u16 = status_str
        .trim()
        .parse()
        .map_err(|_| anyhow!("invalid HTTP status '{status_str}' during WARP {op}"))?;
    Ok((status, body))
}

fn validate_bearer_token(token: &str) -> Result<()> {
    if token.is_empty()
        || token.len() > 4096
        || token
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\' | '\r' | '\n'))
    {
        bail!("Cloudflare WARP registration returned an invalid bearer token");
    }
    Ok(())
}

/// Registers a new Cloudflare WARP profile via `curl` on `server` over pinned SSH.
///
/// The WireGuard private key is generated locally and never leaves the workstation;
/// only the public key is sent to Cloudflare's registration API.
pub fn register_warp_via_ssh(
    server: &Server,
    auth: SshAuth<'_>,
    endpoint_override: Option<String>,
    mtu: u16,
) -> Result<ServerWarp> {
    if !(1280..=1500).contains(&mtu) {
        bail!("WARP mtu must be in 1280..=1500");
    }
    let private_key = generate_x25519_awg_private_key();
    let public_key = derive_x25519_public_awg(private_key.as_str())?;
    let body = build_register_body(&public_key)?;
    let reg_url = format!("{WARP_API_BASE}/reg");
    let host = server.ssh_host();
    let remote_cmd = remote_bash_stdin_cmd(&server.ssh.user);

    let reg_script = format!(
        "set -euo pipefail\n\
         if ! command -v curl >/dev/null 2>&1; then\n\
           echo 'curl is required on the remote server for --via-ssh WARP registration' >&2\n\
           exit 1\n\
         fi\n\
         curl -sS --max-time 30 --proto =https --proto-redir =https -X POST \\\n\
           -H 'User-Agent: {WARP_USER_AGENT}' \\\n\
           -H 'CF-Client-Version: {WARP_CLIENT_VERSION}' \\\n\
           -H 'Content-Type: application/json; charset=UTF-8' \\\n\
           --data-binary @- -w '\\n%{{http_code}}' '{reg_url}' <<'__KINVEIL_WARP_JSON__'\n\
{body}\n\
__KINVEIL_WARP_JSON__\n"
    );
    let reg_out = run_ssh(
        &server.ssh,
        &host,
        auth,
        remote_cmd,
        Some(reg_script.as_bytes()),
    )
    .with_context(|| format!("remote WARP registration via SSH on '{}'", server.id))?;
    let (reg_status, reg_body) = split_curl_status_output(&reg_out.stdout, "register")?;
    let reg = parse_warp_http_json(reg_status, reg_body, "register")?;

    let patched = if reg.warp_enabled != Some(true)
        && let (Some(id), Some(token)) = (reg.id.as_deref(), reg.token.as_deref())
    {
        validate_warp_device_id(id)?;
        validate_bearer_token(token)?;
        let patch_url = format!("{reg_url}/{id}");
        // Pass the Bearer token via `curl --config -` on stdin so it never appears in remote argv.
        let patch_script = Zeroizing::new(format!(
            "set -euo pipefail\n\
             curl -sS --max-time 30 --proto =https --proto-redir =https -X PATCH \\\n\
               -K - -H 'User-Agent: {WARP_USER_AGENT}' \\\n\
               -H 'CF-Client-Version: {WARP_CLIENT_VERSION}' \\\n\
               -H 'Content-Type: application/json; charset=UTF-8' \\\n\
               --data-raw '{{\"warp_enabled\":true}}' -w '\\n%{{http_code}}' '{patch_url}' <<'__KINVEIL_WARP_AUTH__'\n\
header = \"Authorization: Bearer {token}\"\n\
__KINVEIL_WARP_AUTH__\n"
        ));
        let patch_out = run_ssh(
            &server.ssh,
            &host,
            auth,
            remote_cmd,
            Some(patch_script.as_bytes()),
        )
        .with_context(|| format!("remote WARP activation via SSH on '{}'", server.id))?;
        let (patch_status, patch_body) = split_curl_status_output(&patch_out.stdout, "enable")?;
        Some(parse_warp_http_json(patch_status, patch_body, "enable")?)
    } else {
        None
    };

    build_server_warp_from_responses(private_key, &reg, patched.as_ref(), endpoint_override, mtu)
}

/// Parses a `wgcf-profile.conf` / WireGuard INI configuration into a [`ServerWarp`].
pub fn parse_wgcf_profile(
    raw: &str,
    reserved_override: Option<[u8; 3]>,
    endpoint_override: Option<String>,
    mtu_override: Option<u16>,
    enabled: bool,
) -> Result<ServerWarp> {
    let mut section = "";
    let mut private_key: Option<SecretString> = None;
    let mut ipv4: Option<Ipv4Addr> = None;
    let mut ipv6: Option<Ipv6Addr> = None;
    let mut mtu: Option<u16> = None;
    let mut reserved: Option<[u8; 3]> = None;
    let mut peer_public_key: Option<String> = None;
    let mut endpoint: Option<String> = None;

    for raw_line in raw.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim();
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim();
        if val.is_empty() {
            continue;
        }
        match section.to_ascii_lowercase().as_str() {
            "interface" => match key.as_str() {
                "privatekey" => private_key = Some(SecretString::new(val)),
                "address" => {
                    for item in val.split(',') {
                        let trimmed = item.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(v4) = parse_warp_ipv4(trimmed, "WireGuard profile Address") {
                            if ipv4.is_none() {
                                ipv4 = Some(v4);
                            }
                        } else if let Ok(v6) = parse_warp_ipv6(trimmed, "WireGuard profile Address")
                        {
                            if ipv6.is_none() {
                                ipv6 = Some(v6);
                            }
                        } else {
                            bail!("invalid Address entry '{item}' in WireGuard profile");
                        }
                    }
                }
                "mtu" => {
                    let parsed: u16 = val
                        .parse()
                        .map_err(|_| anyhow!("invalid MTU '{val}' in WireGuard profile"))?;
                    mtu = Some(parsed);
                }
                "reserved" => reserved = Some(parse_warp_reserved_csv(val)?),
                "clientid" | "client_id" => reserved = Some(decode_warp_client_id(val)?),
                _ => {}
            },
            "peer" => match key.as_str() {
                "publickey" => peer_public_key = Some(val.to_owned()),
                "endpoint" => endpoint = Some(val.to_ascii_lowercase()),
                "reserved" => reserved = Some(parse_warp_reserved_csv(val)?),
                _ => {}
            },
            _ => {}
        }
    }

    let private_key =
        private_key.ok_or_else(|| anyhow!("WireGuard profile missing [Interface] PrivateKey"))?;
    let ipv4 = ipv4.ok_or_else(|| anyhow!("WireGuard profile missing IPv4 [Interface] Address"))?;
    let peer_public_key =
        peer_public_key.ok_or_else(|| anyhow!("WireGuard profile missing [Peer] PublicKey"))?;
    let endpoint = match endpoint_override {
        Some(raw_ep) => {
            let clean = raw_ep.trim().to_ascii_lowercase();
            validate_target_host_port(&clean, "--endpoint")?;
            clean
        }
        None => {
            let ep = endpoint.unwrap_or_else(|| ServerWarp::DEFAULT_ENDPOINT.to_owned());
            validate_target_host_port(&ep, "WireGuard profile Endpoint")?;
            ep
        }
    };
    let mtu = mtu_override.or(mtu).unwrap_or(ServerWarp::DEFAULT_MTU);
    let reserved = reserved_override.or(reserved).unwrap_or([0, 0, 0]);

    Ok(ServerWarp {
        enabled,
        private_key,
        peer_public_key,
        endpoint,
        ipv4,
        ipv6,
        reserved,
        mtu,
    })
}
