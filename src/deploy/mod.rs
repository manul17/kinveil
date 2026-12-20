pub mod artifacts;
pub mod cloudflare;
pub mod lists;
pub mod remote;
pub mod ssh;
pub mod traffic;
pub mod verify;
pub mod warp;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};

use crate::deploy::artifacts::{RuntimeArtifacts, inspect_artifact_status, prepare_artifacts};
use crate::deploy::cloudflare::sync_subscription_dns;
use crate::deploy::lists::resolve_firewall_lists;
use crate::deploy::remote::{
    BundleOptions, build_disabled_server_bundle, build_server_bundle, remote_retire_caddy_cmd,
    remote_stage_and_exec_cmd,
};
use crate::deploy::ssh::{SshAuth, run_ssh};
use crate::deploy::verify::verify_https_subscriptions;
use crate::render::ResolvedFirewallLists;
use crate::state::{Server, State};
use crate::validate::{validate_existing_ssh_identity_file, validate_for_deploy};

const MAX_HTTP_REDIRECTS: usize = 10;

fn resolve_redirect_url(current_url: &str, location: &str) -> Result<String> {
    let loc = location.trim();
    if loc.is_empty() {
        bail!("redirect response missing Location URL");
    }
    let loc_lower = loc.to_ascii_lowercase();
    if loc_lower.starts_with("https://") || loc_lower.starts_with("http://") {
        return Ok(loc.to_owned());
    }
    if let Some((scheme_prefix, _)) = loc.split_once(':')
        && !scheme_prefix.is_empty()
        && scheme_prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        bail!("unsupported redirect URL scheme '{scheme_prefix}'");
    }
    let uri: ureq::http::Uri = current_url
        .parse()
        .map_err(|e| anyhow!("invalid current URL '{current_url}': {e}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("missing scheme in '{current_url}'"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("missing authority in '{current_url}'"))?
        .as_str();
    if loc.starts_with("//") {
        return Ok(format!("{scheme}:{loc}"));
    }
    if loc.starts_with('/') {
        return Ok(format!("{scheme}://{authority}{loc}"));
    }
    if loc.starts_with('?') {
        return Ok(format!("{scheme}://{authority}{}{loc}", uri.path()));
    }
    let base_path = uri.path();
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    Ok(format!("{scheme}://{authority}{dir}{loc}"))
}

/// Downloads bytes from `url` with bounded response size and SSRF-validated redirects.
/// When `https_only` is `true`, both the initial URL and every redirect target must satisfy
/// [`crate::validate::validate_https_url`].
pub(crate) fn fetch_url_bytes(
    url: &str,
    max_bytes: u64,
    https_only: bool,
    label: &str,
) -> Result<Vec<u8>> {
    fetch_url_bytes_checked(url, max_bytes, https_only, https_only, https_only, label)
}

fn fetch_url_bytes_checked(
    url: &str,
    max_bytes: u64,
    https_only: bool,
    validate_initial: bool,
    validate_redirects: bool,
    label: &str,
) -> Result<Vec<u8>> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(https_only)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(60)))
        .build()
        .into();

    let mut current = url.to_owned();
    for hop in 0..=MAX_HTTP_REDIRECTS {
        if (hop == 0 && validate_initial) || (hop > 0 && validate_redirects) {
            crate::validate::validate_https_url(&current, label)?;
        }
        let mut resp = agent
            .get(&current)
            .call()
            .with_context(|| format!("failed downloading {label} from {current}"))?;
        let status = resp.status();
        if status.is_redirection() {
            let loc = resp
                .headers()
                .get("location")
                .ok_or_else(|| {
                    anyhow!("{label} redirect ({status}) from {current} missing Location header")
                })?
                .to_str()
                .map_err(|_| {
                    anyhow!("{label} redirect from {current} has non-UTF-8 Location header")
                })?;
            current = resolve_redirect_url(&current, loc)?;
            continue;
        }
        if !status.is_success() {
            bail!("failed downloading {label} from {current}: HTTP {status}");
        }
        return resp
            .body_mut()
            .with_config()
            .limit(max_bytes)
            .read_to_vec()
            .with_context(|| format!("failed reading {label} body from {current}"));
    }
    bail!("too many redirects (> {MAX_HTTP_REDIRECTS}) downloading {label} from {url}");
}

#[derive(Debug, Clone, Copy)]
struct RemotePreflight {
    need_xray_bin: bool,
    need_geodata: bool,
    need_awg: bool,
    has_managed_sub: bool,
}

fn check_remote_state(
    server: &Server,
    auth: SshAuth<'_>,
    artifacts: &RuntimeArtifacts,
) -> RemotePreflight {
    let cmd = "sh -c 'for p in /usr/local/lib/kinveil/xray/xray /usr/local/lib/kinveil/awg/amneziawg-go; do [ -x \"$p\" ] && sha256sum \"$p\" || true; done; for p in /usr/local/lib/kinveil/xray/geoip.dat /usr/local/lib/kinveil/xray/geosite.dat; do [ -f \"$p\" ] && sha256sum \"$p\" || true; done; [ -f /etc/kinveil/.managed-sub ] && echo MANAGED_SUB || true'";
    let host = server.ssh_host();
    let Ok(out) = run_ssh(&server.ssh, &host, auth, cmd, None) else {
        return RemotePreflight {
            need_xray_bin: true,
            need_geodata: true,
            need_awg: true,
            has_managed_sub: true,
        };
    };
    let mut need_xray_bin = true;
    let mut have_geoip = false;
    let mut have_geosite = false;
    let mut need_awg = true;
    let mut has_managed_sub = false;
    for line in out.stdout.lines() {
        let trimmed = line.trim();
        if trimmed == "MANAGED_SUB" {
            has_managed_sub = true;
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(hash), Some(path)) = (parts.next(), parts.next()) else {
            continue;
        };
        if path == "/usr/local/lib/kinveil/xray/xray"
            && hash.eq_ignore_ascii_case(&artifacts.xray_sha256)
        {
            need_xray_bin = false;
        } else if path == "/usr/local/lib/kinveil/xray/geoip.dat"
            && hash.eq_ignore_ascii_case(&artifacts.geoip_sha256)
        {
            have_geoip = true;
        } else if path == "/usr/local/lib/kinveil/xray/geosite.dat"
            && hash.eq_ignore_ascii_case(&artifacts.geosite_sha256)
        {
            have_geosite = true;
        } else if path == "/usr/local/lib/kinveil/awg/amneziawg-go"
            && hash.eq_ignore_ascii_case(&artifacts.awg_sha256)
        {
            need_awg = false;
        }
    }
    RemotePreflight {
        need_xray_bin,
        need_geodata: !(have_geoip && have_geosite),
        need_awg,
        has_managed_sub,
    }
}

fn deploy_bundles_parallel<'a>(
    bundles: &'a [(&'a Server, Vec<u8>)],
    auth: SshAuth<'_>,
) -> Vec<(&'a str, Result<()>)> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = bundles
            .iter()
            .map(|(server, bundle)| {
                let server = *server;
                let bundle = bundle.as_slice();
                scope.spawn(move || {
                    let cmd = remote_stage_and_exec_cmd(&server.ssh.user);
                    let host = server.ssh_host();
                    let res = run_ssh(&server.ssh, &host, auth, &cmd, Some(bundle)).map(|_| ());
                    (server.id.as_str(), res)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("deploy worker thread panicked"))
            .collect()
    })
}

#[derive(Debug, Clone)]
pub struct DeployOptions {
    pub dry_run: bool,
    pub server_filter: Option<String>,
    pub skip_dns: bool,
    pub takeover: bool,
    pub ssh_key_override: Option<PathBuf>,
}

pub fn run_deploy(state: &State, opts: &DeployOptions) -> Result<()> {
    validate_for_deploy(state).context("validation failed")?;

    if let Some(id) = &opts.server_filter
        && !state.servers.iter().any(|s| s.id == *id)
    {
        bail!("unknown server id '{id}'");
    }
    if let Some(ref key_path) = opts.ssh_key_override {
        validate_existing_ssh_identity_file(key_path, "--ssh-key")?;
    }

    let settings = state.settings();
    let enabled_users = state.users.values().filter(|u| u.enabled).count();
    let sub_server = state
        .active_subscription_server()
        .expect("validate_for_deploy guarantees active subscription server");
    let sub_in_scope = opts
        .server_filter
        .as_deref()
        .is_none_or(|only| only == sub_server.id);

    let in_scope_servers: Vec<&Server> = state
        .servers
        .iter()
        .filter(|s| {
            opts.server_filter
                .as_deref()
                .is_none_or(|only| s.id == only)
        })
        .collect();
    let enabled_servers: Vec<&Server> = in_scope_servers
        .iter()
        .copied()
        .filter(|s| s.enabled)
        .collect();

    let mut need_xray = false;
    let mut need_any_vpn = false;
    let mut need_awg = false;
    for s in &enabled_servers {
        let eff = state.effective_server_config(s);
        need_xray |= eff.has_xray;
        need_any_vpn |= eff.has_any_vpn_protocol;
        need_awg |= eff.has_amneziawg;
    }
    let need_xray_geodata = need_xray && settings.firewall.needs_xray_geodata();
    let need_country_geoip = need_any_vpn && settings.firewall.needs_country_geoip();
    let need_geodata_any = need_xray_geodata || need_country_geoip;

    if opts.dry_run {
        let art =
            inspect_artifact_status(&settings.artifacts, need_xray_geodata, need_country_geoip)?;
        println!("DRY RUN — no remote SSH, DNS, or HTTP calls will be made.");
        println!("State revision: {} ({})", state.revision, state.updated_at);
        println!("Enabled users: {enabled_users}");
        match &opts.ssh_key_override {
            Some(path) => println!("Admin SSH auth: transient --ssh-key ({})", path.display()),
            None => {
                let fp = state
                    .admin_key
                    .fingerprint()
                    .unwrap_or_else(|_| "<invalid>".to_owned());
                let rot = if state.admin_key.previous_private_key.is_some() {
                    " (+ previous key fallback pending rotation)"
                } else {
                    ""
                };
                println!("Admin SSH auth: vault key ({fp}){rot}");
            }
        }
        if settings.artifacts.has_overrides() {
            println!("Artifact overrides: configured in [artifacts]");
        }
        println!(
            "Artifact xray: {} ({})",
            if !need_xray {
                "not required"
            } else if art.xray_cached {
                "cached"
            } else {
                "needs download"
            },
            art.xray_path.display()
        );
        if need_geodata_any {
            let label = match (need_country_geoip, need_xray_geodata) {
                (true, true) | (false, true) => "geoip.dat + geosite.dat",
                (true, false) => "geoip.dat",
                (false, false) => unreachable!(),
            };
            println!(
                "Artifact geodata: {} ({label})",
                if art.geodata_cached {
                    "cached"
                } else {
                    "needs download"
                }
            );
        }
        if need_any_vpn
            && (settings.firewall.has_dynamic_ip_lists()
                || !settings.firewall.xray.block_domain_lists.is_empty())
        {
            println!(
                "Firewall blocklists: countries=[{}], ip_lists={}, domain_lists={}, auto_update={}",
                settings.firewall.block_countries.join(","),
                settings.firewall.block_ip_lists.len(),
                settings.firewall.xray.block_domain_lists.len(),
                if settings.firewall.auto_update_active() {
                    format!("{}h", settings.firewall.auto_update.interval_hours)
                } else {
                    "disabled".to_owned()
                }
            );
        }
        println!(
            "Artifact amneziawg-go: {} ({})",
            if !need_awg {
                "not required"
            } else if art.awg_cached {
                "cached"
            } else {
                "needs download"
            },
            art.awg_path.display()
        );
        for s in &in_scope_servers {
            let eff = state.effective_server_config(s);
            let roles = s.roles_list(eff.is_subscription);
            if s.enabled {
                let ports = eff.summary_ports();
                let sni_note = eff
                    .summary_sni()
                    .map(|sni| format!(" sni={sni}"))
                    .unwrap_or_default();
                let warp_note = if eff.has_warp { " warp=on" } else { "" };
                let traffic_note = if eff.has_traffic { " traffic=on" } else { "" };
                println!(
                    "  [DEPLOY] {} ({}, {}) roles=[{}] ports=[{}]{}{}{} ssh={}:{}",
                    s.id,
                    s.label,
                    s.public_ipv4,
                    roles.join(","),
                    ports,
                    sni_note,
                    warp_note,
                    traffic_note,
                    s.ssh_host(),
                    s.ssh.port.get()
                );
                if eff.has_warp
                    && let Some(warp) = s.vpn.as_ref().and_then(|v| v.warp.as_ref())
                {
                    println!("    [WARP] outbound wireguard -> {}", warp.endpoint);
                }
                for (port, exit, exit_port) in state.hysteria2_relays(s) {
                    println!(
                        "    [Hysteria2 relay] {}:{port}/udp → {}:{exit_port}/udp",
                        s.id, exit.id
                    );
                }
            } else {
                println!(
                    "  [RETIRE] {} ({}, {}) enabled=false -> stop VPN/sub units and sync admin SSH key if reachable",
                    s.id, s.label, s.public_ipv4
                );
            }
        }
        match (&state.subscription.cloudflare, opts.skip_dns, sub_in_scope) {
            (Some(_), false, true) => println!(
                "  [DNS] Cloudflare sync {} -> A={}{}",
                state.subscription.domain,
                sub_server.public_ipv4,
                sub_server
                    .public_ipv6
                    .map(|v6| format!(" AAAA={v6}"))
                    .unwrap_or_else(|| " AAAA=<delete if present>".to_owned())
            ),
            (Some(_), false, false) => {
                println!("  [DNS] skipped (--server filter excluded subscription host)")
            }
            (Some(_), true, _) => println!("  [DNS] skipped (--skip-dns)"),
            (None, _, _) => println!("  [DNS] not configured in state (skipped)"),
        }
        return Ok(());
    }

    let artifacts = prepare_artifacts(
        need_xray,
        need_xray_geodata,
        need_country_geoip,
        need_awg,
        &settings.artifacts,
    )?;
    let fw_lists = if need_any_vpn {
        resolve_firewall_lists(&settings.firewall, &artifacts.geoip_bytes)?
    } else {
        ResolvedFirewallLists::default()
    };

    let ssh_auth = opts
        .ssh_key_override
        .as_deref()
        .map_or(SshAuth::Vault(&state.admin_key), SshAuth::IdentityFile);

    let preflights: Vec<RemotePreflight> = std::thread::scope(|scope| {
        let handles: Vec<_> = enabled_servers
            .iter()
            .map(|server| {
                let server = *server;
                let artifacts = &artifacts;
                scope.spawn(move || {
                    let eff = state.effective_server_config(server);
                    if eff.has_xray || eff.has_amneziawg || !eff.is_subscription {
                        check_remote_state(server, ssh_auth, artifacts)
                    } else {
                        RemotePreflight {
                            need_xray_bin: false,
                            need_geodata: false,
                            need_awg: false,
                            has_managed_sub: false,
                        }
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("preflight worker thread panicked"))
            .collect()
    });

    let mut non_sub_bundles = Vec::new();
    let mut sub_bundles = Vec::new();
    let mut disabled_bundles = Vec::new();
    let mut non_sub_servers_for_deferred_caddy_check = Vec::new();

    for (server, preflight) in enabled_servers.iter().zip(preflights.iter()) {
        let server = *server;
        let eff = state.effective_server_config(server);
        let defer_caddy = eff.should_defer_caddy_retire();
        let bundle = build_server_bundle(
            state,
            server,
            &artifacts,
            &fw_lists,
            BundleOptions {
                defer_caddy_retire: defer_caddy,
                include_xray_bin: eff.has_xray && preflight.need_xray_bin,
                include_geodata: eff.has_xray && need_xray_geodata && preflight.need_geodata,
                include_awg_bin: eff.has_amneziawg && preflight.need_awg,
                allow_takeover: opts.takeover,
            },
        )
        .with_context(|| format!("failed building deploy bundle for {}", server.id))?;
        if !eff.is_subscription {
            if defer_caddy && preflight.has_managed_sub {
                non_sub_servers_for_deferred_caddy_check.push(server);
            }
            non_sub_bundles.push((server, bundle));
        } else {
            sub_bundles.push((server, bundle));
        }
    }

    for server in in_scope_servers.iter().copied().filter(|s| !s.enabled) {
        let bundle = build_disabled_server_bundle(state, server)
            .with_context(|| format!("failed building deploy bundle for {}", server.id))?;
        disabled_bundles.push((server, bundle));
    }

    let mut deploy_errors: Vec<String> = Vec::new();
    let mut server_results: Vec<(String, String)> = Vec::new();

    // 1. Converge non-subscription exit nodes before updating DNS or publishing subscriptions.
    for (server_id, res) in deploy_bundles_parallel(&non_sub_bundles, ssh_auth) {
        match res {
            Ok(()) => server_results.push((server_id.to_owned(), "OK".to_owned())),
            Err(e) => {
                let msg = format!("{server_id}: {e}");
                server_results.push((server_id.to_owned(), format!("FAILED ({e})")));
                deploy_errors.push(msg);
            }
        }
    }

    // 2. Sync Cloudflare DNS before starting/reloading Caddy on the subscription host
    //    so its initial ACME challenge sees up-to-date records immediately.
    let mut dns_ok = true;
    let dns_summary = if !sub_in_scope {
        "SKIPPED (--server filter excluded subscription host)".to_owned()
    } else if opts.skip_dns {
        "SKIPPED (--skip-dns)".to_owned()
    } else if state.subscription.cloudflare.is_some() {
        match sync_subscription_dns(&state.subscription, sub_server) {
            Ok((s, _changed)) => format!("OK ({s})"),
            Err(e) => {
                dns_ok = false;
                deploy_errors.push(format!("cloudflare DNS: {e}"));
                format!("FAILED ({e})")
            }
        }
    } else {
        "SKIPPED (not configured)".to_owned()
    };

    // 3. Deploy the subscription host now that VPN nodes and DNS are converged.
    for (server_id, res) in deploy_bundles_parallel(&sub_bundles, ssh_auth) {
        match res {
            Ok(()) => server_results.push((server_id.to_owned(), "OK".to_owned())),
            Err(e) => {
                let msg = format!("{server_id}: {e}");
                server_results.push((server_id.to_owned(), format!("FAILED ({e})")));
                deploy_errors.push(msg);
            }
        }
    }

    let mut https_ok = true;
    let https_summary = if !sub_in_scope {
        "SKIPPED (--server filter excluded subscription host)".to_owned()
    } else {
        match verify_https_subscriptions(state, Duration::from_secs(90)) {
            Ok(n) => format!("OK ({n} enabled subscription(s) verified)"),
            Err(e) => {
                https_ok = false;
                deploy_errors.push(format!("https verify: {e}"));
                format!("FAILED ({e})")
            }
        }
    };

    if sub_in_scope && dns_ok && https_ok {
        let retire_targets: Vec<&Server> = non_sub_servers_for_deferred_caddy_check
            .into_iter()
            .filter(|server| {
                server_results
                    .iter()
                    .any(|(id, st)| id == &server.id && st == "OK")
            })
            .collect();
        let retire_results: Vec<(&str, Result<()>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = retire_targets
                .iter()
                .map(|server| {
                    let server = *server;
                    scope.spawn(move || {
                        let cmd = remote_retire_caddy_cmd(&server.ssh.user);
                        let host = server.ssh_host();
                        let res = run_ssh(&server.ssh, &host, ssh_auth, &cmd, None).map(|_| ());
                        (server.id.as_str(), res)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("caddy retire worker thread panicked"))
                .collect()
        });
        for (server_id, res) in retire_results {
            if let Err(e) = res {
                deploy_errors.push(format!("retire caddy on {server_id}: {e}"));
            }
        }
    } else if sub_in_scope {
        eprintln!(
            "WARNING: aborting retiring Caddy/disabled-server cleanup because DNS or HTTPS verification failed!"
        );
    }

    if (sub_in_scope && dns_ok && https_ok) || opts.server_filter.is_some() {
        for (server_id, res) in deploy_bundles_parallel(&disabled_bundles, ssh_auth) {
            match res {
                Ok(()) => {
                    server_results.push((server_id.to_owned(), "STOPPED (disabled)".to_owned()))
                }
                Err(e) => {
                    eprintln!(
                        "Warning: could not reach disabled server {server_id} over SSH ({e}); skipping remote stop"
                    );
                    server_results
                        .push((server_id.to_owned(), format!("UNREACHABLE/DISABLED ({e})")));
                }
            }
        }
    }

    println!("Deploy summary:");
    for (id, status) in &server_results {
        println!("  server {id}: {status}");
    }
    println!("  DNS:   {dns_summary}");
    println!("  HTTPS: {https_summary}");

    if !deploy_errors.is_empty() {
        bail!("deploy completed with errors: {}", deploy_errors.join("; "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::thread;

    use super::{fetch_url_bytes, fetch_url_bytes_checked, resolve_redirect_url};

    fn spawn_redirect_server(location: &'static str) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).expect("write redirect");
            stream.flush().expect("flush");
        });
        (format!("http://{addr}/start"), handle)
    }

    #[test]
    fn resolve_redirect_url_handles_relative_and_rejects_non_http_schemes() {
        assert_eq!(
            resolve_redirect_url("https://a.example/dir/file.txt", "next.txt").unwrap(),
            "https://a.example/dir/next.txt"
        );
        assert_eq!(
            resolve_redirect_url("https://a.example/dir/file.txt", "/root.txt").unwrap(),
            "https://a.example/root.txt"
        );
        assert_eq!(
            resolve_redirect_url("https://a.example/dir/file.txt", "//b.example/x").unwrap(),
            "https://b.example/x"
        );
        assert_eq!(
            resolve_redirect_url("https://a.example/dir/file.txt", "?token=1").unwrap(),
            "https://a.example/dir/file.txt?token=1"
        );
        assert_eq!(
            resolve_redirect_url("https://a.example/x", "HTTPS://b.example/y").unwrap(),
            "HTTPS://b.example/y"
        );
        assert!(resolve_redirect_url("https://a.example/x", "file:///etc/passwd").is_err());
        assert!(resolve_redirect_url("https://a.example/x", "ftp://b.example/x").is_err());
    }

    #[test]
    fn fetch_url_bytes_rejects_ssrf_and_http_downgrade_redirects() {
        assert!(fetch_url_bytes("http://example.com/list.txt", 1024, true, "test").is_err());
        assert!(fetch_url_bytes("https://127.0.0.1/list.txt", 1024, true, "test").is_err());
        assert!(fetch_url_bytes("https://127.1/list.txt", 1024, true, "test").is_err());

        for bad_location in [
            "http://example.com/downgrade",
            "https://127.0.0.1/loopback",
            "https://169.254.169.254/latest/meta-data/",
            "https://2130706433/decimal-loopback",
            "file:///etc/passwd",
        ] {
            let (url, handle) = spawn_redirect_server(bad_location);
            let err = fetch_url_bytes_checked(&url, 1024, false, false, true, "test")
                .expect_err(&format!("redirect to {bad_location} must be rejected"));
            handle.join().expect("join redirect server");
            assert!(
                !err.to_string().is_empty(),
                "expected descriptive rejection for {bad_location}"
            );
        }
    }
}
