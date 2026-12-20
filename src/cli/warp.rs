//! Per-server Cloudflare WARP WireGuard profile management (`kinveil server warp ...`).

use std::path::Path;

use anyhow::{Result, anyhow, bail};

use super::args::ServerWarpCommand;
use super::secrets::{SecretReader, confirm_destructive};
use super::{MutationMessage, load_locked_state, mutate_state_and_report, read_private_key_file};
use crate::deploy::ssh::SshAuth;
use crate::deploy::warp::{
    format_warp_reserved, parse_warp_ipv4, parse_warp_ipv6, parse_warp_reserved_csv,
    parse_wgcf_profile, register_warp_local, register_warp_via_ssh,
};
use crate::state::{SecretString, Server, ServerVpn, ServerWarp, State};
use crate::store::commit_state_mutation;
use crate::validate::{validate_existing_ssh_identity_file, validate_target_host_port};

fn require_vpn_with_xray<'a>(state: &'a State, id: &str) -> Result<(&'a Server, &'a ServerVpn)> {
    let srv = state.server(id)?;
    let vpn = srv.vpn.as_ref().ok_or_else(|| {
        anyhow!(
            "server '{id}' does not have the 'vpn' role; enable it with `kinveil server update {id} --roles vpn,...`"
        )
    })?;
    if !state.effective_server_config(srv).has_xray {
        bail!(
            "server '{id}' has no active Xray protocol (vless or hysteria2); enable one before enabling WARP"
        );
    }
    Ok((srv, vpn))
}

fn format_warp_summary(warp: &ServerWarp) -> Result<String> {
    let v6 = warp
        .ipv6
        .map_or_else(|| "-".to_owned(), |ip| ip.to_string());
    Ok(format!(
        "endpoint={}, ipv4={}, ipv6={v6}, reserved={}, mtu={}, pbk={}",
        warp.endpoint,
        warp.ipv4,
        format_warp_reserved(warp.reserved),
        warp.mtu,
        warp.public_key()?
    ))
}

pub(super) fn cmd_server_warp(
    state_path: &Path,
    action: ServerWarpCommand,
    secrets: &mut SecretReader,
) -> Result<()> {
    match action {
        ServerWarpCommand::Register {
            id,
            via_ssh,
            ssh_key,
            endpoint,
            mtu,
            force,
        } => {
            if let Some(ref key_path) = ssh_key {
                validate_existing_ssh_identity_file(key_path, "--ssh-key")?;
            }
            if let Some(ref ep) = endpoint {
                validate_target_host_port(ep.trim(), "--endpoint")?;
            }
            if !(1280..=1500).contains(&mtu) {
                bail!("--mtu must be in 1280..=1500");
            }
            let (_lock, pass, mut state) = load_locked_state(state_path, secrets)?;
            let (srv_snapshot, admin_key_snapshot) = {
                let (srv, vpn) = require_vpn_with_xray(&state, &id)?;
                if vpn.warp.is_some() && !force {
                    bail!(
                        "server '{id}' already has WARP configured; pass --force to replace it or use `kinveil server warp update {id}`"
                    );
                }
                (srv.clone(), state.admin_key.clone())
            };

            let warp = if via_ssh {
                let auth = ssh_key
                    .as_deref()
                    .map_or(SshAuth::Vault(&admin_key_snapshot), SshAuth::IdentityFile);
                register_warp_via_ssh(&srv_snapshot, auth, endpoint, mtu)?
            } else {
                register_warp_local(endpoint, mtu)?
            };
            let summary = format_warp_summary(&warp)?;
            let old_revision = state.revision;
            state
                .server_mut(&id)?
                .vpn
                .as_mut()
                .expect("checked vpn present")
                .warp = Some(warp);
            let rev = commit_state_mutation(state_path, &mut state, &pass, old_revision)?;
            println!(
                "Registered Cloudflare WARP on server '{id}' ({summary}) (revision={rev}). Run `kinveil deploy` to apply changes."
            );
        }
        ServerWarpCommand::Import {
            id,
            path,
            reserved,
            endpoint,
            mtu,
            disabled,
            force,
        } => {
            let reserved_ovr = reserved
                .as_deref()
                .map(parse_warp_reserved_csv)
                .transpose()?;
            let raw = read_private_key_file(&path, "WARP profile")?;
            let warp = parse_wgcf_profile(&raw, reserved_ovr, endpoint, mtu, !disabled)?;
            let summary = format_warp_summary(&warp)?;
            mutate_state_and_report(state_path, secrets, move |state| {
                if !disabled {
                    let _ = require_vpn_with_xray(state, &id)?;
                }
                let srv = state.server_mut(&id)?;
                let vpn = srv.vpn.as_mut().ok_or_else(|| {
                    anyhow!(
                        "server '{id}' does not have the 'vpn' role; enable it with `kinveil server update {id} --roles vpn,...`"
                    )
                })?;
                if vpn.warp.is_some() && !force {
                    bail!("server '{id}' already has WARP configured; pass --force to replace it");
                }
                vpn.warp = Some(warp);
                Ok(MutationMessage::with_note(
                    format!("Imported Cloudflare WARP profile for server '{id}' ({summary})"),
                    " Run `kinveil deploy` to apply changes.",
                ))
            })?;
        }
        ServerWarpCommand::Set {
            id,
            ipv4,
            ipv6,
            peer_public_key,
            endpoint,
            reserved,
            mtu,
            disabled,
            force,
        } => {
            let parsed_ipv4 = parse_warp_ipv4(&ipv4, "--ipv4")?;
            let parsed_ipv6 = ipv6
                .as_deref()
                .map(|raw| parse_warp_ipv6(raw, "--ipv6"))
                .transpose()?;
            let clean_endpoint = endpoint.trim().to_ascii_lowercase();
            validate_target_host_port(&clean_endpoint, "--endpoint")?;
            let parsed_reserved = parse_warp_reserved_csv(&reserved)?;
            if !(1280..=1500).contains(&mtu) {
                bail!("--mtu must be in 1280..=1500");
            }
            let (_lock, pass, mut state) = load_locked_state(state_path, secrets)?;
            {
                if !disabled {
                    let _ = require_vpn_with_xray(&state, &id)?;
                }
                let srv = state.server(&id)?;
                let vpn = srv.vpn.as_ref().ok_or_else(|| {
                    anyhow!(
                        "server '{id}' does not have the 'vpn' role; enable it with `kinveil server update {id} --roles vpn,...`"
                    )
                })?;
                if vpn.warp.is_some() && !force {
                    bail!("server '{id}' already has WARP configured; pass --force to replace it");
                }
            }
            let priv_key = secrets.prompt_one("WARP WireGuard private key (base64): ")?;
            let warp = ServerWarp {
                enabled: !disabled,
                private_key: SecretString::new(priv_key.trim()),
                peer_public_key: peer_public_key.trim().to_owned(),
                endpoint: clean_endpoint,
                ipv4: parsed_ipv4,
                ipv6: parsed_ipv6,
                reserved: parsed_reserved,
                mtu,
            };
            let summary = format_warp_summary(&warp)?;
            let old_revision = state.revision;
            state
                .server_mut(&id)?
                .vpn
                .as_mut()
                .expect("checked vpn present")
                .warp = Some(warp);
            let rev = commit_state_mutation(state_path, &mut state, &pass, old_revision)?;
            println!(
                "Saved Cloudflare WARP config for server '{id}' ({summary}) (revision={rev}). Run `kinveil deploy` to apply changes."
            );
        }
        ServerWarpCommand::Update {
            id,
            endpoint,
            mtu,
            reserved,
            ipv4,
            ipv6,
            clear_ipv6,
        } => {
            if endpoint.is_none()
                && mtu.is_none()
                && reserved.is_none()
                && ipv4.is_none()
                && ipv6.is_none()
                && !clear_ipv6
            {
                bail!(
                    "specify at least one update flag (--endpoint, --mtu, --reserved, --ipv4, --ipv6, or --clear-ipv6)"
                );
            }
            let clean_ep = endpoint
                .map(|raw| {
                    let clean = raw.trim().to_ascii_lowercase();
                    validate_target_host_port(&clean, "--endpoint")?;
                    Ok::<_, anyhow::Error>(clean)
                })
                .transpose()?;
            let parsed_reserved = reserved
                .as_deref()
                .map(parse_warp_reserved_csv)
                .transpose()?;
            let parsed_ipv4 = ipv4
                .as_deref()
                .map(|raw| parse_warp_ipv4(raw, "--ipv4"))
                .transpose()?;
            let parsed_ipv6 = ipv6
                .as_deref()
                .map(|raw| parse_warp_ipv6(raw, "--ipv6"))
                .transpose()?;

            mutate_state_and_report(state_path, secrets, move |state| {
                let srv = state.server_mut(&id)?;
                let warp = srv
                    .vpn
                    .as_mut()
                    .and_then(|v| v.warp.as_mut())
                    .ok_or_else(|| {
                        anyhow!(
                            "WARP is not configured on server '{id}'; run `kinveil server warp register {id}` first"
                        )
                    })?;
                if let Some(ep) = clean_ep {
                    warp.endpoint = ep;
                }
                if let Some(m) = mtu {
                    warp.mtu = m;
                }
                if let Some(res) = parsed_reserved {
                    warp.reserved = res;
                }
                if let Some(ip4) = parsed_ipv4 {
                    warp.ipv4 = ip4;
                }
                if clear_ipv6 {
                    warp.ipv6 = None;
                } else if let Some(ip6) = parsed_ipv6 {
                    warp.ipv6 = Some(ip6);
                }
                let summary = format_warp_summary(warp)?;
                Ok(MutationMessage::with_note(
                    format!("Updated Cloudflare WARP on server '{id}' ({summary})"),
                    " Run `kinveil deploy` to apply changes.",
                ))
            })?;
        }
        ServerWarpCommand::Enable { id } => {
            mutate_state_and_report(state_path, secrets, move |state| {
                let _ = require_vpn_with_xray(state, &id)?;
                let warp = state
                    .server_mut(&id)?
                    .vpn
                    .as_mut()
                    .and_then(|v| v.warp.as_mut())
                    .ok_or_else(|| {
                        anyhow!(
                            "WARP is not configured on server '{id}'; run `kinveil server warp register {id}` first"
                        )
                    })?;
                warp.enabled = true;
                Ok(MutationMessage::with_note(
                    format!("Enabled Cloudflare WARP on server '{id}'"),
                    " Run `kinveil deploy` to apply changes.",
                ))
            })?;
        }
        ServerWarpCommand::Disable { id } => {
            mutate_state_and_report(state_path, secrets, move |state| {
                let warp = state
                    .server_mut(&id)?
                    .vpn
                    .as_mut()
                    .and_then(|v| v.warp.as_mut())
                    .ok_or_else(|| anyhow!("WARP is not configured on server '{id}'"))?;
                warp.enabled = false;
                Ok(MutationMessage::with_note(
                    format!("Disabled Cloudflare WARP on server '{id}'"),
                    " Run `kinveil deploy` to apply changes.",
                ))
            })?;
        }
        ServerWarpCommand::Remove { id, yes } => {
            confirm_destructive(
                &format!("Remove Cloudflare WARP credentials from server '{id}'?"),
                yes,
            )?;
            mutate_state_and_report(state_path, secrets, move |state| {
                let vpn = state
                    .server_mut(&id)?
                    .vpn
                    .as_mut()
                    .ok_or_else(|| anyhow!("server '{id}' does not have the 'vpn' role"))?;
                if vpn.warp.is_none() {
                    bail!("WARP is not configured on server '{id}'");
                }
                vpn.warp = None;
                Ok(MutationMessage::with_note(
                    format!("Removed Cloudflare WARP credentials from server '{id}'"),
                    " Run `kinveil deploy` to apply changes.",
                ))
            })?;
        }
    }
    Ok(())
}
