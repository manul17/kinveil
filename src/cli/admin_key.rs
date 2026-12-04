//! Vault-wide admin SSH key management (`kinveil admin-key`).

use std::path::Path;

use anyhow::{Result, bail};

use crate::state::{AdminSshKey, State};
use crate::store::commit_state_mutation;

use super::args::AdminKeyCommand;
use super::secrets::{SecretReader, confirm_destructive};
use super::{load_locked_state, read_private_key_file};

fn ensure_no_pending_rotation(state: &State) -> Result<()> {
    if state.admin_key.previous_private_key.is_some() {
        bail!(
            "a previous admin SSH key is still pending rotation cleanup; run `kinveil deploy` across all servers first, then `kinveil admin-key prune` before rotating or importing again (pruning before deploy would risk SSH lockout)"
        );
    }
    Ok(())
}

fn commit_admin_key_replacement(
    state_path: &Path,
    state: &mut State,
    passphrase: &str,
    replacement: AdminSshKey,
    verb: &str,
    follow_up: &str,
) -> Result<()> {
    let old_revision = state.revision;
    let keep_prev = !state.servers.is_empty();
    let old_key = std::mem::replace(&mut state.admin_key.private_key, replacement.private_key);
    state.admin_key.previous_private_key = keep_prev.then_some(old_key);
    let new_rev = commit_state_mutation(state_path, state, passphrase, old_revision)?;
    let fp = state.admin_key.fingerprint()?;
    let auth_line = state.admin_key.authorized_key_line()?;
    println!("{verb} admin SSH key (revision={new_rev}, {fp}).");
    println!("  Public key: {}", auth_line.trim_end());
    if keep_prev {
        println!("{follow_up}");
    }
    Ok(())
}

pub(super) fn cmd_admin_key(
    state_path: &Path,
    action: AdminKeyCommand,
    secrets: &mut SecretReader,
) -> Result<()> {
    match action {
        AdminKeyCommand::Show { public_only } => {
            let (_lock, _pass, state) = load_locked_state(state_path, secrets)?;
            let auth_line = state.admin_key.authorized_key_line()?;
            if public_only {
                print!("{auth_line}");
                return Ok(());
            }
            let fp = state.admin_key.fingerprint()?;
            println!("Admin SSH key:");
            println!("  Fingerprint: {fp}");
            println!("  Public key:  {}", auth_line.trim_end());
            if let Some(prev_fp) = state.admin_key.previous_fingerprint()? {
                println!(
                    "  Previous:    {prev_fp} (rotation pending — run `kinveil deploy` then `kinveil admin-key prune`)"
                );
            }
        }
        AdminKeyCommand::Import { path, yes } => {
            let pem = read_private_key_file(&path, "OpenSSH private key")?;
            let imported = AdminSshKey::from_private_key_pem(&pem)?;
            let new_pub = imported.public_key()?;

            let (_lock, pass, mut state) = load_locked_state(state_path, secrets)?;
            let cur_pub = state.admin_key.public_key()?;
            if new_pub == cur_pub {
                println!("Admin SSH key already matches {}.", path.display());
                return Ok(());
            }
            ensure_no_pending_rotation(&state)?;
            if !state.servers.is_empty() {
                confirm_destructive(
                    "Replace vault admin SSH key? (The previous key will be retained for the next `kinveil deploy` until pruned.)",
                    yes,
                )?;
            }
            commit_admin_key_replacement(
                state_path,
                &mut state,
                &pass,
                imported,
                "Imported",
                "Run `kinveil deploy` to sync authorized_keys on your servers, then `kinveil admin-key prune`.",
            )?;
        }
        AdminKeyCommand::Export => {
            let (_lock, _pass, state) = load_locked_state(state_path, secrets)?;
            let pem = state.admin_key.private_key.as_str();
            print!("{pem}");
            if !pem.ends_with('\n') {
                println!();
            }
        }
        AdminKeyCommand::Rotate { yes } => {
            let (_lock, pass, mut state) = load_locked_state(state_path, secrets)?;
            ensure_no_pending_rotation(&state)?;
            if !state.servers.is_empty() {
                confirm_destructive(
                    "Rotate vault admin SSH key? (Run `kinveil deploy` afterwards to authorize the new key on all servers.)",
                    yes,
                )?;
            }
            let fresh = AdminSshKey::generate()?;
            commit_admin_key_replacement(
                state_path,
                &mut state,
                &pass,
                fresh,
                "Rotated",
                "Run `kinveil deploy` to authorize the new key and retire the previous one, then `kinveil admin-key prune`.",
            )?;
        }
        AdminKeyCommand::Prune { yes } => {
            let (_lock, pass, mut state) = load_locked_state(state_path, secrets)?;
            if state.admin_key.previous_private_key.is_none() {
                bail!("no previous admin SSH key pending cleanup");
            }
            let disabled_ids: Vec<&str> = state
                .servers
                .iter()
                .filter(|s| !s.enabled)
                .map(|s| s.id.as_str())
                .collect();
            if !disabled_ids.is_empty() {
                eprintln!(
                    "Warning: disabled server(s) [{}] are skipped if unreachable during `kinveil deploy`; ensure they already authorize the new key before pruning.",
                    disabled_ids.join(", ")
                );
            }
            confirm_destructive(
                "Prune the previous admin SSH key from state.enc? (Only do this after `kinveil deploy` succeeded on every server.)",
                yes,
            )?;
            let old_revision = state.revision;
            state.admin_key.previous_private_key = None;
            let new_rev = commit_state_mutation(state_path, &mut state, &pass, old_revision)?;
            println!("Pruned previous admin SSH key (revision={new_rev}).");
        }
    }
    Ok(())
}
