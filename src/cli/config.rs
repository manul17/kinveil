//! Safe TOML configuration viewer/editor (`kinveil config`, `/dev/shm` tmpfs on Linux,
//! zeroed private temp dir on macOS/Windows).

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};

use crate::platform::{self, SecureTempDir};
use crate::state::{DEFAULT_CONFIG_TOML, parse_config_toml};
use crate::store::{backup_existing_state, commit_state_mutation, write_encrypted_atomic};
use crate::validate::validate_state;

use super::load_locked_state;
use super::secrets::{SecretReader, confirm_destructive, prompt_yes_no};

fn normalize_toml_text(raw: &str) -> String {
    let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    stripped.replace("\r\n", "\n")
}

fn apply_config_toml(
    state_path: &Path,
    new_toml: &str,
    secrets: &mut SecretReader,
    unchanged_msg: &str,
    success_prefix: &str,
) -> Result<()> {
    let (_lock, passphrase, mut state) = load_locked_state(state_path, secrets)?;
    if new_toml == state.config_toml() {
        println!("{unchanged_msg}");
        return Ok(());
    }
    let old_revision = state.revision;
    state.set_config_toml(new_toml)?;
    let new_rev = commit_state_mutation(state_path, &mut state, &passphrase, old_revision)?;
    println!(
        "{success_prefix} (revision={new_rev}) in {}.",
        state_path.display()
    );
    Ok(())
}

pub(crate) fn cmd_config(
    state_path: &Path,
    print: bool,
    file: Option<PathBuf>,
    reset: bool,
    yes: bool,
    secrets: &mut SecretReader,
) -> Result<()> {
    if print {
        let (_lock, _pass, state) = load_locked_state(state_path, secrets)?;
        print!("{}", state.config_toml());
        if !state.config_toml().ends_with('\n') {
            println!();
        }
        return Ok(());
    }

    if let Some(src_path) = file {
        let raw = fs::read_to_string(&src_path)
            .with_context(|| format!("reading configuration file {}", src_path.display()))?;
        let normalized = normalize_toml_text(&raw);
        parse_config_toml(&normalized)?;
        return apply_config_toml(
            state_path,
            &normalized,
            secrets,
            "No changes made.",
            "Updated configuration",
        );
    }

    if reset {
        confirm_destructive(
            "Reset configuration in state.enc to built-in defaults?",
            yes,
        )?;
        return apply_config_toml(
            state_path,
            DEFAULT_CONFIG_TOML,
            secrets,
            "Configuration already matches defaults.",
            "Reset configuration to defaults",
        );
    }

    let (_lock, passphrase, original_state) = load_locked_state(state_path, secrets)?;
    let tmp_dir = SecureTempDir::create("kinveil-config-", true)?;
    let edit_path = tmp_dir.path().join("config.toml");
    {
        let mut f = platform::open_private_new_file(&edit_path, 0o600)?;
        f.write_all(original_state.config_toml().as_bytes())?;
        f.sync_all()?;
    }

    let editor_raw = platform::read_nonempty_env("VISUAL")
        .or_else(|| platform::read_nonempty_env("EDITOR"))
        .unwrap_or_else(|| platform::default_editor().to_owned());
    let editor_parts = platform::split_editor_command(&editor_raw)?;
    let (editor_bin, editor_args) = editor_parts
        .split_first()
        .ok_or_else(|| anyhow!("empty EDITOR command"))?;

    loop {
        let status = platform::sanitized_command(editor_bin)
            .args(editor_args)
            .arg(&edit_path)
            .status()
            .with_context(|| format!("failed launching editor '{editor_bin}'"))?;
        if !status.success() {
            bail!("editor exited with status {status}; aborting without saving");
        }

        let new_bytes = fs::read(&edit_path)?;
        let edited = match String::from_utf8(new_bytes) {
            Ok(s) => normalize_toml_text(&s),
            Err(e) => {
                let err = anyhow!("configuration file must be valid UTF-8: {e}");
                eprintln!("Validation error: {err}");
                if prompt_yes_no("Re-open editor to fix?")? {
                    continue;
                }
                return Err(err);
            }
        };

        if edited == original_state.config_toml() {
            println!("No changes made.");
            return Ok(());
        }

        let mut candidate = original_state.clone();
        let validate_res = candidate.set_config_toml(edited).and_then(|()| {
            candidate.touch();
            validate_state(&candidate)
        });
        if let Err(e) = validate_res {
            eprintln!("Validation error: {e:#}");
            if prompt_yes_no("Re-open editor to fix?")? {
                continue;
            }
            return Err(e);
        }

        backup_existing_state(state_path, original_state.revision)?;
        write_encrypted_atomic(state_path, &candidate, &passphrase)?;
        println!(
            "Saved configuration (revision={}) to {}.",
            candidate.revision,
            state_path.display()
        );
        return Ok(());
    }
}
