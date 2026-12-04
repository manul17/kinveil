use std::ffi::OsString;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use ssh_key::PublicKey;

use crate::platform;
use crate::state::{AdminSshKey, ServerSsh};
use crate::validate::validate_existing_ssh_identity_file;

fn record_host_key_candidate(
    key_type: &str,
    key_b64: &str,
    ed25519_match: &mut Option<String>,
    fallback_match: &mut Option<String>,
) {
    let candidate = format!("{key_type} {key_b64}");
    if PublicKey::from_openssh(&candidate).is_ok() {
        if key_type == "ssh-ed25519" && ed25519_match.is_none() {
            *ed25519_match = Some(candidate);
        } else if fallback_match.is_none() {
            *fallback_match = Some(candidate);
        }
    }
}

/// Look up an SSH host public key in `known_hosts` (supporting both plaintext and hashed entries),
/// preferring `ssh-ed25519` over other valid OpenSSH host key algorithms.
pub fn lookup_known_hosts_key(
    known_hosts_path: &Path,
    host: &str,
    port: u16,
) -> Result<Option<String>> {
    if !known_hosts_path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(known_hosts_path)?;
    let bracketed = format!("[{host}]:{port}");
    let mut ed25519_match: Option<String> = None;
    let mut fallback_match: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hosts_field) = parts.next() else {
            continue;
        };
        let Some(key_type) = parts.next() else {
            continue;
        };
        let Some(key_b64) = parts.next() else {
            continue;
        };
        if hosts_field.starts_with("|1|") {
            continue;
        }
        let host_matches = hosts_field.split(',').any(|entry| {
            if port == 22 {
                entry == host || entry == bracketed
            } else {
                entry == bracketed
            }
        });
        if !host_matches {
            continue;
        }
        record_host_key_candidate(key_type, key_b64, &mut ed25519_match, &mut fallback_match);
        if ed25519_match.is_some() {
            return Ok(ed25519_match);
        }
    }

    if ed25519_match.is_none() && fallback_match.is_none() {
        let queries: Vec<&str> = if port == 22 {
            vec![host, &bracketed]
        } else {
            vec![&bracketed]
        };
        for query in queries {
            let Ok(out) = platform::sanitized_command("ssh-keygen")
                .args(["-F", query, "-f"])
                .arg(known_hosts_path)
                .stdin(Stdio::null())
                .output()
            else {
                break;
            };
            if !out.status.success() {
                continue;
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            for raw_line in stdout.lines() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let mut parts = line.split_whitespace();
                let Some(_hosts_field) = parts.next() else {
                    continue;
                };
                let Some(key_type) = parts.next() else {
                    continue;
                };
                let Some(key_b64) = parts.next() else {
                    continue;
                };
                record_host_key_candidate(
                    key_type,
                    key_b64,
                    &mut ed25519_match,
                    &mut fallback_match,
                );
            }
            if ed25519_match.is_some() {
                break;
            }
        }
    }

    Ok(ed25519_match.or(fallback_match))
}

pub struct SshOutput {
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Copy)]
pub enum SshAuth<'a> {
    /// Authenticate with the vault's embedded Ed25519 admin key (trying `previous_private_key`
    /// in the same OpenSSH handshake during pending rotation).
    Vault(&'a AdminSshKey),
    /// Authenticate with a transient operator-supplied local OpenSSH private key file.
    IdentityFile(&'a Path),
}

fn write_private_pem(path: &Path, pem: &str) -> Result<()> {
    let mut f = platform::open_private_new_file(path, 0o600)?;
    f.write_all(pem.as_bytes())?;
    if !pem.ends_with('\n') {
        f.write_all(b"\n")?;
    }
    f.sync_all()?;
    Ok(())
}

/// Ephemeral private directory holding the pinned `known_hosts` file and (for vault auth)
/// temporary `id_ed25519` (+ optional `id_ed25519_prev`) files. All files are closed before
/// spawning `ssh` (required by OpenSSH for Windows) and zeroed before deletion on drop.
struct EphemeralSshFiles {
    _dir: platform::SecureTempDir,
    known_hosts_path: PathBuf,
    identity_paths: Vec<PathBuf>,
}

impl EphemeralSshFiles {
    fn create(known_hosts_line: &str, auth: SshAuth<'_>) -> Result<Self> {
        let dir = platform::SecureTempDir::create("kinveil-ssh-", false)?;
        let known_hosts_path = dir.path().join("known_hosts");
        {
            let mut f = platform::open_private_new_file(&known_hosts_path, 0o600)?;
            f.write_all(known_hosts_line.as_bytes())?;
            f.sync_all()?;
        }
        let identity_paths = match auth {
            SshAuth::Vault(admin_key) => {
                let mut paths = Vec::with_capacity(2);
                let primary = dir.path().join("id_ed25519");
                write_private_pem(&primary, admin_key.private_key.as_str())?;
                paths.push(primary);
                if let Some(ref prev) = admin_key.previous_private_key {
                    let prev_path = dir.path().join("id_ed25519_prev");
                    write_private_pem(&prev_path, prev.as_str())?;
                    paths.push(prev_path);
                }
                paths
            }
            SshAuth::IdentityFile(path) => {
                validate_existing_ssh_identity_file(path, "--ssh-key")?;
                vec![path.to_path_buf()]
            }
        };
        Ok(Self {
            _dir: dir,
            known_hosts_path,
            identity_paths,
        })
    }
}

pub(crate) fn format_known_hosts_entry(host: &str, port: u16, pub_key: &str) -> String {
    if port == 22 {
        format!("{} {}", host, pub_key.trim())
    } else {
        format!("[{}]:{} {}", host, port, pub_key.trim())
    }
}

fn format_known_hosts_line(ssh: &ServerSsh, effective_host: &str) -> String {
    format!(
        "{}\n",
        format_known_hosts_entry(effective_host, ssh.port.get(), &ssh.host_public_key)
    )
}

pub(crate) fn shell_single_quote(s: &str) -> String {
    let escaped = s.replace('\'', r#"'\''"#);
    format!("'{escaped}'")
}

fn format_user_known_hosts_opt(known_hosts_path: &Path) -> Result<OsString> {
    let raw_bytes = known_hosts_path.as_os_str().as_encoded_bytes();
    if raw_bytes
        .iter()
        .any(|&b| b == b'"' || b == b'\n' || b == b'\r' || b == 0)
    {
        bail!(
            "temporary known_hosts path {} contains characters unsupported by OpenSSH options",
            known_hosts_path.display()
        );
    }
    let has_ws = known_hosts_path.to_str().map_or_else(
        || raw_bytes.iter().any(|b| b.is_ascii_whitespace()),
        |s| s.chars().any(char::is_whitespace),
    );
    let mut opt = OsString::from("UserKnownHostsFile=");
    if has_ws {
        opt.push("\"");
        opt.push(known_hosts_path.as_os_str());
        opt.push("\"");
    } else {
        opt.push(known_hosts_path.as_os_str());
    }
    Ok(opt)
}

fn global_known_hosts_opt() -> &'static str {
    #[cfg(windows)]
    {
        "GlobalKnownHostsFile=none"
    }
    #[cfg(not(windows))]
    {
        "GlobalKnownHostsFile=/dev/null"
    }
}

fn push_common_ssh_opts(
    args: &mut Vec<OsString>,
    ssh: &ServerSsh,
    known_hosts_path: &Path,
    identity_paths: &[PathBuf],
    batch_mode: bool,
) -> Result<()> {
    if batch_mode {
        args.push(OsString::from("-T"));
    }
    let user_kh = format_user_known_hosts_opt(known_hosts_path)?;
    args.extend([
        OsString::from("-F"),
        OsString::from("none"),
        OsString::from("-o"),
        OsString::from("ControlMaster=no"),
        OsString::from("-o"),
        OsString::from("ControlPath=none"),
        OsString::from("-p"),
        OsString::from(ssh.port.to_string()),
        OsString::from("-o"),
        OsString::from("StrictHostKeyChecking=yes"),
        OsString::from("-o"),
        OsString::from(global_known_hosts_opt()),
        OsString::from("-o"),
        user_kh,
        OsString::from("-o"),
        OsString::from("IdentitiesOnly=yes"),
    ]);
    for id_path in identity_paths {
        args.push(OsString::from("-i"));
        args.push(id_path.as_os_str().to_os_string());
    }
    args.extend([
        OsString::from("-o"),
        OsString::from("ClearAllForwardings=yes"),
        OsString::from("-o"),
        OsString::from("ForwardAgent=no"),
        OsString::from("-o"),
        OsString::from("ForwardX11=no"),
        OsString::from("-o"),
        OsString::from("PermitLocalCommand=no"),
        OsString::from("-o"),
        OsString::from("UpdateHostKeys=no"),
        OsString::from("-o"),
        OsString::from("ConnectTimeout=15"),
        OsString::from("-o"),
        OsString::from("ServerAliveInterval=10"),
        OsString::from("-o"),
        OsString::from("ServerAliveCountMax=3"),
    ]);
    if batch_mode {
        args.push(OsString::from("-o"));
        args.push(OsString::from("BatchMode=yes"));
    }
    Ok(())
}

pub fn build_ssh_args(
    ssh: &ServerSsh,
    effective_host: &str,
    known_hosts_path: &Path,
    identity_paths: &[PathBuf],
    remote_cmd: &str,
) -> Result<Vec<OsString>> {
    let mut args = Vec::with_capacity(38 + identity_paths.len() * 2);
    push_common_ssh_opts(&mut args, ssh, known_hosts_path, identity_paths, true)?;
    args.push(OsString::from("--"));
    args.push(OsString::from(format!("{}@{effective_host}", ssh.user)));
    args.push(OsString::from(remote_cmd));
    Ok(args)
}

pub fn build_interactive_ssh_args(
    ssh: &ServerSsh,
    effective_host: &str,
    known_hosts_path: &Path,
    identity_paths: &[PathBuf],
    command: &[String],
) -> Result<Vec<OsString>> {
    let mut args = Vec::with_capacity(36 + identity_paths.len() * 2 + command.len());
    push_common_ssh_opts(&mut args, ssh, known_hosts_path, identity_paths, false)?;
    args.push(OsString::from("--"));
    args.push(OsString::from(format!("{}@{effective_host}", ssh.user)));
    args.extend(command.iter().map(OsString::from));
    Ok(args)
}

pub fn run_ssh(
    ssh: &ServerSsh,
    effective_host: &str,
    auth: SshAuth<'_>,
    remote_cmd: &str,
    stdin_payload: Option<&[u8]>,
) -> Result<SshOutput> {
    let files = EphemeralSshFiles::create(&format_known_hosts_line(ssh, effective_host), auth)?;
    let args = build_ssh_args(
        ssh,
        effective_host,
        &files.known_hosts_path,
        &files.identity_paths,
        remote_cmd,
    )?;

    let mut cmd = platform::sanitized_command("ssh");
    cmd.args(&args);

    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to launch ssh for {effective_host}"))?;

    if let Some(payload) = stdin_payload {
        let owned = payload.to_vec();
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("failed to open stdin pipe to ssh"))?;
        let writer = std::thread::spawn(move || -> std::io::Result<()> {
            stdin.write_all(&owned)?;
            stdin.flush()?;
            Ok(())
        });
        let output = child.wait_with_output()?;
        match writer.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) if output.status.success() => {
                bail!("failed writing stdin payload over SSH: {e}");
            }
            Ok(Err(_)) => {}
            Err(_) => bail!("SSH stdin writer thread panicked"),
        }
        return finish_ssh_output(ssh, effective_host, auth, output);
    }

    let output = child.wait_with_output()?;
    finish_ssh_output(ssh, effective_host, auth, output)
}

/// Launches an interactive SSH session (or remote command) inheriting stdio, using pinned
/// host-key verification and the vault's ephemeral admin key (trying `previous_private_key`
/// in the same handshake during rotation, or an explicit `--ssh-key` override).
pub fn run_ssh_interactive(
    ssh: &ServerSsh,
    effective_host: &str,
    auth: SshAuth<'_>,
    command: &[String],
) -> Result<ExitStatus> {
    let files = EphemeralSshFiles::create(&format_known_hosts_line(ssh, effective_host), auth)?;
    let args = build_interactive_ssh_args(
        ssh,
        effective_host,
        &files.known_hosts_path,
        &files.identity_paths,
        command,
    )?;

    platform::sanitized_command("ssh")
        .args(&args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("failed to launch ssh for {effective_host}"))
}

fn finish_ssh_output(
    ssh: &ServerSsh,
    effective_host: &str,
    auth: SshAuth<'_>,
    output: std::process::Output,
) -> Result<SshOutput> {
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        let stderr_trimmed = stderr.trim();
        let hint = if matches!(auth, SshAuth::Vault(_))
            && output.status.code() == Some(255)
            && stderr_trimmed.contains("Permission denied")
        {
            "\n  hint: authorize the vault key (`kinveil admin-key show --public-only`) on the VPS, or bootstrap once with `kinveil deploy --server <id> --ssh-key <path>`"
        } else {
            ""
        };
        bail!(
            "SSH command on {effective_host}:{} exited with {}: {stderr_trimmed}{hint}",
            ssh.port,
            output.status,
        );
    }
    Ok(SshOutput { stdout, stderr })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_ssh_files_supports_rotation_keys_and_rejects_missing_override() {
        let primary = AdminSshKey::generate().expect("generate primary key");
        let previous = AdminSshKey::generate().expect("generate previous key");
        let expected_pub = primary.public_key().expect("derive primary pub");
        let expected_prev_pub = previous.public_key().expect("derive previous pub");
        let rotated = AdminSshKey {
            private_key: primary.private_key,
            previous_private_key: Some(previous.private_key),
        };
        let kh_line = format!("203.0.113.10 {expected_pub}\n");

        let (dir_path, key_paths) = {
            let files = EphemeralSshFiles::create(&kh_line, SshAuth::Vault(&rotated))
                .expect("create ephemeral ssh files");
            assert_eq!(files.identity_paths.len(), 2);

            for (path, expected) in [
                (&files.identity_paths[0], &expected_pub),
                (&files.identity_paths[1], &expected_prev_pub),
            ] {
                let out = platform::sanitized_command("ssh-keygen")
                    .args(["-y", "-f"])
                    .arg(path)
                    .stdin(Stdio::null())
                    .output()
                    .expect("run ssh-keygen -y on ephemeral key");
                assert!(
                    out.status.success(),
                    "OpenSSH failed reading ephemeral private key: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let derived = String::from_utf8_lossy(&out.stdout);
                assert!(
                    derived.trim().starts_with(expected),
                    "expected {expected}, got {derived}"
                );
            }

            let kh_out = platform::sanitized_command("ssh-keygen")
                .args(["-F", "203.0.113.10", "-f"])
                .arg(&files.known_hosts_path)
                .stdin(Stdio::null())
                .output()
                .expect("run ssh-keygen -F on ephemeral known_hosts");
            assert!(
                kh_out.status.success(),
                "OpenSSH failed reading ephemeral known_hosts: {}",
                String::from_utf8_lossy(&kh_out.stderr)
            );

            (
                files._dir.path().to_path_buf(),
                files.identity_paths.clone(),
            )
        };

        for p in &key_paths {
            assert!(!p.exists(), "ephemeral key must be deleted on drop");
        }
        assert!(!dir_path.exists(), "ephemeral dir must be deleted on drop");

        // Missing --ssh-key override must fail closed before spawning ssh.
        let missing = dir_path.join("does-not-exist");
        assert!(EphemeralSshFiles::create(&kh_line, SshAuth::IdentityFile(&missing)).is_err());
    }
}
