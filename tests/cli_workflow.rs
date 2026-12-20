mod common;

use std::fs;
#[cfg(unix)]
use std::fs::Permissions;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::TempPrivateDir;
use kinveil::crypto::{generate_openssh_ed25519, parse_and_verify_hysteria_cert};
use kinveil::state::{DEFAULT_CONFIG_TOML, State, ValueSource};
use kinveil::store::read_encrypted_file;

fn setup_env(prefix: &str) -> (TempPrivateDir, PathBuf) {
    let tmp = TempPrivateDir::new(prefix);
    let home_dir = tmp.path.join("home");
    fs::create_dir_all(&home_dir).expect("create fake HOME");
    #[cfg(unix)]
    fs::set_permissions(&home_dir, Permissions::from_mode(0o700)).expect("chmod HOME");
    (tmp, home_dir)
}

fn isolate_home_env(cmd: &mut Command, home_dir: &Path) {
    cmd.env("HOME", home_dir);
    #[cfg(windows)]
    cmd.env("USERPROFILE", home_dir)
        .env("LOCALAPPDATA", home_dir);
}

fn pass_cmd_echo(pass: &str) -> String {
    #[cfg(unix)]
    {
        format!("printf '%s\\n' '{pass}'")
    }
    #[cfg(windows)]
    {
        format!("echo {pass}")
    }
}

fn pass_cmd_empty() -> &'static str {
    #[cfg(unix)]
    {
        "printf '\\n'"
    }
    #[cfg(windows)]
    {
        "echo."
    }
}

fn create_fake_editor(
    tmp_dir: &Path,
    recorded_path: &Path,
    recorded_content: &Path,
) -> (String, Vec<(&'static str, PathBuf)>) {
    #[cfg(unix)]
    {
        let editor_script = tmp_dir.join("fake-editor.sh");
        fs::write(
            &editor_script,
            format!(
                "#!/bin/sh\nset -eu\nprintf '%s' \"$1\" > \"{}\"\ncat \"$1\" > \"{}\"\nprintf '%s' \"$KINVEIL_TEST_NEW_TOML\" > \"$1\"\n",
                recorded_path.display(),
                recorded_content.display(),
            ),
        )
        .expect("write fake editor");
        fs::set_permissions(&editor_script, Permissions::from_mode(0o700)).expect("chmod editor");
        (editor_script.to_string_lossy().into_owned(), Vec::new())
    }
    #[cfg(windows)]
    {
        let editor_script = tmp_dir.join("fake-editor.ps1");
        fs::write(
            &editor_script,
            "param([Parameter(Mandatory=$true)][string]$TargetPath)\n\
             $utf8 = [System.Text.UTF8Encoding]::new($false)\n\
             [System.IO.File]::WriteAllText($env:KINVEIL_TEST_RECORD_PATH, $TargetPath, $utf8)\n\
             [System.IO.File]::Copy($TargetPath, $env:KINVEIL_TEST_RECORD_CONTENT, $true)\n\
             [System.IO.File]::WriteAllText($TargetPath, $env:KINVEIL_TEST_NEW_TOML, $utf8)\n",
        )
        .expect("write fake editor ps1");
        let cmd = format!(
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"{}\"",
            editor_script.display()
        );
        (
            cmd,
            vec![
                ("KINVEIL_TEST_RECORD_PATH", recorded_path.to_path_buf()),
                (
                    "KINVEIL_TEST_RECORD_CONTENT",
                    recorded_content.to_path_buf(),
                ),
            ],
        )
    }
}

fn run_kinveil(state_path: &Path, home_dir: &Path, fd_lines: &[&str], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kinveil"));
    cmd.arg("--state")
        .arg(state_path)
        .args(args)
        .env("KINVEIL_PASSPHRASE_FD", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_home_env(&mut cmd, home_dir);

    let mut child = cmd.spawn().expect("spawn kinveil binary");
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        for line in fd_lines {
            writeln!(stdin, "{line}").expect("write passphrase line");
        }
    }
    child.wait_with_output().expect("wait on kinveil binary")
}

fn run_kinveil_ok(state_path: &Path, home_dir: &Path, fd_lines: &[&str], args: &[&str]) -> String {
    let out = run_kinveil(state_path, home_dir, fd_lines, args);
    assert!(
        out.status.success(),
        "kinveil {:?} failed (status={}):\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf-8 stdout")
}

fn run_kinveil_with_cmd_env(
    state_path: &Path,
    home_dir: &Path,
    pass_cmd: &str,
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kinveil"));
    cmd.arg("--state")
        .arg(state_path)
        .args(args)
        .env_remove("KINVEIL_PASSPHRASE_FD")
        .env("KINVEIL_PASSPHRASE_COMMAND", pass_cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_home_env(&mut cmd, home_dir);
    cmd.output().expect("run kinveil with passphrase command")
}

fn run_kinveil_editor(
    state_path: &Path,
    home_dir: &Path,
    pass_cmd: &str,
    editor_cmd: &str,
    extra_envs: &[(&'static str, PathBuf)],
    new_toml: &str,
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kinveil"));
    cmd.args(["--state"])
        .arg(state_path)
        .arg("config")
        .env_remove("VISUAL")
        .env_remove("KINVEIL_PASSPHRASE_FD")
        .env("KINVEIL_PASSPHRASE_COMMAND", pass_cmd)
        .env("EDITOR", editor_cmd)
        .env("KINVEIL_TEST_NEW_TOML", new_toml)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_home_env(&mut cmd, home_dir);
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run interactive kinveil config")
}

fn user_sub_url(state: &State, user: &str) -> String {
    let u = state.user(user).expect("user in state");
    state.user_subscription_url(u)
}

#[test]
fn cli_vault_passphrase_backups_and_config() {
    let (tmp, home_dir) = setup_env("kinveil-cli-vault");
    let pass1 = "correct-horse-battery-staple";
    let pass2 = "second-passphrase-for-rotation-99";
    let wrong_pass = "wrong-passphrase-for-diagnostics";

    // Weak passphrases rejected on init (< 12 chars, < 4 distinct chars)
    let state_path = tmp.path.join("state.enc");
    let short_out = run_kinveil(
        &state_path,
        &home_dir,
        &["short12345"],
        &["init", "--domain", "sub.example.com"],
    );
    assert!(!short_out.status.success());
    assert!(String::from_utf8_lossy(&short_out.stderr).contains("at least 12 characters"));

    let low_ent_out = run_kinveil(
        &state_path,
        &home_dir,
        &["aaaaaaaaaaaaa"],
        &["init", "--domain", "sub.example.com"],
    );
    assert!(!low_ent_out.status.success());
    assert!(String::from_utf8_lossy(&low_ent_out.stderr).contains("at least 4 distinct"));

    // completions works without an existing vault or invoking KINVEIL_PASSPHRASE_COMMAND
    let comp_out = run_kinveil_with_cmd_env(
        &tmp.path.join("does-not-exist.enc"),
        &home_dir,
        "exit 99",
        &["completions", "bash"],
    );
    assert!(comp_out.status.success());
    assert!(String::from_utf8_lossy(&comp_out.stdout).contains("_kinveil"));

    let ps_comp_out = run_kinveil_with_cmd_env(
        &tmp.path.join("does-not-exist.enc"),
        &home_dir,
        "exit 99",
        &["completions", "powershell"],
    );
    assert!(ps_comp_out.status.success());
    assert!(String::from_utf8_lossy(&ps_comp_out.stdout).contains("Register-ArgumentCompleter"));

    // Initialize with a relative `--state state.enc` from tmp.path
    let mut init_cmd = Command::new(env!("CARGO_BIN_EXE_kinveil"));
    init_cmd
        .current_dir(&tmp.path)
        .args([
            "--state",
            "state.enc",
            "init",
            "--domain",
            "sub.example.com",
        ])
        .env("KINVEIL_PASSPHRASE_FD", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_home_env(&mut init_cmd, &home_dir);
    let mut init_child = init_cmd.spawn().expect("spawn bare init");
    writeln!(init_child.stdin.take().unwrap(), "{pass1}").unwrap();
    let init_res = init_child.wait_with_output().unwrap();
    assert!(
        init_res.status.success(),
        "{}",
        String::from_utf8_lossy(&init_res.stderr)
    );
    assert!(String::from_utf8_lossy(&init_res.stdout).contains("KINVEIL_PASSPHRASE_COMMAND"));
    assert!(String::from_utf8_lossy(&init_res.stdout).contains("Admin SSH key: ssh-ed25519"));
    assert!(String::from_utf8_lossy(&init_res.stdout).contains("Authorize on new VPSes:"));
    assert!(state_path.exists());

    // admin-key show / --public-only / export / import (empty vault) / prune guard
    let ak_show = run_kinveil_ok(&state_path, &home_dir, &[pass1], &["admin-key", "show"]);
    assert!(ak_show.contains("Fingerprint: ssh-ed25519 SHA256:"));
    assert!(ak_show.contains("Public key:  ssh-ed25519 "));
    let ak_pub = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass1],
        &["admin-key", "show", "--public-only"],
    );
    assert!(ak_pub.starts_with("ssh-ed25519 ") && ak_pub.trim_end().ends_with(" kinveil-admin"));
    let ak_pem = run_kinveil_ok(&state_path, &home_dir, &[pass1], &["admin-key", "export"]);
    assert!(ak_pem.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert_eq!(
        ak_pem,
        read_encrypted_file(&state_path, pass1)
            .unwrap()
            .admin_key
            .private_key
            .as_str()
    );
    // Prune fails when no rotation is pending
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass1],
            &["admin-key", "prune", "--yes"]
        )
        .status
        .success()
    );

    // init --ssh-key and admin-key import (empty vault + idempotent re-import + encrypted rejection)
    let custom_key_path = tmp.path.join("imported-admin-ed25519");
    let (custom_priv, custom_pub) = generate_openssh_ed25519("custom-op").unwrap();
    fs::write(&custom_key_path, custom_priv.as_str()).expect("write custom admin key");
    let imported_state_path = tmp.path.join("imported-state.enc");
    run_kinveil_ok(
        &imported_state_path,
        &home_dir,
        &[pass1],
        &[
            "init",
            "--domain",
            "imported.example.com",
            "--ssh-key",
            custom_key_path.to_str().unwrap(),
        ],
    );
    let imported_state = read_encrypted_file(&imported_state_path, pass1).unwrap();
    let expected_custom_pub = custom_pub
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        imported_state.admin_key.public_key().unwrap(),
        expected_custom_pub
    );
    // Re-importing the same key is a no-op
    let idemp_import = run_kinveil_ok(
        &imported_state_path,
        &home_dir,
        &[pass1],
        &["admin-key", "import", custom_key_path.to_str().unwrap()],
    );
    assert!(idemp_import.contains("already matches"));
    // Importing a new key into an empty vault succeeds without --yes and sets no previous_private_key
    let replacement_key_path = tmp.path.join("replacement-admin-ed25519");
    let (repl_priv, _) = generate_openssh_ed25519("repl-op").unwrap();
    fs::write(&replacement_key_path, repl_priv.as_str()).expect("write replacement key");
    run_kinveil_ok(
        &imported_state_path,
        &home_dir,
        &[pass1],
        &[
            "admin-key",
            "import",
            replacement_key_path.to_str().unwrap(),
        ],
    );
    assert!(
        read_encrypted_file(&imported_state_path, pass1)
            .unwrap()
            .admin_key
            .previous_private_key
            .is_none()
    );
    // Encrypted Ed25519 key is rejected by admin-key import
    let enc_key_path = tmp.path.join("encrypted-admin-ed25519");
    const ENCRYPTED_ED25519_PEM: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBn2DExgF
/MYalnHJBhBh9xAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIPl0Py1PPc/BT1Ao
mP97Ptt4/+OotqdA/hpTz4QtMPLpAAAAkOBrFgtdr8NnYwZ7iN/npvIEOdPr3NnIiGRmVa
vmmDnRJ1GQV384SYULDiHZf6GGBMBzFZ3ZaQhldOt4QvEghI8zKAm/ZWSvDcFv2zSjO6US
wTAPPck3KukgParmDPHI9XJfHNEaVV4EoXFQ0b32SficKh08bIibAecC5zdwyO4xLWrDoG
UWBcFQ67dddMHi0w==
-----END OPENSSH PRIVATE KEY-----
";
    fs::write(&enc_key_path, ENCRYPTED_ED25519_PEM).expect("write encrypted key");
    assert!(
        !run_kinveil(
            &imported_state_path,
            &home_dir,
            &[pass1],
            &["admin-key", "import", enc_key_path.to_str().unwrap()],
        )
        .status
        .success()
    );

    // Passphrase-source attribution on failed decrypt + failing/empty KINVEIL_PASSPHRASE_COMMAND
    let bad_fd = run_kinveil(&state_path, &home_dir, &[wrong_pass], &["show"]);
    assert!(!bad_fd.status.success());
    assert!(String::from_utf8_lossy(&bad_fd.stderr).contains("KINVEIL_PASSPHRASE_FD"));

    #[cfg(windows)]
    {
        let mut bad_fd_num = Command::new(env!("CARGO_BIN_EXE_kinveil"));
        bad_fd_num
            .arg("--state")
            .arg(&state_path)
            .arg("show")
            .env("KINVEIL_PASSPHRASE_FD", "3")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        isolate_home_env(&mut bad_fd_num, &home_dir);
        let out = bad_fd_num.output().expect("run kinveil with fd 3");
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("not supported on Windows"));
    }

    let bad_cmd = run_kinveil_with_cmd_env(
        &state_path,
        &home_dir,
        &pass_cmd_echo(wrong_pass),
        &["show"],
    );
    assert!(!bad_cmd.status.success());
    assert!(String::from_utf8_lossy(&bad_cmd.stderr).contains("KINVEIL_PASSPHRASE_COMMAND"));
    assert!(
        !run_kinveil_with_cmd_env(&state_path, &home_dir, "exit 7", &["show"])
            .status
            .success()
    );
    assert!(
        !run_kinveil_with_cmd_env(&state_path, &home_dir, pass_cmd_empty(), &["show"])
            .status
            .success()
    );

    // config --print / --file / interactive RAM-backed editor / --reset --yes
    assert_eq!(
        run_kinveil_ok(&state_path, &home_dir, &[pass1], &["config", "--print"]),
        DEFAULT_CONFIG_TOML
    );

    let custom_file = tmp.path.join("custom.toml");
    let custom_toml = "\
# User-owned top comment
[subscription]
profile_title = \"Family\"

[amneziawg]
# Keep PPPoE MTU low
mtu = 1320
";
    // Include UTF-8 BOM + CRLF in file to verify normalization on --file import.
    fs::write(
        &custom_file,
        format!("\u{feff}{}", custom_toml.replace('\n', "\r\n")),
    )
    .expect("write custom toml");
    let apply_out = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass1],
        &["config", "--file", custom_file.to_str().unwrap()],
    );
    assert!(apply_out.contains("Updated configuration"));

    // User mutations preserve normalized custom TOML verbatim
    run_kinveil_ok(&state_path, &home_dir, &[pass1], &["user", "add", "alice"]);
    assert_eq!(
        run_kinveil_ok(&state_path, &home_dir, &[pass1], &["config", "--print"]),
        custom_toml
    );

    let recorded_path = tmp.path.join("editor-seen-path.txt");
    let recorded_content = tmp.path.join("editor-seen-content.txt");
    let (editor_cmd, editor_extra_envs) =
        create_fake_editor(&tmp.path, &recorded_path, &recorded_content);

    let pass1_cmd = pass_cmd_echo(pass1);
    let bad_edit = run_kinveil_editor(
        &state_path,
        &home_dir,
        &pass1_cmd,
        &editor_cmd,
        &editor_extra_envs,
        "unknown_key_not_allowed = true\n",
    );
    assert!(!bad_edit.status.success());
    let seen_path = fs::read_to_string(&recorded_path).expect("read seen path");
    #[cfg(target_os = "linux")]
    assert!(seen_path.starts_with("/dev/shm/"), "got {seen_path}");
    #[cfg(not(target_os = "linux"))]
    assert!(seen_path.ends_with("config.toml"), "got {seen_path}");
    let seen_content = fs::read_to_string(&recorded_content).expect("read seen content");
    assert_eq!(seen_content, custom_toml);
    assert!(!seen_content.contains("private_key"));
    assert_eq!(
        read_encrypted_file(&state_path, pass1)
            .unwrap()
            .config_toml(),
        custom_toml
    );

    let updated_toml = "# Edited safely\n[firewall.xray]\nblock_bittorrent = false\n";
    let good_edit = run_kinveil_editor(
        &state_path,
        &home_dir,
        &pass1_cmd,
        &editor_cmd,
        &editor_extra_envs,
        updated_toml,
    );
    assert!(
        good_edit.status.success(),
        "valid interactive edit failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&good_edit.stdout),
        String::from_utf8_lossy(&good_edit.stderr)
    );

    assert!(
        !run_kinveil(&state_path, &home_dir, &[pass1], &["config", "--reset"])
            .status
            .success()
    );
    let reset_out = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass1],
        &["config", "--reset", "--yes"],
    );
    assert!(reset_out.contains("Reset configuration to defaults"));
    assert_eq!(
        read_encrypted_file(&state_path, pass1)
            .unwrap()
            .config_toml(),
        DEFAULT_CONFIG_TOML
    );

    // Manual backup, rolling backups, passwd, and restore (--yes + wrong-passphrase error source)
    let manual_backup = tmp.path.join("manual-backup.enc");
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass1],
        &["backup", manual_backup.to_str().unwrap()],
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&manual_backup).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let url_at_backup = user_sub_url(&read_encrypted_file(&state_path, pass1).unwrap(), "alice");

    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass1],
        &["user", "rotate", "alice", "--rotate-url"],
    );
    assert_ne!(
        user_sub_url(&read_encrypted_file(&state_path, pass1).unwrap(), "alice"),
        url_at_backup
    );

    let backups_dir = tmp.path.join("backups");
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&backups_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let mut revs: Vec<u64> = fs::read_dir(&backups_dir)
        .unwrap()
        .filter_map(|e| {
            let e = e.ok()?;
            #[cfg(unix)]
            assert_eq!(e.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            let name = e.file_name().into_string().ok()?;
            name.strip_prefix("state.")?
                .strip_suffix(".enc")?
                .parse()
                .ok()
        })
        .collect();
    revs.sort_unstable();
    let latest_old_rev = *revs.last().expect("rolling backup exists");

    assert!(
        !run_kinveil(&state_path, &home_dir, &[pass1, "weakpass"], &["passwd"])
            .status
            .success()
    );
    assert!(
        run_kinveil_ok(&state_path, &home_dir, &[pass1, pass2], &["passwd"])
            .contains("Updated state passphrase")
    );
    assert!(
        !run_kinveil(&state_path, &home_dir, &[pass1], &["validate"])
            .status
            .success()
    );
    run_kinveil_ok(&state_path, &home_dir, &[pass2], &["validate"]);
    run_kinveil_ok(
        &backups_dir.join(format!("state.{latest_old_rev}.enc")),
        &home_dir,
        &[pass1],
        &["validate"],
    );

    let bad_restore = run_kinveil(
        &state_path,
        &home_dir,
        &[wrong_pass],
        &["restore", "--yes", manual_backup.to_str().unwrap()],
    );
    assert!(!bad_restore.status.success());
    assert!(String::from_utf8_lossy(&bad_restore.stderr).contains("KINVEIL_PASSPHRASE_FD"));

    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass1],
            &["restore", manual_backup.to_str().unwrap()],
        )
        .status
        .success()
    );
    let rest_ok = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass1],
        &["restore", "--yes", manual_backup.to_str().unwrap()],
    );
    assert!(rest_ok.contains("Restored state"));
    let restored = read_encrypted_file(&state_path, pass1).unwrap();
    assert!(restored.revision > latest_old_rev);
    assert_eq!(user_sub_url(&restored, "alice"), url_at_backup);
}

#[test]
fn cli_fleet_servers_and_subscriptions() {
    let (tmp, home_dir) = setup_env("kinveil-cli-fleet");
    let state_path = tmp.path.join("state.enc");
    let pass = "correct-horse-battery-staple";

    let ssh_dir = home_dir.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");
    #[cfg(unix)]
    fs::set_permissions(&ssh_dir, Permissions::from_mode(0o700)).expect("chmod .ssh");
    let (_, host_pub_1) = generate_openssh_ed25519("host1").unwrap();
    let (_, host_pub_2) = generate_openssh_ed25519("host2").unwrap();
    let (_, host_pub_3) = generate_openssh_ed25519("host3").unwrap();
    let (_, host_pub_2_new) = generate_openssh_ed25519("host2-rotated").unwrap();
    fs::write(
        ssh_dir.join("known_hosts"),
        format!("198.51.100.10 {}\n", host_pub_1.trim()),
    )
    .unwrap();
    #[cfg(unix)]
    fs::set_permissions(ssh_dir.join("known_hosts"), Permissions::from_mode(0o600)).unwrap();

    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "init",
            "--domain",
            "sub1.example.com",
            "--base-path",
            "/custom-sub-path/",
        ],
    );
    run_kinveil_ok(&state_path, &home_dir, &[pass], &["user", "add", "alice"]);

    // Subscription show, set-path, set-domain --rotate-path, and Cloudflare CRUD
    let sub_show = run_kinveil_ok(&state_path, &home_dir, &[pass], &["subscription", "show"]);
    assert!(sub_show.contains("Domain:          sub1.example.com"));
    assert!(sub_show.contains("Cloudflare DNS:  not configured"));

    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["subscription", "set-path", "--path", "/custom-edge/"],
    );
    assert_eq!(
        read_encrypted_file(&state_path, pass)
            .unwrap()
            .subscription
            .base_path
            .as_str(),
        "/custom-edge/"
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["subscription", "set-path", "--rotate"],
    );
    let url_before = user_sub_url(&read_encrypted_file(&state_path, pass).unwrap(), "alice");
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "subscription",
            "set-domain",
            "sub2.example.com",
            "--rotate-path",
        ],
    );
    let url_after = user_sub_url(&read_encrypted_file(&state_path, pass).unwrap(), "alice");
    assert!(url_after.starts_with("https://sub2.example.com/"));
    assert_ne!(url_before.split('/').nth(3), url_after.split('/').nth(3));

    let cf_token = "cf-secret-token-fleet";
    assert!(
        run_kinveil_ok(
            &state_path,
            &home_dir,
            &[pass, cf_token],
            &[
                "subscription",
                "cloudflare",
                "set",
                "--zone-id",
                "0123456789abcdef0123456789abcdef",
                "--ttl",
                "120",
            ],
        )
        .contains("Saved Cloudflare DNS config")
    );
    let cf_token_2 = "cf-secret-token-rotated";
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass, cf_token_2],
        &[
            "subscription",
            "cloudflare",
            "update",
            "--ttl",
            "300",
            "--rotate-token",
        ],
    );
    let after_cf = read_encrypted_file(&state_path, pass).unwrap();
    let cf = after_cf.subscription.cloudflare.as_ref().unwrap();
    assert_eq!(cf.ttl, 300);
    assert_eq!(cf.api_token.as_str(), cf_token_2);

    // SSH option injection rejected
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &[
                "server",
                "add",
                "198.51.100.10",
                "--id",
                "bad",
                "--label",
                "Bad",
                "--ssh-host",
                "-oProxyCommand=id",
                "--vless-sni",
                "example.com",
            ],
        )
        .status
        .success()
    );
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &[
                "server",
                "add",
                "198.51.100.10",
                "--id",
                "bad2",
                "--label",
                "Bad",
                "--ssh-user",
                "-bad",
                "--vless-sni",
                "example.com",
            ],
        )
        .status
        .success()
    );

    // server add without --vless-sni: fails when VLESS active + no config default, succeeds without vless,
    // first server auto-slugifies label, auto-assigns subscription, and reads known_hosts.
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &["server", "add", "198.51.100.10", "--label", "DE Germany"],
        )
        .status
        .success()
    );
    let srv1_out = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "add",
            "198.51.100.10",
            "--label",
            "DE Germany",
            "--protocols",
            "hysteria2,amneziawg",
            "--hysteria2-port",
            "10444",
            "--note",
            "Primary node",
        ],
    );
    assert!(srv1_out.contains("Added server 'de-germany'"));
    assert!(srv1_out.contains("auto-assigned subscription role"));

    // Setting [vless].sni in config.toml allows adding VLESS servers without --vless-sni
    let cfg_file = tmp.path.join("vless-sni.toml");
    fs::write(&cfg_file, "[vless]\nsni = \"www.apple.com\"\n").unwrap();
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["config", "--file", cfg_file.to_str().unwrap()],
    );

    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "add",
            "198.51.100.20",
            "--id",
            "s2",
            "--label",
            "Edge Two",
            "--roles",
            "vpn",
            "--vless-port",
            "443",
            "--vless-target",
            "edge.apple.com:443",
            "--vless-xhttp-host",
            "XHTTP.APPLE.COM",
            "--ssh-host-key",
            &host_pub_2,
        ],
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "add",
            "198.51.100.21",
            "--id",
            "s3",
            "--label",
            "Edge Three",
            "--roles",
            "vpn",
            "--ssh-host-key",
            &host_pub_3,
            "--traffic",
        ],
    );
    let s3_show = run_kinveil_ok(&state_path, &home_dir, &[pass], &["server", "show", "s3"]);
    assert!(s3_show.contains("Traffic:     enabled (retention=90d)"));
    let s3_dry = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["deploy", "--dry-run", "--server", "s3"],
    );
    assert!(s3_dry.contains("traffic=on"));

    // --traffic requires 'vpn' role
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &[
                "server",
                "add",
                "198.51.100.22",
                "--id",
                "subonly",
                "--label",
                "Sub Only",
                "--roles",
                "subscription",
                "--traffic",
                "--ssh-host-key",
                &host_pub_3,
            ],
        )
        .status
        .success()
    );

    // traffic CLI pre-SSH validation errors and --no-traffic toggle
    let bad_date = run_kinveil(
        &state_path,
        &home_dir,
        &[pass],
        &["traffic", "--from", "2026-02-30"],
    );
    assert!(!bad_date.status.success());
    let reversed_dates = run_kinveil(
        &state_path,
        &home_dir,
        &[pass],
        &["traffic", "--from", "2026-11-20", "--to", "2026-11-10"],
    );
    assert!(!reversed_dates.status.success());
    let bad_user = run_kinveil(
        &state_path,
        &home_dir,
        &[pass],
        &["traffic", "--user", "nonexistent"],
    );
    assert!(!bad_user.status.success());
    let disabled_srv_traffic = run_kinveil(
        &state_path,
        &home_dir,
        &[pass],
        &["traffic", "--server", "s2"],
    );
    assert!(!disabled_srv_traffic.status.success());
    assert!(
        String::from_utf8_lossy(&disabled_srv_traffic.stderr)
            .contains("traffic accounting is not enabled on server 's2'")
    );

    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "update", "s3", "--no-traffic"],
    );
    assert!(
        run_kinveil_ok(&state_path, &home_dir, &[pass], &["server", "show", "s3"])
            .contains("Traffic:     disabled")
    );
    let no_traffic_servers = run_kinveil(&state_path, &home_dir, &[pass], &["traffic"]);
    assert!(!no_traffic_servers.status.success());
    assert!(
        String::from_utf8_lossy(&no_traffic_servers.stderr)
            .contains("no enabled servers have traffic accounting enabled")
    );

    // Enabling vless on de-germany without --vless-sni succeeds via [vless].sni, then update --vless-sni + coupled reset
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "update",
            "de-germany",
            "--protocols",
            "vless,hysteria2,amneziawg,ssh-forwarding",
            "--vless-port",
            "10443",
        ],
    );
    let de_after_proto = read_encrypted_file(&state_path, pass).unwrap();
    let de_srv_proto = de_after_proto.server("de-germany").unwrap();
    let de_eff = de_after_proto.effective_server_config(de_srv_proto);
    assert!(
        de_eff.has_ssh_forwarding,
        "explicit --protocols override must enable ssh-forwarding even when config default is false"
    );
    assert_eq!(de_eff.protocols_source.as_str(), "server");
    assert!(
        run_kinveil_ok(
            &state_path,
            &home_dir,
            &[pass],
            &["server", "show", "de-germany"],
        )
        .contains(
            "Protocols:   [vless-stream,vless-packet,hysteria2,amneziawg,ssh-forwarding] (server)"
        )
    );

    // --protocols override and --clear-protocols + --rename (including subscription host sync)
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "update", "s3", "--protocols", "hysteria2"],
    );
    assert!(
        run_kinveil_ok(&state_path, &home_dir, &[pass], &["server", "show", "s3"])
            .contains("Protocols:   [hysteria2] (server)")
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "update", "s3", "--clear-protocols"],
    );
    assert!(
        run_kinveil_ok(&state_path, &home_dir, &[pass], &["server", "show", "s3"])
            .contains("Protocols:   [vless-stream,vless-packet,hysteria2,amneziawg] (config)")
    );
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &["server", "update", "de-germany", "--rename", "s2"],
        )
        .status
        .success()
    );
    let renamed_out = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "update", "de-germany", "--rename", "de1"],
    );
    assert!(renamed_out.contains("Updated server 'de-germany' -> 'de1'"));
    assert_eq!(
        read_encrypted_file(&state_path, pass)
            .unwrap()
            .subscription
            .server_id
            .as_deref(),
        Some("de1")
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "update", "de1", "--rename", "de-germany"],
    );

    // Passing --vless-sni without vpn role fails
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &[
                "server",
                "update",
                "de-germany",
                "--roles",
                "subscription",
                "--vless-sni",
                "bad.example",
            ],
        )
        .status
        .success()
    );

    // Coupled --vless-sni reset clears previous --vless-target/--vless-xhttp-host on s2
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "update", "s2", "--vless-sni", "WWW.MICROSOFT.COM"],
    );
    let s2_reset = read_encrypted_file(&state_path, pass).unwrap();
    let s2_srv = s2_reset.server("s2").unwrap();
    let s2_vl = &s2_srv.vpn.as_ref().unwrap().vless;
    assert_eq!(s2_vl.sni.as_deref(), Some("www.microsoft.com"));
    assert_eq!(s2_vl.target, None);
    assert_eq!(s2_vl.xhttp_host, None);
    assert_eq!(
        s2_reset.effective_server_config(s2_srv).vless_target,
        Some(("www.microsoft.com:443".to_owned(), ValueSource::Derived))
    );

    // --ipv6 / --clear-ipv6 preserves Hysteria2 cert_pem; --ipv4 regenerates it
    let s2_cert_before = s2_srv.vpn.as_ref().unwrap().hysteria2.cert_pem.clone();
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "update", "s2", "--ipv6", "2001:db8::20"],
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "update",
            "s2",
            "--ipv4",
            "198.51.100.55",
            "--ssh-port",
            "2220",
            "--ssh-user",
            "ops",
            "--ssh-host-key",
            &host_pub_2_new,
            "--clear-ipv6",
            "--clear-vless-port",
            "--clear-vless-sni",
            "--note",
            "moved",
        ],
    );
    // --ssh-host override and --clear-ssh-host
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "update",
            "s2",
            "--ssh-host",
            "bastion.example.com",
            "--ssh-host-key",
            &host_pub_2_new,
        ],
    );
    assert_eq!(
        read_encrypted_file(&state_path, pass)
            .unwrap()
            .server("s2")
            .unwrap()
            .ssh
            .host
            .as_deref(),
        Some("bastion.example.com")
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "update",
            "s2",
            "--clear-ssh-host",
            "--ssh-host-key",
            &host_pub_2_new,
        ],
    );
    assert_eq!(
        read_encrypted_file(&state_path, pass)
            .unwrap()
            .server("s2")
            .unwrap()
            .ssh
            .host,
        None
    );

    let s2_upd = read_encrypted_file(&state_path, pass).unwrap();
    let s2_u = s2_upd.server("s2").unwrap();
    assert_eq!(s2_u.public_ipv4.to_string(), "198.51.100.55");
    assert_eq!(s2_u.public_ipv6, None);
    assert_eq!(s2_u.ssh.port.get(), 2220);
    assert_eq!(s2_u.ssh.user, "ops");
    assert_eq!(s2_u.note.as_deref(), Some("moved"));
    assert_eq!(s2_u.vpn.as_ref().unwrap().vless.port, None);
    assert_eq!(s2_u.vpn.as_ref().unwrap().vless.sni, None);
    assert_ne!(
        s2_u.vpn.as_ref().unwrap().hysteria2.cert_pem,
        s2_cert_before
    );
    parse_and_verify_hysteria_cert(
        &s2_u.vpn.as_ref().unwrap().hysteria2.cert_pem,
        &s2_u.vpn.as_ref().unwrap().hysteria2.key_pem,
        "198.51.100.55",
    )
    .expect("Hysteria2 cert SAN matches new IPv4");

    // Empty --protocols rejected; --clear-ports clears all protocol ports
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &["server", "update", "de-germany", "--protocols", ""],
        )
        .status
        .success()
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "update",
            "de-germany",
            "--clear-ports",
            "--clear-note",
        ],
    );
    let de_clr = read_encrypted_file(&state_path, pass).unwrap();
    let de_srv = de_clr.server("de-germany").unwrap();
    assert_eq!(de_srv.note, None);
    assert_eq!(de_srv.vpn.as_ref().unwrap().vless.port, None);
    assert_eq!(de_srv.vpn.as_ref().unwrap().hysteria2.port, None);

    // server list / server show / server rotate --all
    let srv_list = run_kinveil_ok(&state_path, &home_dir, &[pass], &["server", "list"]);
    assert!(srv_list.contains("Servers (3):"));
    assert!(srv_list.contains("de-germany (DE Germany)"));

    let srv_show = run_kinveil_ok(&state_path, &home_dir, &[pass], &["server", "show", "s2"]);
    assert!(srv_show.contains("Server: s2 (Edge Two)"));
    assert!(srv_show.contains("SSH host fp:"));
    assert!(srv_show.contains("cert_sha256="));
    assert!(srv_show.contains("spki_sha256="));
    assert!(!srv_show.contains("BEGIN PRIVATE KEY"));

    // Enable global ssh_forwarding before testing server rotate SSH host key diff
    let ssh_cfg_file = tmp.path.join("enable-ssh.toml");
    fs::write(
        &ssh_cfg_file,
        "[vless]\nsni = \"www.apple.com\"\n\n[ssh_forwarding]\nenabled = true\n",
    )
    .unwrap();
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["config", "--file", ssh_cfg_file.to_str().unwrap()],
    );

    let before_rot = read_encrypted_file(&state_path, pass).unwrap();
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "rotate", "de-germany", "--all"],
    );
    let after_rot = read_encrypted_file(&state_path, pass).unwrap();
    assert_ne!(
        before_rot
            .server("de-germany")
            .unwrap()
            .vpn
            .as_ref()
            .unwrap()
            .vless
            .private_key
            .as_str(),
        after_rot
            .server("de-germany")
            .unwrap()
            .vpn
            .as_ref()
            .unwrap()
            .vless
            .private_key
            .as_str()
    );
    assert_ne!(
        before_rot
            .server("de-germany")
            .unwrap()
            .vpn
            .as_ref()
            .unwrap()
            .ssh_forwarding
            .host_private_key
            .as_str(),
        after_rot
            .server("de-germany")
            .unwrap()
            .vpn
            .as_ref()
            .unwrap()
            .ssh_forwarding
            .host_private_key
            .as_str()
    );

    // Server SSH forwarding rotation must preserve custom --ssh-forwarding-port override
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "update", "s2", "--ssh-forwarding-port", "2224"],
    );
    let s2_before_ssh_rot = read_encrypted_file(&state_path, pass).unwrap();
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "rotate", "s2", "--ssh-forwarding"],
    );
    let s2_after_ssh_rot = read_encrypted_file(&state_path, pass).unwrap();
    let s2_ssh_before = &s2_before_ssh_rot
        .server("s2")
        .unwrap()
        .vpn
        .as_ref()
        .unwrap()
        .ssh_forwarding;
    let s2_ssh_after = &s2_after_ssh_rot
        .server("s2")
        .unwrap()
        .vpn
        .as_ref()
        .unwrap()
        .ssh_forwarding;
    assert_eq!(s2_ssh_after.port.map(|p| p.get()), Some(2224));
    assert_ne!(
        s2_ssh_before.host_private_key.as_str(),
        s2_ssh_after.host_private_key.as_str()
    );

    // validate & deploy --dry-run (full + --server), then clear Cloudflare
    assert!(
        run_kinveil_ok(&state_path, &home_dir, &[pass], &["validate"])
            .contains("users=1, servers=3, deploy=ready")
    );
    let dry_all = run_kinveil_ok(&state_path, &home_dir, &[pass], &["deploy", "--dry-run"]);
    assert!(dry_all.contains("Admin SSH auth: vault key ("));
    assert!(dry_all.contains("[DEPLOY] de-germany (DE Germany, 198.51.100.10)"));
    assert!(dry_all.contains("[DNS] Cloudflare sync sub2.example.com -> A=198.51.100.10"));
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &[
                "deploy",
                "--dry-run",
                "--ssh-key",
                tmp.path.join("no-such-key").to_str().unwrap(),
            ],
        )
        .status
        .success()
    );
    assert!(
        run_kinveil_ok(
            &state_path,
            &home_dir,
            &[pass],
            &["deploy", "--dry-run", "--server", "s2"],
        )
        .contains("[DEPLOY] s2")
    );

    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["subscription", "cloudflare", "clear"],
    );
    assert!(
        read_encrypted_file(&state_path, pass)
            .unwrap()
            .subscription
            .cloudflare
            .is_none()
    );

    // admin-key rotate / double-rotation guard / import / prune lifecycle with active servers
    let key_before_rot = read_encrypted_file(&state_path, pass)
        .unwrap()
        .admin_key
        .public_key()
        .unwrap();
    assert!(
        !run_kinveil(&state_path, &home_dir, &[pass], &["admin-key", "rotate"])
            .status
            .success()
    );
    let ak_rot_out = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["admin-key", "rotate", "--yes"],
    );
    assert!(ak_rot_out.contains("Rotated admin SSH key"));
    let after_ak_rot = read_encrypted_file(&state_path, pass).unwrap();
    assert_ne!(after_ak_rot.admin_key.public_key().unwrap(), key_before_rot);
    assert_eq!(
        after_ak_rot
            .admin_key
            .previous_public_key()
            .unwrap()
            .as_deref(),
        Some(key_before_rot.as_str())
    );
    let ak_show_pending = run_kinveil_ok(&state_path, &home_dir, &[pass], &["admin-key", "show"]);
    assert!(ak_show_pending.contains("rotation pending"));
    // Double-rotation and import while previous key is pending must be refused
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &["admin-key", "rotate", "--yes"],
        )
        .status
        .success()
    );
    let extra_admin_key_path = tmp.path.join("extra-admin-ed25519");
    let (extra_priv, _) = generate_openssh_ed25519("extra-op").unwrap();
    fs::write(&extra_admin_key_path, extra_priv.as_str()).unwrap();
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &[
                "admin-key",
                "import",
                "--yes",
                extra_admin_key_path.to_str().unwrap(),
            ],
        )
        .status
        .success()
    );
    // Prune requires --yes non-interactively
    assert!(
        !run_kinveil(&state_path, &home_dir, &[pass], &["admin-key", "prune"])
            .status
            .success()
    );
    let ak_prune_out = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["admin-key", "prune", "--yes"],
    );
    assert!(ak_prune_out.contains("Pruned previous admin SSH key"));
    assert!(
        read_encrypted_file(&state_path, pass)
            .unwrap()
            .admin_key
            .previous_private_key
            .is_none()
    );
    // admin-key import on active fleet requires --yes and saves previous key for transition
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &[
                "admin-key",
                "import",
                extra_admin_key_path.to_str().unwrap()
            ],
        )
        .status
        .success()
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "admin-key",
            "import",
            "--yes",
            extra_admin_key_path.to_str().unwrap(),
        ],
    );
    assert!(
        read_encrypted_file(&state_path, pass)
            .unwrap()
            .admin_key
            .previous_private_key
            .is_some()
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["admin-key", "prune", "--yes"],
    );

    // Dropping the vpn role requires --yes and clears server.vpn
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &["server", "update", "s3", "--roles", "subscription"],
        )
        .status
        .success()
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "update", "s3", "--roles", "subscription", "--yes"],
    );
    assert!(
        read_encrypted_file(&state_path, pass)
            .unwrap()
            .server("s3")
            .unwrap()
            .vpn
            .is_none()
    );
    // Disable s3 (now service-less once subscription moves back) before restoring subscription role to de-germany
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "disable", "s3"],
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "update",
            "de-germany",
            "--roles",
            "vpn,subscription",
        ],
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "update", "s3", "--roles", "vpn"],
    );
    run_kinveil_ok(&state_path, &home_dir, &[pass], &["server", "enable", "s3"]);

    // Multi-server disable / enable / remove (--yes required non-interactively)
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "disable", "s2", "s3"],
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "enable", "s2", "s3"],
    );
    assert!(
        !run_kinveil(&state_path, &home_dir, &[pass], &["server", "remove", "s2"])
            .status
            .success()
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "remove", "--yes", "s2", "s3"],
    );
    let remaining = read_encrypted_file(&state_path, pass).unwrap();
    assert_eq!(remaining.servers.len(), 1);
    assert_eq!(remaining.servers[0].id, "de-germany");
}

#[test]
fn cli_users_rotation_sharing_and_export() {
    let (tmp, home_dir) = setup_env("kinveil-cli-users");
    let state_path = tmp.path.join("state.enc");
    let pass = "correct-horse-battery-staple";

    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["init", "--domain", "sub.example.com"],
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "add", "alice", "bob"],
    );

    // Share before a server is added warns that vault is not yet deploy-ready
    let early_share = run_kinveil(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "share", "alice", "--url-only"],
    );
    assert!(early_share.status.success());
    assert!(String::from_utf8_lossy(&early_share.stderr).contains("not yet deploy-ready"));

    let (_, host_pub) = generate_openssh_ed25519("s1-host").unwrap();
    // Explicit --roles vpn on first server must NOT auto-assign subscription role.
    let explicit_vpn_state = tmp.path.join("explicit-vpn.enc");
    run_kinveil_ok(
        &explicit_vpn_state,
        &home_dir,
        &[pass],
        &["init", "--domain", "sub.example.com"],
    );
    run_kinveil_ok(
        &explicit_vpn_state,
        &home_dir,
        &[pass],
        &[
            "server",
            "add",
            "203.0.113.10",
            "--id",
            "s1",
            "--label",
            "Edge One",
            "--roles",
            "vpn",
            "--vless-sni",
            "www.microsoft.com",
            "--ssh-host-key",
            &host_pub,
        ],
    );
    assert_eq!(
        read_encrypted_file(&explicit_vpn_state, pass)
            .unwrap()
            .subscription
            .server_id,
        None
    );

    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "add",
            "203.0.113.10",
            "--id",
            "s1",
            "--label",
            "Edge One",
            "--roles",
            "vpn,subscription",
            "--vless-sni",
            "www.microsoft.com",
            "--ssh-host-key",
            &host_pub,
        ],
    );

    // user add --disabled --note, user update --rename --note --clear-note (and empty note rejection)
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "add", "guest", "--disabled", "--note", "Temp guest"],
    );
    assert!(
        !read_encrypted_file(&state_path, pass)
            .unwrap()
            .user("guest")
            .unwrap()
            .enabled
    );
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &["user", "update", "guest", "--note", ""],
        )
        .status
        .success()
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "user", "update", "guest", "--rename", "carol", "--note", "Laptop",
        ],
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "update", "carol", "--clear-note"],
    );
    let carol_state = read_encrypted_file(&state_path, pass).unwrap();
    assert!(carol_state.user("guest").is_err());
    assert_eq!(carol_state.user("carol").unwrap().uid, 3);
    assert_eq!(carol_state.user("carol").unwrap().note, None);

    // show / user list / user show (secrets redacted) — ssh_forwarding is disabled by default
    let show_default = run_kinveil_ok(&state_path, &home_dir, &[pass], &["show"]);
    assert!(show_default.contains("protocols=[vless-stream,vless-packet,hysteria2,amneziawg]"));

    let ssh_on_cfg = tmp.path.join("ssh-on.toml");
    fs::write(&ssh_on_cfg, "[ssh_forwarding]\nenabled = true\n").unwrap();
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["config", "--file", ssh_on_cfg.to_str().unwrap()],
    );

    let show_out = run_kinveil_ok(&state_path, &home_dir, &[pass], &["show"]);
    assert!(show_out.contains("Admin SSH key:       ssh-ed25519 SHA256:"));
    assert!(show_out.contains("Settings defaults:"));
    assert!(show_out.contains("Deploy status:       ready"));
    assert!(show_out.contains("Firewall (all):"));
    assert!(show_out.contains("Firewall (xray):     block_bittorrent=true"));
    assert!(show_out.contains("Traffic accounting:  0/1 enabled servers (retention=90d)"));
    assert!(show_out.contains("block_countries=[]"));
    assert!(show_out.contains("name=alice [enabled] awg=10.8.0.2"));
    assert!(show_out.contains("base_path=<redacted>"));
    assert!(!show_out.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(!show_out.contains("BEGIN PRIVATE KEY"));

    let ulist = run_kinveil_ok(&state_path, &home_dir, &[pass], &["user", "list"]);
    assert!(ulist.contains("Users (3, 2 enabled):"));

    let ushow = run_kinveil_ok(&state_path, &home_dir, &[pass], &["user", "show", "alice"]);
    assert!(ushow.contains("AmneziaWG IP:  10.8.0.2/32"));
    assert!(ushow.contains("SSH user:      vpnssh1"));
    assert!(ushow.contains("Sub token:     <redacted>"));
    assert!(!ushow.contains(carol_state.user("alice").unwrap().vless.uuid.as_str()));

    // user share QR + tips + --url-only
    let share_out = run_kinveil_ok(&state_path, &home_dir, &[pass], &["user", "share", "alice"]);
    let url_1 = user_sub_url(&carol_state, "alice");
    assert!(share_out.contains(&url_1));
    assert!(share_out.contains('\u{2588}') || share_out.contains('\u{2580}'));
    assert!(share_out.contains("Happ") && share_out.contains("Throne"));
    assert!(share_out.contains("VLESS-Stream") && share_out.contains("Karing 1.2.25"));

    let bob_url = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "share", "bob", "--url-only"],
    )
    .trim()
    .to_owned();
    assert!(bob_url.starts_with("https://sub.example.com/"));
    assert_eq!(bob_url.matches('/').count(), 4);
    assert_ne!(url_1, bob_url);

    // Granular user rotate --vless, --all, and --rotate-url
    let alice_before = carol_state.user("alice").unwrap().clone();
    assert!(
        run_kinveil_ok(
            &state_path,
            &home_dir,
            &[pass],
            &["user", "rotate", "alice", "--vless"],
        )
        .contains("Rotated [vless] for 'alice'")
    );
    let after_vl = read_encrypted_file(&state_path, pass).unwrap();
    let alice_vl = after_vl.user("alice").unwrap();
    assert_ne!(
        alice_before.vless.uuid.as_str(),
        alice_vl.vless.uuid.as_str()
    );
    assert_eq!(
        alice_before.hysteria2.auth.as_str(),
        alice_vl.hysteria2.auth.as_str()
    );
    assert_eq!(url_1, user_sub_url(&after_vl, "alice"));

    let awg_1 = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "export", "alice", "--format", "amneziawg"],
    );
    assert!(awg_1.contains("Address = 10.8.0.2/32"));
    assert!(awg_1.contains("RandomTrailers = on"));
    assert!(
        run_kinveil_ok(
            &state_path,
            &home_dir,
            &[pass],
            &["user", "rotate", "alice", "--all"],
        )
        .contains("Rotated [vless,hysteria2,amneziawg,ssh-forwarding] for 'alice'")
    );
    assert_ne!(
        awg_1,
        run_kinveil_ok(
            &state_path,
            &home_dir,
            &[pass],
            &["user", "export", "alice", "--format", "amneziawg"],
        )
    );
    let after_all = read_encrypted_file(&state_path, pass).unwrap();
    assert_eq!(url_1, user_sub_url(&after_all, "alice"));

    let rot_url = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "rotate", "alice", "--rotate-url"],
    );
    assert!(rot_url.contains("Rotated [subscription-url] for 'alice'"));
    let after_rot_url = read_encrypted_file(&state_path, pass).unwrap();
    assert_ne!(url_1, user_sub_url(&after_rot_url, "alice"));

    // user export (urls, ssh) & debug render
    let urls = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "user", "export", "alice", "--format", "urls", "--server", "s1",
        ],
    );
    assert!(urls.contains("vless://") && urls.contains("#Edge%20One%20Hysteria2"));
    assert!(urls.contains("#Edge%20One%20SSH"));

    let render_dir = tmp.path.join("debug-render");
    #[cfg(not(target_os = "linux"))]
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &["debug", "render", render_dir.to_str().unwrap()],
        )
        .status
        .success()
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "debug",
            "render",
            render_dir.to_str().unwrap(),
            "--allow-non-tmpfs",
        ],
    );
    // Refuses to overwrite an existing directory
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &[
                "debug",
                "render",
                render_dir.to_str().unwrap(),
                "--allow-non-tmpfs",
            ],
        )
        .status
        .success()
    );
    assert!(
        render_dir
            .join("servers/s1/files/etc/caddy/Caddyfile")
            .is_file()
    );
    assert!(
        render_dir
            .join("servers/s1/files/etc/nftables.conf")
            .is_file()
    );
    assert!(render_dir.join("standalone/s1/nftables.conf").is_file());
    assert!(render_dir.join("subscriptions/alice/happ.txt").is_file());
    assert!(render_dir.join("subscriptions/alice/throne.txt").is_file());
    let ssh_export = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "user", "export", "alice", "--format", "ssh", "--server", "s1",
        ],
    );
    assert!(ssh_export.contains("vpnssh1@203.0.113.10:2222"));
    assert!(ssh_export.contains("ssh -N -D 1080"));

    // Multi-user enable / disable / remove (--yes required non-interactively)
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "enable", "carol"],
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "disable", "alice", "bob", "carol"],
    );
    let all_disabled = read_encrypted_file(&state_path, pass).unwrap();
    assert!(all_disabled.users.values().all(|u| !u.enabled));

    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &["user", "remove", "carol"]
        )
        .status
        .success()
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "remove", "--yes", "alice", "bob", "carol"],
    );
    assert!(
        read_encrypted_file(&state_path, pass)
            .unwrap()
            .users
            .is_empty()
    );
}

#[test]
fn server_warp_cli_set_import_update_toggle_and_remove_workflow() {
    let (tmp, home_dir) = setup_env("cli-warp-");
    let state_path = tmp.path.join("state.enc");
    let pass = "correct-horse-battery-staple";

    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["init", "--domain", "sub.example.com"],
    );
    let (_, host_pub) = generate_openssh_ed25519("host").unwrap();
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "add",
            "203.0.113.10",
            "--id",
            "md1",
            "--label",
            "Moldova",
            "--protocols",
            "hysteria2",
            "--ssh-host-key",
            &host_pub,
        ],
    );
    run_kinveil_ok(&state_path, &home_dir, &[pass], &["user", "add", "alice"]);

    let warp_priv = kinveil::crypto::generate_x25519_awg_private_key();
    let warp_pub = kinveil::crypto::derive_x25519_public_awg(warp_priv.as_str()).unwrap();
    // 1. Manual `server warp set` (reads private key securely from second passphrase-fd line).
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass, warp_priv.as_str()],
        &[
            "server",
            "warp",
            "set",
            "md1",
            "--ipv4",
            "172.16.0.2",
            "--ipv6",
            "2606:4700:110::2",
            "--reserved",
            "12,34,56",
        ],
    );
    let show_out = run_kinveil_ok(&state_path, &home_dir, &[pass], &["server", "show", "md1"]);
    assert!(
        show_out.contains("WARP:        active (endpoint=162.159.192.1:2408"),
        "{show_out}"
    );
    assert!(show_out.contains(&warp_pub));
    assert!(!show_out.contains(warp_priv.as_str()));

    let list_out = run_kinveil_ok(&state_path, &home_dir, &[pass], &["server", "list"]);
    assert!(list_out.contains("warp=on"), "{list_out}");

    let dry_out = run_kinveil_ok(&state_path, &home_dir, &[pass], &["deploy", "--dry-run"]);
    assert!(
        dry_out.contains("[WARP] outbound wireguard -> 162.159.192.1:2408"),
        "{dry_out}"
    );

    let export_out = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "export", "alice", "--format", "urls"],
    );
    assert!(export_out.contains("#Moldova%20Hysteria2"), "{export_out}");
    assert!(
        export_out.contains("#Moldova%20%E2%86%92%20WARP%20Hysteria2"),
        "{export_out}"
    );

    // 2. Update endpoint/MTU/clear IPv6, disable & re-enable.
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "warp",
            "update",
            "md1",
            "--endpoint",
            "162.159.193.1:2408",
            "--mtu",
            "1320",
            "--clear-ipv6",
        ],
    );
    let st = read_encrypted_file(&state_path, pass).unwrap();
    let w = st
        .server("md1")
        .unwrap()
        .vpn
        .as_ref()
        .unwrap()
        .warp
        .as_ref()
        .unwrap();
    assert_eq!(w.endpoint, "162.159.193.1:2408");
    assert_eq!(w.mtu, 1320);
    assert!(w.ipv6.is_none());

    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "warp", "disable", "md1"],
    );
    let export_off = run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["user", "export", "alice", "--format", "urls"],
    );
    assert!(!export_off.contains("WARP"));

    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "warp", "enable", "md1"],
    );

    // 3. Import wgcf profile with --force.
    let wgcf_path = tmp.path.join("wgcf-profile.conf");
    let warp_priv_2 = kinveil::crypto::generate_x25519_awg_private_key();
    fs::write(
        &wgcf_path,
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = 172.16.0.2/32, 2606:4700:110::9/128\nMTU = 1280\n\
             [Peer]\nPublicKey = {}\nEndpoint = engage.cloudflareclient.com:2408\n",
            warp_priv_2.as_str(),
            kinveil::state::ServerWarp::DEFAULT_PEER_PUBLIC_KEY
        ),
    )
    .unwrap();
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &[
                "server",
                "warp",
                "import",
                "md1",
                wgcf_path.to_str().unwrap()
            ],
        )
        .status
        .success()
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &[
            "server",
            "warp",
            "import",
            "md1",
            wgcf_path.to_str().unwrap(),
            "--reserved",
            "9,8,7",
            "--force",
        ],
    );
    let st2 = read_encrypted_file(&state_path, pass).unwrap();
    let w2 = st2
        .server("md1")
        .unwrap()
        .vpn
        .as_ref()
        .unwrap()
        .warp
        .as_ref()
        .unwrap();
    assert_eq!(w2.reserved, [9, 8, 7]);
    assert_eq!(w2.endpoint, "engage.cloudflareclient.com:2408");

    // 4. Remove WARP requires --yes non-interactively.
    assert!(
        !run_kinveil(
            &state_path,
            &home_dir,
            &[pass],
            &["server", "warp", "remove", "md1"],
        )
        .status
        .success()
    );
    run_kinveil_ok(
        &state_path,
        &home_dir,
        &[pass],
        &["server", "warp", "remove", "md1", "--yes"],
    );
    let st3 = read_encrypted_file(&state_path, pass).unwrap();
    assert!(
        st3.server("md1")
            .unwrap()
            .vpn
            .as_ref()
            .unwrap()
            .warp
            .is_none()
    );
}
