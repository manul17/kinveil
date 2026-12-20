mod common;

use std::fs;
use std::io::{Cursor, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::thread;

use common::TempPrivateDir;
use kinveil::crypto::{generate_openssh_ed25519, sha256_hex};
use kinveil::deploy::artifacts::{
    AWG_COMMIT_SHA1, AWG_PREBUILT_SHA256, AWG_VERSION, PrebuiltAwgSource, XRAY_BIN_SHA256,
    XRAY_GEOIP_SHA256, XRAY_GEOSITE_SHA256, XRAY_VERSION, XRAY_ZIP_SHA256, XrayArtifacts,
    default_awg_cache_pair, default_xray_cache_pair, default_xray_geodata_cache_pairs,
    ensure_awg_bytes_inner, ensure_xray_artifacts_with_geodata,
};
use kinveil::deploy::cloudflare::sync_subscription_dns_with_base;
use kinveil::deploy::lists::{
    extract_geoip_country_cidrs, parse_domain_list_text, parse_ip_list_text,
    resolve_firewall_lists_inner,
};
use kinveil::deploy::ssh::{build_interactive_ssh_args, build_ssh_args, lookup_known_hosts_key};
use kinveil::deploy::traffic::{
    ProtoBytes, ServerTrafficStatus, build_traffic_probe_script, parse_traffic_probe_output,
    parse_utc_date,
};
use kinveil::deploy::verify::{
    build_ssh_probe_script, collect_expected_tcp_ports, parse_ssh_probe_output,
    resolve_pinned_https_uri,
};
use kinveil::deploy::warp::{
    decode_warp_client_id, parse_warp_reserved_csv, parse_wgcf_profile, register_warp_with_base,
};
use kinveil::state::{
    CloudflareConfig, FirewallSettings, FirewallXraySettings, SecretString, Server, ServerSsh,
    ServerWarp, SubscriptionConfig, VpnProtocol, now_utc_seconds,
};

fn ensure_xray_test(
    cache_dir: &Path,
    custom_zip_source: Option<(&str, &str)>,
    need_geodata: bool,
) -> anyhow::Result<XrayArtifacts> {
    ensure_xray_artifacts_with_geodata(
        cache_dir,
        &[],
        None,
        custom_zip_source,
        None,
        None,
        true,
        need_geodata,
        need_geodata,
        false,
    )
}

fn spawn_mock_http_server(path: &'static str, body: Vec<u8>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock server");
    let addr = listener.local_addr().expect("mock local_addr");
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept http request");
        let mut received = Vec::with_capacity(512);
        let mut chunk = [0u8; 512];
        while !received.windows(4).any(|w| w == b"\r\n\r\n") && received.len() < 8192 {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => received.extend_from_slice(&chunk[..n]),
            }
        }
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).expect("write header");
        stream.write_all(&body).expect("write body");
        stream.flush().expect("flush response");
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let _ = stream.read(&mut chunk);
    });
    (format!("http://{addr}{path}"), handle)
}

fn build_mock_zip_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        for (filename, payload) in entries {
            zw.start_file(*filename, zip::write::SimpleFileOptions::default())
                .expect("start zip entry");
            zw.write_all(payload).expect("write zip entry");
        }
        zw.finish().expect("finish zip");
    }
    cursor.into_inner()
}

fn build_mock_zip(filename: &str, payload: &[u8]) -> Vec<u8> {
    build_mock_zip_entries(&[(filename, payload)])
}

#[test]
fn custom_awg_caches_isolated_from_default_and_checks_sha256() {
    let elf_payload =
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00fake-awg-binary"
            .to_vec();
    let expected_sha = sha256_hex(&elf_payload);
    let cache = TempPrivateDir::new("awg-cache-ok-");

    let (bad_url, bad_handle) = spawn_mock_http_server("/amneziawg-go-bad", elf_payload.clone());
    let mismatch = ensure_awg_bytes_inner(
        &cache.path,
        &[],
        None,
        Some(PrebuiltAwgSource {
            url: bad_url,
            sha256: "0".repeat(64),
            custom_cache: true,
            allow_fallback_to_go_build: false,
        }),
        false,
    )
    .expect_err("wrong sha256 must fail");
    bad_handle.join().expect("join server");
    assert!(
        mismatch.to_string().contains("SHA-256 mismatch"),
        "{mismatch}"
    );

    let (url, handle) = spawn_mock_http_server("/amneziawg-go", elf_payload.clone());
    let (got_bytes, got_sha) = ensure_awg_bytes_inner(
        &cache.path,
        &[],
        None,
        Some(PrebuiltAwgSource {
            url,
            sha256: expected_sha.clone(),
            custom_cache: true,
            allow_fallback_to_go_build: false,
        }),
        false,
    )
    .expect("verified custom download succeeds");
    handle.join().expect("join server");
    assert_eq!(got_bytes, elf_payload);
    assert_eq!(got_sha, expected_sha);

    let (cached_bytes, cached_sha) = ensure_awg_bytes_inner(
        &cache.path,
        &[],
        None,
        Some(PrebuiltAwgSource {
            url: "http://127.0.0.1:9/unreachable".to_owned(),
            sha256: expected_sha.clone(),
            custom_cache: true,
            allow_fallback_to_go_build: false,
        }),
        false,
    )
    .expect("custom cache hit succeeds offline");
    assert_eq!(cached_bytes, elf_payload);
    assert_eq!(cached_sha, expected_sha);

    let (default_bin, _) = default_awg_cache_pair(&cache.path);
    assert!(!default_bin.exists());

    let err = ensure_awg_bytes_inner(
        &cache.path,
        &[],
        None,
        Some(PrebuiltAwgSource {
            url: "http://127.0.0.1:9/unreachable".to_owned(),
            sha256: "f".repeat(64),
            custom_cache: true,
            allow_fallback_to_go_build: false,
        }),
        false,
    )
    .expect_err("different SHA must miss cache and fail on unreachable URL");
    assert!(err.to_string().contains("failed downloading"), "{err}");
}

#[test]
fn custom_xray_zip_verifies_sha256_extracts_elf_and_caches_isolated() {
    let elf_payload =
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00fake-xray-bin"
            .to_vec();
    let zip_bytes = build_mock_zip("xray", &elf_payload);
    let zip_sha = sha256_hex(&zip_bytes);
    let expected_bin_sha = sha256_hex(&elf_payload);
    let (url, handle) = spawn_mock_http_server("/Xray-linux-64.zip", zip_bytes);
    let cache = TempPrivateDir::new("xray-cache-ok-");

    let got = ensure_xray_test(&cache.path, Some((&url, &zip_sha)), false)
        .expect("custom xray zip succeeds");
    handle.join().expect("join server");
    assert_eq!(got.bin_bytes, elf_payload);
    assert_eq!(got.bin_sha256, expected_bin_sha);

    let (default_bin, _) = default_xray_cache_pair(&cache.path);
    assert!(!default_bin.exists());

    let cached = ensure_xray_test(
        &cache.path,
        Some(("http://127.0.0.1:9/unreachable", &zip_sha)),
        false,
    )
    .expect("custom xray hits disk cache without network");
    assert_eq!(cached.bin_bytes, elf_payload);
    assert_eq!(cached.bin_sha256, expected_bin_sha);

    let err = ensure_xray_test(
        &cache.path,
        Some(("http://127.0.0.1:9/unreachable", &"a".repeat(64))),
        false,
    )
    .expect_err("different custom zip SHA must not hit previous custom cache");
    assert!(err.to_string().contains("failed downloading"), "{err}");
}

#[test]
fn xray_zip_extracts_and_caches_geodata_when_requested() {
    let elf_payload =
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00fake-xray-geo"
            .to_vec();
    let geoip_payload = b"fake-geoip-dat-bytes".to_vec();
    let geosite_payload = b"fake-geosite-dat-bytes".to_vec();
    let zip_bytes = build_mock_zip_entries(&[
        ("xray", &elf_payload),
        ("geoip.dat", &geoip_payload),
        ("geosite.dat", &geosite_payload),
    ]);
    let zip_sha = sha256_hex(&zip_bytes);
    let (url, handle) = spawn_mock_http_server("/Xray-linux-64-geo.zip", zip_bytes);
    let cache = TempPrivateDir::new("xray-geodata-cache-");

    let got = ensure_xray_test(&cache.path, Some((&url, &zip_sha)), true)
        .expect("custom xray zip with geodata succeeds");
    handle.join().expect("join server");
    assert_eq!(got.bin_bytes, elf_payload);
    assert_eq!(got.geoip_bytes, geoip_payload);
    assert_eq!(got.geoip_sha256, sha256_hex(&geoip_payload));
    assert_eq!(got.geosite_bytes, geosite_payload);
    assert_eq!(got.geosite_sha256, sha256_hex(&geosite_payload));

    let ((def_geoip, _), _) = default_xray_geodata_cache_pairs(&cache.path);
    assert!(!def_geoip.exists());

    let cached = ensure_xray_test(
        &cache.path,
        Some(("http://127.0.0.1:9/unreachable", &zip_sha)),
        true,
    )
    .expect("custom xray+geodata hits cache without network");
    assert_eq!(cached.geoip_bytes, geoip_payload);
    assert_eq!(cached.geosite_bytes, geosite_payload);
}

#[test]
fn download_verified_awg_rejects_non_elf_even_with_matching_sha256() {
    let html_payload = b"<html>not an elf binary</html>".to_vec();
    let matching_sha = sha256_hex(&html_payload);
    let (url, handle) = spawn_mock_http_server("/amneziawg-go", html_payload);
    let cache = TempPrivateDir::new("awg-cache-badelf-");

    let err = ensure_awg_bytes_inner(
        &cache.path,
        &[],
        None,
        Some(PrebuiltAwgSource {
            url,
            sha256: matching_sha,
            custom_cache: false,
            allow_fallback_to_go_build: true,
        }),
        false,
    )
    .expect_err("non-ELF bytes must fail even with matching sha256");
    handle.join().expect("join server");

    assert!(err.to_string().contains("not a valid ELF"), "{err}");
}

#[test]
fn custom_binary_rejects_wrong_arch_elf_and_non_elf() {
    let cache = TempPrivateDir::new("awg-arch-test-");

    let arm64_path = cache.path.join("awg-arm64");
    fs::write(
        &arm64_path,
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00arm64",
    )
    .unwrap();
    let arm_err = ensure_awg_bytes_inner(
        &cache.path,
        &[],
        Some(arm64_path.to_str().unwrap()),
        None,
        false,
    )
    .expect_err("aarch64 ELF must fail");
    assert!(arm_err.to_string().contains("x86_64"), "{arm_err}");

    let macho_path = cache.path.join("awg-macos");
    fs::write(&macho_path, b"\xcf\xfa\xed\xfe\x00\x00").unwrap();
    let mac_err = ensure_awg_bytes_inner(
        &cache.path,
        &[],
        Some(macho_path.to_str().unwrap()),
        None,
        false,
    )
    .expect_err("Mach-O must fail");
    assert!(mac_err.to_string().contains("not a valid ELF"), "{mac_err}");
}

#[test]
fn bundled_artifacts_hit_offline_and_ignore_tampered_files() {
    let root = TempPrivateDir::new("awg-bundled-test-");
    let cache_dir = root.path.join("cache");
    let bad_dir = root.path.join("bad");
    let good_dir = root.path.join("good");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&bad_dir).unwrap();
    fs::create_dir_all(&good_dir).unwrap();

    let elf_payload =
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00bundled-awg-bin"
            .to_vec();
    let valid_sha = sha256_hex(&elf_payload);
    let awg_filename = format!("amneziawg-go-{AWG_VERSION}-linux-amd64");

    fs::write(bad_dir.join(&awg_filename), b"tampered-not-an-elf").unwrap();
    fs::write(good_dir.join(&awg_filename), &elf_payload).unwrap();

    let err = ensure_awg_bytes_inner(
        &cache_dir,
        std::slice::from_ref(&bad_dir),
        None,
        Some(PrebuiltAwgSource {
            url: "http://127.0.0.1:9/unreachable".to_owned(),
            sha256: valid_sha.clone(),
            custom_cache: false,
            allow_fallback_to_go_build: false,
        }),
        false,
    )
    .expect_err("tampered bundled artifact must be ignored");
    assert!(err.to_string().contains("failed downloading"), "{err}");

    let (got_bytes, got_sha) = ensure_awg_bytes_inner(
        &cache_dir,
        &[bad_dir, good_dir],
        None,
        Some(PrebuiltAwgSource {
            url: "http://127.0.0.1:9/unreachable".to_owned(),
            sha256: valid_sha.clone(),
            custom_cache: false,
            allow_fallback_to_go_build: false,
        }),
        false,
    )
    .expect("valid bundled artifact should succeed offline");
    assert_eq!(got_bytes, elf_payload);
    assert_eq!(got_sha, valid_sha);
}

#[test]
fn build_ssh_args_and_interactive_args_pin_identity_and_host_keys() {
    let kh = Path::new("/tmp/test-kh");
    let key1 = PathBuf::from("/tmp/test-id-ed25519");
    let key2 = PathBuf::from("/tmp/test-id-ed25519-prev");
    let base = ServerSsh {
        host: None,
        port: NonZeroU16::new(2222).unwrap(),
        user: "ops".to_owned(),
        host_public_key: "ssh-ed25519 AAAA".to_owned(),
    };

    let args = build_ssh_args(
        &base,
        "203.0.113.10",
        kh,
        &[key1.clone(), key2.clone()],
        "echo ok",
    )
    .unwrap();
    let sargs: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(sargs.iter().any(|a| a == "-T"));
    assert!(sargs.iter().any(|a| a == "BatchMode=yes"));
    assert!(sargs.windows(2).any(|w| w == ["-F", "none"]));
    assert!(sargs.iter().any(|a| a == "ControlMaster=no"));
    assert!(sargs.iter().any(|a| a == "ControlPath=none"));
    #[cfg(windows)]
    assert!(sargs.iter().any(|a| a == "GlobalKnownHostsFile=none"));
    #[cfg(not(windows))]
    assert!(sargs.iter().any(|a| a == "GlobalKnownHostsFile=/dev/null"));
    let sep_idx = sargs.iter().position(|a| a == "--").unwrap();
    let i_positions: Vec<usize> = sargs[..sep_idx]
        .iter()
        .enumerate()
        .filter_map(|(idx, a)| (a == "-i").then_some(idx))
        .collect();
    assert_eq!(i_positions.len(), 2);
    assert_eq!(sargs[i_positions[0] + 1], "/tmp/test-id-ed25519");
    assert_eq!(sargs[i_positions[1] + 1], "/tmp/test-id-ed25519-prev");
    assert!(sargs[..sep_idx].iter().any(|a| a == "IdentitiesOnly=yes"));
    assert_eq!(sargs[sep_idx + 1], "ops@203.0.113.10");
    assert_eq!(sargs[sep_idx + 2], "echo ok");

    // Known-hosts paths containing spaces must be quoted; quotes inside the path are rejected.
    let spaced_kh = Path::new(r"C:\Users\Jane Doe\AppData\Local\Temp\kinveil-kh.txt");
    let spaced_args = build_ssh_args(
        &base,
        "203.0.113.10",
        spaced_kh,
        std::slice::from_ref(&key1),
        "echo ok",
    )
    .unwrap();
    assert!(spaced_args.iter().any(|a| {
        a.to_string_lossy()
            == r#"UserKnownHostsFile="C:\Users\Jane Doe\AppData\Local\Temp\kinveil-kh.txt""#
    }));
    assert!(
        build_ssh_args(
            &base,
            "203.0.113.10",
            Path::new("/tmp/bad\"kh"),
            std::slice::from_ref(&key1),
            "echo ok",
        )
        .is_err()
    );

    // Interactive SSH args omit -T and BatchMode=yes, keeping pinned host + multi-identity options.
    let shell_args =
        build_interactive_ssh_args(&base, "203.0.113.10", kh, &[key1.clone(), key2], &[]).unwrap();
    assert!(!shell_args.iter().any(|a| a == "-T" || a == "BatchMode=yes"));
    assert!(
        shell_args
            .windows(2)
            .any(|w| w[0] == "-F" && w[1] == "none")
    );
    let shell_sep = shell_args.iter().position(|a| a == "--").unwrap();
    assert_eq!(shell_args[shell_sep + 1], "ops@203.0.113.10");
    assert_eq!(shell_args.len(), shell_sep + 2);

    let cmd_args = build_interactive_ssh_args(
        &base,
        "203.0.113.10",
        kh,
        std::slice::from_ref(&key1),
        &["journalctl".to_owned(), "-n".to_owned(), "20".to_owned()],
    )
    .unwrap();
    let cmd_sep = cmd_args.iter().position(|a| a == "--").unwrap();
    let cmd_tail: Vec<String> = cmd_args[cmd_sep + 1..]
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(cmd_tail, vec!["ops@203.0.113.10", "journalctl", "-n", "20"]);
}

#[test]
fn pinned_ip_resolver_resolves_both_v4_and_v6() {
    let uri = "https://sub.example.com:8443/path";
    assert_eq!(
        resolve_pinned_https_uri("sub.example.com", IpAddr::V4(Ipv4Addr::LOCALHOST), uri).unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443)
    );
    assert_eq!(
        resolve_pinned_https_uri("SUB.EXAMPLE.COM", IpAddr::V6(Ipv6Addr::LOCALHOST), uri).unwrap(),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443)
    );
    assert!(
        resolve_pinned_https_uri(
            "SUB.EXAMPLE.COM",
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            "https://other.example.com/path"
        )
        .is_err()
    );
}

#[test]
fn known_hosts_lookup_supports_plaintext_and_hashed_entries() {
    let dir = TempPrivateDir::new("kinveil-kh-test-");
    let (_, ed_pub) = generate_openssh_ed25519("kh-test").unwrap();
    let expected = ed_pub
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let kh_path = dir.path.join("known_hosts");

    fs::write(
        &kh_path,
        format!("198.51.100.10 {ed_pub}\n[203.0.113.20]:2222 {ed_pub}\n"),
    )
    .unwrap();
    assert_eq!(
        lookup_known_hosts_key(&kh_path, "198.51.100.10", 22).unwrap(),
        Some(expected.clone())
    );
    assert_eq!(
        lookup_known_hosts_key(&kh_path, "203.0.113.20", 2222).unwrap(),
        Some(expected.clone())
    );
    assert_eq!(
        lookup_known_hosts_key(&kh_path, "192.0.2.99", 22).unwrap(),
        None
    );

    let status = std::process::Command::new("ssh-keygen")
        .args(["-H", "-f"])
        .arg(&kh_path)
        .output()
        .expect("run ssh-keygen -H");
    assert!(status.status.success());
    let hashed = fs::read_to_string(&kh_path).unwrap();
    assert!(hashed.contains("|1|"));
    assert_eq!(
        lookup_known_hosts_key(&kh_path, "198.51.100.10", 22).unwrap(),
        Some(expected.clone())
    );
    assert_eq!(
        lookup_known_hosts_key(&kh_path, "203.0.113.20", 2222).unwrap(),
        Some(expected)
    );
}

#[test]
fn ssh_probe_script_and_output_parsing() {
    let mut state = common::multi_server_state();

    let v4_ports = collect_expected_tcp_ports(&state, &state.servers[0]);
    assert!(v4_ports.contains(&(8443, "vless")));
    assert!(v4_ports.contains(&(2222, "ssh-fwd")));
    assert!(v4_ports.contains(&(443, "https")));

    let eff = state.effective_server_config(&state.servers[0]);
    let hyst_port = eff.hysteria2_port;
    let awg_port = eff.amneziawg_port;
    let script = build_ssh_probe_script(&state, &state.servers[0]);
    assert!(script.contains("kinveil-xray.service"));
    assert!(script.contains("kinveil-awg.service"));
    assert!(script.contains("kinveil-ssh.service"));
    assert!(script.contains("caddy.service"));
    assert!(script.contains("nft list table inet kinveil"));
    assert!(script.contains(&format!(":{hyst_port}([[:space:]]|$)")));
    assert!(script.contains(&format!(":{awg_port}([[:space:]]|$)")));
    assert!(script.contains("-connect 'www.apple.com:443' -servername 'www.apple.com'"));

    let ok_row = parse_ssh_probe_output(
        "srv1",
        &format!(
            "UNIT kinveil-xray.service ok\n\
             UNIT kinveil-awg.service ok\n\
             NFT ok\n\
             UDP {hyst_port} hysteria2 ok\n\
             UDP {awg_port} amneziawg ok\n\
             REALITY ok www.apple.com www.apple.com:443\n"
        ),
    );
    assert!(ok_row.ok);
    assert!(
        ok_row
            .detail
            .contains(&format!("{hyst_port}/udp(hysteria2)"))
    );
    assert!(
        ok_row
            .detail
            .contains("reality(tls1.3+h2 sni=www.apple.com target=www.apple.com:443)")
    );

    let fail_row = parse_ssh_probe_output(
        "srv1",
        &format!(
            "UNIT kinveil-xray.service ok\n\
             UNIT kinveil-awg.service fail\n\
             NFT ok\n\
             UDP {hyst_port} hysteria2 fail\n\
             UDP {awg_port} amneziawg ok\n\
             REALITY fail www.apple.com www.apple.com:443\n"
        ),
    );
    assert!(!fail_row.ok);
    assert!(fail_row.detail.contains("kinveil-awg.service inactive"));
    assert!(
        fail_row
            .detail
            .contains(&format!("{hyst_port}/udp(hysteria2) not listening"))
    );
    assert!(fail_row.detail.contains(
        "reality target TLS 1.3 + H2 probe failed (sni=www.apple.com, target=www.apple.com:443)"
    ));

    state
        .set_config_toml("[firewall]\nblock_countries = [\"de\"]\n")
        .unwrap();
    let fw_script = build_ssh_probe_script(&state, &state.servers[0]);
    assert!(fw_script.contains("kinveil-firewall-update.timer"));
    assert!(!fw_script.contains("kinveil-traffic.timer"));

    state.servers[0].vpn.as_mut().unwrap().traffic = true;
    let tr_script = build_ssh_probe_script(&state, &state.servers[0]);
    assert!(tr_script.contains("kinveil-traffic.timer"));
    assert!(tr_script.contains("kinveil-traffic-flush.service"));
}

#[test]
fn traffic_probe_script_and_output_parsing() {
    let from = parse_utc_date("2026-11-01", "--from").expect("valid from");
    let to = parse_utc_date("2026-11-17", "--to").expect("valid to");
    assert!(parse_utc_date("2024-02-29", "--from").is_ok());
    assert!(parse_utc_date("2026-02-30", "--from").is_err());
    assert!(parse_utc_date("2026-11-7", "--from").is_err());
    assert!(parse_utc_date("2026/11/01", "--from").is_err());

    let script = build_traffic_probe_script(from, to);
    assert!(script.contains("/usr/local/lib/kinveil/traffic/snapshot-traffic.sh"));
    assert!(script.contains("2026-11-01"));
    assert!(script.contains("2026-11-17"));

    let stdout = "\
STATUS ok
DAY\t2026-11-01\tnic\t1000\t2000
DAY\t2026-11-01\tuid\t1\tvless\t300\t700
DAY\t2026-11-01\tuid\t1\tamneziawg\t100\t200
DAY\t2026-11-02\tnic\t3000000000000\t4000000000000
DAY\t2026-11-02\tuid\t1\tvless\t2500000000000\t100
DAY\t2026-11-02\tuid\t2\thysteria2\t50\t60
DAY\t2026-11-02\tuid\t2\tssh-forwarding\t70\t80
";
    let report = parse_traffic_probe_output("md1", stdout, from, to);
    assert_eq!(report.server_id, "md1");
    match report.status {
        ServerTrafficStatus::Ok {
            days_found,
            nic_observed,
            nic_rx,
            nic_tx,
            users,
        } => {
            assert_eq!(days_found, 2);
            assert!(nic_observed);
            assert_eq!(nic_rx, 3_000_000_001_000);
            assert_eq!(nic_tx, 4_000_000_002_000);
            assert_eq!(
                users[&1][&VpnProtocol::Vless],
                ProtoBytes {
                    up: 2_500_000_000_300,
                    down: 800,
                }
            );
            assert_eq!(
                users[&1][&VpnProtocol::AmneziaWg],
                ProtoBytes { up: 100, down: 200 }
            );
            assert_eq!(
                users[&2][&VpnProtocol::Hysteria2],
                ProtoBytes { up: 50, down: 60 }
            );
            assert_eq!(
                users[&2][&VpnProtocol::SshForwarding],
                ProtoBytes { up: 70, down: 80 }
            );
        }
        other => panic!("expected Ok, got {other:?}"),
    }

    assert_eq!(
        parse_traffic_probe_output("md1", "STATUS undeployed\n", from, to).status,
        ServerTrafficStatus::Undeployed
    );
    assert!(matches!(
        parse_traffic_probe_output("md1", "STATUS ok\nDAY\t2026-10-31\tnic\t1\t2\n", from, to)
            .status,
        ServerTrafficStatus::Failed(_)
    ));
    assert!(matches!(
        parse_traffic_probe_output("md1", "", from, to).status,
        ServerTrafficStatus::Failed(_)
    ));
}

fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

fn pb_len_field(field_num: u64, payload: &[u8], out: &mut Vec<u8>) {
    pb_varint((field_num << 3) | 2, out);
    pb_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn pb_cidr_msg(ip: &[u8], prefix: u64) -> Vec<u8> {
    let mut m = Vec::new();
    pb_len_field(1, ip, &mut m);
    pb_varint(2 << 3, &mut m);
    pb_varint(prefix, &mut m);
    m
}

fn pb_geoip_entry(cc: &str, cidrs: &[(&[u8], u64)], inverse: bool) -> Vec<u8> {
    let mut m = Vec::new();
    pb_len_field(1, cc.as_bytes(), &mut m);
    for (ip, pfx) in cidrs {
        let c = pb_cidr_msg(ip, *pfx);
        pb_len_field(2, &c, &mut m);
    }
    if inverse {
        pb_varint(3 << 3, &mut m);
        pb_varint(1, &mut m);
    }
    m
}

#[test]
fn geoip_protobuf_extraction_and_remote_firewall_lists() {
    let mut geoip_dat = Vec::new();
    let de_entry = pb_geoip_entry(
        "DE",
        &[
            (&[192, 0, 2, 77], 24),
            (
                &[0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
                48,
            ),
        ],
        false,
    );
    let us_entry = pb_geoip_entry("US", &[(&[198, 51, 100, 0], 24)], false);
    let de_inverse = pb_geoip_entry("DE", &[(&[203, 0, 113, 0], 24)], true);
    pb_len_field(1, &de_entry, &mut geoip_dat);
    pb_len_field(1, &us_entry, &mut geoip_dat);
    pb_len_field(1, &de_inverse, &mut geoip_dat);

    let extracted =
        extract_geoip_country_cidrs(&geoip_dat, &["de".to_owned(), "fr".to_owned()]).unwrap();
    assert_eq!(extracted.len(), 1);

    // Malformed /0 catch-all prefix inside geoip.dat must be rejected.
    let mut bad_zero_geoip = Vec::new();
    let zero_entry = pb_geoip_entry("DE", &[(&[0, 0, 0, 0], 0)], false);
    pb_len_field(1, &zero_entry, &mut bad_zero_geoip);
    assert!(extract_geoip_country_cidrs(&bad_zero_geoip, &["de".to_owned()]).is_err());
    assert_eq!(
        extracted["de"].0,
        vec!["192.0.2.0/24".parse::<ipnet::Ipv4Net>().unwrap()]
    );
    assert_eq!(
        extracted["de"].1,
        vec!["2001:db8:1::/48".parse::<ipnet::Ipv6Net>().unwrap()]
    );

    let (jp_v4_url, jp_v4_h) = spawn_mock_http_server(
        "/jp-v4.txt",
        b"# JP v4\r\n198.51.100.123/25 ; host bits\r\n".to_vec(),
    );
    let (jp_v6_url, jp_v6_h) = spawn_mock_http_server("/jp-v6.txt", b"2001:db8:2::/48\n".to_vec());
    let (ip_list_url, ip_list_h) = spawn_mock_http_server(
        "/custom-ips.txt",
        b"# Extra\n203.0.113.42\n2001:db8:3::1\n".to_vec(),
    );
    let (dom_list_url, dom_list_h) = spawn_mock_http_server(
        "/custom-domains.txt",
        b"# Domains\n.jp\nfull:bad.example.com\ngeosite:category-ads\n".to_vec(),
    );

    let fw = FirewallSettings {
        block_countries: vec!["DE".to_owned(), "jp".to_owned()],
        block_ip_lists: vec![ip_list_url],
        ipv4_country_url: jp_v4_url,
        ipv6_country_url: jp_v6_url,
        xray: FirewallXraySettings {
            block_domain_lists: vec![dom_list_url],
            ..Default::default()
        },
        ..Default::default()
    };

    let resolved = resolve_firewall_lists_inner(&fw, &geoip_dat, false).unwrap();
    jp_v4_h.join().unwrap();
    jp_v6_h.join().unwrap();
    ip_list_h.join().unwrap();
    dom_list_h.join().unwrap();

    assert!(
        resolved
            .extra_ipv4
            .contains(&"192.0.2.0/24".parse().unwrap())
    );
    assert!(
        resolved
            .extra_ipv4
            .contains(&"198.51.100.0/25".parse().unwrap())
    );
    assert!(
        resolved
            .extra_ipv4
            .contains(&"203.0.113.42/32".parse().unwrap())
    );
    assert!(
        resolved
            .extra_ipv6
            .contains(&"2001:db8:1::/48".parse().unwrap())
    );
    assert!(
        resolved
            .extra_ipv6
            .contains(&"2001:db8:2::/48".parse().unwrap())
    );
    assert!(
        resolved
            .extra_ipv6
            .contains(&"2001:db8:3::1/128".parse().unwrap())
    );
    assert_eq!(
        resolved.extra_xray_domains,
        vec![
            "domain:jp".to_owned(),
            "full:bad.example.com".to_owned(),
            "geosite:category-ads".to_owned()
        ]
    );
    assert_eq!(resolved.missing_geoip_countries, vec!["jp".to_owned()]);

    assert!(parse_ip_list_text("<html>not cidr</html>", "test").is_err());
    assert!(parse_ip_list_text("0.0.0.0/0\n", "test").is_err());
    assert!(parse_ip_list_text("::/0\n", "test").is_err());
    assert!(parse_domain_list_text("bad host!", "test").is_err());
    let (bad_url, bad_h) = spawn_mock_http_server("/bad.txt", b"<html>404</html>".to_vec());
    let bad_fw = FirewallSettings {
        block_ip_lists: vec![bad_url],
        ..Default::default()
    };
    assert!(resolve_firewall_lists_inner(&bad_fw, &[], false).is_err());
    bad_h.join().unwrap();
}

#[test]
fn standalone_geodata_overrides_work_without_xray_binary() {
    let custom_geoip = b"custom-geoip-protobuf-bytes".to_vec();
    let geoip_sha = sha256_hex(&custom_geoip);
    let (geoip_url, geoip_h) = spawn_mock_http_server("/geoip.dat", custom_geoip.clone());
    let cache = TempPrivateDir::new("geodata-standalone-");

    let got = ensure_xray_artifacts_with_geodata(
        &cache.path,
        &[],
        None,
        None,
        Some((&geoip_url, &geoip_sha)),
        None,
        false,
        true,
        false,
        false,
    )
    .expect("standalone geoip fetch succeeds without xray binary");
    geoip_h.join().unwrap();
    assert!(got.bin_bytes.is_empty());
    assert_eq!(got.geoip_bytes, custom_geoip);
    assert_eq!(got.geoip_sha256, geoip_sha);

    let cached = ensure_xray_artifacts_with_geodata(
        &cache.path,
        &[],
        None,
        None,
        Some(("http://127.0.0.1:9/unreachable", &geoip_sha)),
        None,
        false,
        true,
        false,
        false,
    )
    .expect("standalone geoip hits disk cache offline");
    assert_eq!(cached.geoip_bytes, custom_geoip);
}

fn spawn_mock_cf_server(
    responses: Vec<(&'static str, &'static str)>,
) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock CF server");
    let addr = listener.local_addr().expect("mock CF local_addr");
    let handle = thread::spawn(move || {
        let mut seen = Vec::with_capacity(responses.len());
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().expect("accept CF request");
            let mut buf = Vec::with_capacity(1024);
            let mut chunk = [0u8; 512];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 16384 {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let req_line = String::from_utf8_lossy(&buf)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            seen.push(req_line);
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write CF resp");
            stream.flush().expect("flush CF resp");
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let _ = stream.read(&mut chunk);
        }
        seen
    });
    (format!("http://{addr}/client/v4"), handle)
}

#[test]
fn cloudflare_dns_sync_handles_create_noop_patch_dedup_delete_and_errors() {
    let (_, host_pub) = generate_openssh_ed25519("cf-host").unwrap();
    let sub = SubscriptionConfig {
        domain: "sub.example.com".to_owned(),
        base_path: SecretString::new("/secret-base-path/"),
        server_id: Some("s1".to_owned()),
        cloudflare: Some(CloudflareConfig {
            zone_id: "0123456789abcdef0123456789abcdef".to_owned(),
            api_token: SecretString::new("cf-test-token"),
            ttl: 120,
        }),
    };
    let srv_v4_only = Server {
        id: "s1".to_owned(),
        label: "Edge".to_owned(),
        enabled: true,
        created_at: now_utc_seconds(),
        note: None,
        public_ipv4: Ipv4Addr::new(198, 51, 100, 10),
        public_ipv6: None,
        ssh: ServerSsh {
            host: None,
            port: NonZeroU16::new(22).unwrap(),
            user: "root".to_owned(),
            host_public_key: host_pub,
        },
        vpn: None,
    };

    // 1. Create A when missing (no AAAA)
    let (base1, h1) = spawn_mock_cf_server(vec![
        ("200 OK", r#"{"success":true,"errors":[],"result":[]}"#),
        (
            "200 OK",
            r#"{"success":true,"errors":[],"result":{"id":"rec-a1"}}"#,
        ),
    ]);
    let (sum1, chg1) = sync_subscription_dns_with_base(&sub, &srv_v4_only, &base1, false).unwrap();
    let reqs1 = h1.join().unwrap();
    assert!(chg1);
    assert!(sum1.contains("A: created -> 198.51.100.10"), "{sum1}");
    assert!(sum1.contains("AAAA: absent (ok)"), "{sum1}");
    assert!(reqs1[0].starts_with(
        "GET /client/v4/zones/0123456789abcdef0123456789abcdef/dns_records?name=sub.example.com"
    ));
    assert!(
        reqs1[1].starts_with("POST /client/v4/zones/0123456789abcdef0123456789abcdef/dns_records ")
    );

    // 2. No-op when A already matches exact IP, ttl, proxied=false
    let (base2, h2) = spawn_mock_cf_server(vec![(
        "200 OK",
        r#"{"success":true,"errors":[],"result":[{"id":"rec-a1","type":"A","content":"198.51.100.10","proxied":false,"ttl":120}]}"#,
    )]);
    let (sum2, chg2) = sync_subscription_dns_with_base(&sub, &srv_v4_only, &base2, false).unwrap();
    h2.join().unwrap();
    assert!(!chg2);
    assert!(sum2.contains("A: unchanged (198.51.100.10)"), "{sum2}");

    // 3. Patch stale A + delete duplicate A + delete stale AAAA when server has no IPv6
    let (base3, h3) = spawn_mock_cf_server(vec![
        (
            "200 OK",
            r#"{"success":true,"errors":[],"result":[
                {"id":"rec-a1","type":"A","content":"198.51.100.99","proxied":true,"ttl":120},
                {"id":"rec-a2","type":"A","content":"198.51.100.10","proxied":false,"ttl":120},
                {"id":"rec-aaaa1","type":"AAAA","content":"2001:db8::99","proxied":false,"ttl":120}
            ]}"#,
        ),
        ("200 OK", r#"{"success":true,"errors":[],"result":{}}"#),
        ("200 OK", r#"{"success":true,"errors":[],"result":{}}"#),
        ("200 OK", r#"{"success":true,"errors":[],"result":{}}"#),
    ]);
    let (sum3, chg3) = sync_subscription_dns_with_base(&sub, &srv_v4_only, &base3, false).unwrap();
    let reqs3 = h3.join().unwrap();
    assert!(chg3);
    assert!(
        sum3.contains("A: updated -> 198.51.100.10 (removed 1 duplicate(s))"),
        "{sum3}"
    );
    assert!(sum3.contains("AAAA: deleted"), "{sum3}");
    assert!(reqs3[1].starts_with(
        "PATCH /client/v4/zones/0123456789abcdef0123456789abcdef/dns_records/rec-a1 "
    ));
    assert!(reqs3[2].starts_with(
        "DELETE /client/v4/zones/0123456789abcdef0123456789abcdef/dns_records/rec-a2 "
    ));
    assert!(reqs3[3].starts_with(
        "DELETE /client/v4/zones/0123456789abcdef0123456789abcdef/dns_records/rec-aaaa1 "
    ));

    // 4. Cloudflare API error envelope fails with formatted code + message
    let (base4, h4) = spawn_mock_cf_server(vec![(
        "200 OK",
        r#"{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"result":null}"#,
    )]);
    let err4 = sync_subscription_dns_with_base(&sub, &srv_v4_only, &base4, false)
        .expect_err("CF API error must fail");
    h4.join().unwrap();
    assert!(
        err4.to_string().contains("9109: Invalid access token"),
        "{err4}"
    );
}

fn spawn_mock_warp_server(
    responses: Vec<(&'static str, &'static str)>,
) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock WARP server");
    let addr = listener.local_addr().expect("mock WARP local_addr");
    let handle = thread::spawn(move || {
        let mut seen = Vec::with_capacity(responses.len());
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().expect("accept WARP request");
            let mut buf = Vec::with_capacity(1024);
            let mut chunk = [0u8; 512];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 16384 {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            seen.push(String::from_utf8_lossy(&buf).into_owned());
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write WARP resp");
            stream.flush().expect("flush WARP resp");
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let _ = stream.read(&mut chunk);
        }
        seen
    });
    (format!("http://{addr}/v0a5641"), handle)
}

#[test]
fn warp_register_with_mock_api_and_wgcf_import_round_trip() {
    // 1. Registration POST + PATCH enable flow against local mock Cloudflare client API.
    // "DCg4" base64 decodes to [12, 40, 56].
    let (base, handle) = spawn_mock_warp_server(vec![
        (
            "200 OK",
            r#"{
                "id": "dev-1234",
                "token": "tok-secret-abc",
                "warp_enabled": false,
                "config": {
                    "client_id": "DCg4",
                    "peers": [{
                        "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                        "endpoint": {
                            "v4": "162.159.192.1:0",
                            "host": "engage.cloudflareclient.com:2408"
                        }
                    }],
                    "interface": {
                        "addresses": {
                            "v4": "172.16.0.2",
                            "v6": "2606:4700:110:8bd5::2"
                        }
                    }
                }
            }"#,
        ),
        (
            "200 OK",
            r#"{
                "id": "dev-1234",
                "warp_enabled": true
            }"#,
        ),
    ]);
    let warp = register_warp_with_base(&base, false, None, 1280).unwrap();
    let reqs = handle.join().unwrap();
    assert_eq!(reqs.len(), 2);
    assert!(reqs[0].starts_with("POST /v0a5641/reg "), "{}", reqs[0]);
    assert!(
        reqs[0].to_ascii_lowercase().contains("cf-client-version:"),
        "{}",
        reqs[0]
    );
    assert!(
        reqs[1].starts_with("PATCH /v0a5641/reg/dev-1234 "),
        "{}",
        reqs[1]
    );
    assert!(
        reqs[1]
            .to_ascii_lowercase()
            .contains("authorization: bearer tok-secret-abc"),
        "{}",
        reqs[1]
    );
    assert!(warp.enabled);
    assert_eq!(warp.endpoint, "162.159.192.1:2408");
    assert_eq!(warp.ipv4, Ipv4Addr::new(172, 16, 0, 2));
    assert_eq!(warp.ipv6, Some("2606:4700:110:8bd5::2".parse().unwrap()));
    assert_eq!(warp.reserved, [12, 40, 56]);
    assert_eq!(warp.mtu, 1280);
    assert!(warp.public_key().is_ok());

    // 2. Helper parsers and wgcf-profile.conf import.
    assert_eq!(decode_warp_client_id("DCg4").unwrap(), [12, 40, 56]);
    assert_eq!(parse_warp_reserved_csv("12, 40, 56").unwrap(), [12, 40, 56]);
    assert!(parse_warp_reserved_csv("1,2").is_err());
    assert!(parse_warp_reserved_csv("1,2,256").is_err());

    let wgcf_ini = format!(
        "[Interface]\n\
         PrivateKey = {}\n\
         Address = 172.16.0.2/32\n\
         Address = 2606:4700:110:8bd5::2/128\n\
         MTU = 1320\n\
         Reserved = 91, 136, 82\n\
         [Peer]\n\
         PublicKey = {}\n\
         Endpoint = engage.cloudflareclient.com:2408\n",
        warp.private_key.as_str(),
        ServerWarp::DEFAULT_PEER_PUBLIC_KEY
    );
    let imported = parse_wgcf_profile(&wgcf_ini, None, None, None, true).unwrap();
    assert_eq!(imported.ipv4, Ipv4Addr::new(172, 16, 0, 2));
    assert_eq!(
        imported.ipv6,
        Some("2606:4700:110:8bd5::2".parse().unwrap())
    );
    assert_eq!(imported.mtu, 1320);
    assert_eq!(imported.reserved, [91, 136, 82]);
    assert_eq!(imported.endpoint, "engage.cloudflareclient.com:2408");
}

#[test]
fn release_workflow_artifact_pins_match_rust_constants() {
    let release_yml = include_str!("../.github/workflows/release.yml");
    for (label, needle) in [
        ("XRAY_VERSION", XRAY_VERSION),
        ("XRAY_ZIP_SHA256", XRAY_ZIP_SHA256),
        ("XRAY_BIN_SHA256", XRAY_BIN_SHA256),
        ("XRAY_GEOIP_SHA256", XRAY_GEOIP_SHA256),
        ("XRAY_GEOSITE_SHA256", XRAY_GEOSITE_SHA256),
        ("AWG_VERSION", AWG_VERSION),
        ("AWG_COMMIT_SHA1", AWG_COMMIT_SHA1),
        ("AWG_PREBUILT_SHA256", AWG_PREBUILT_SHA256),
    ] {
        assert!(
            release_yml.contains(needle),
            ".github/workflows/release.yml is out of sync with artifacts::{label} ({needle})"
        );
    }
}
