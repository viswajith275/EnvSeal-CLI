use age::secrecy::ExposeSecret;
use assert_cmd::Command;
use predicates::prelude::*;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::{tempdir, TempDir};

struct FileTestHarness {
    _temp_dir: TempDir,
    pub local_dir: PathBuf,
    pub config_dir: PathBuf,
    pub identity_sec: String,
    pub recipient_pub: String,
}

impl FileTestHarness {
    fn new() -> Self {
        Self::with_recipient(None)
    }

    fn with_recipient(custom_recipient: Option<&str>) -> Self {
        let temp = tempdir().expect("Failed to create tempdir");
        let local_dir = temp.path().join("project");
        let config_dir = temp.path().join("config");
        fs::create_dir_all(&local_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();

        let id = age::x25519::Identity::generate();
        let recipient_pub = id.to_public().to_string();
        let identity_sec = id.to_string().expose_secret().to_string();

        let harness = Self {
            _temp_dir: temp,
            local_dir,
            config_dir,
            identity_sec,
            recipient_pub,
        };

        harness
            .cmd()
            .args(["init", "-l", "-r", &harness.recipient_pub])
            .assert()
            .success();

        if let Some(r) = custom_recipient {
            harness
                .cmd()
                .args(["recipient", "add", r])
                .assert()
                .success();
        }

        harness
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::cargo_bin("envseal").expect("Failed to locate envseal binary");
        cmd.current_dir(&self.local_dir);
        cmd.env_remove("ENVSEAL_TEST_PATH");
        cmd.env_remove("ENVSEAL_TOKEN");
        cmd.env_remove("ENVSEAL_IDENTITY_FILE");
        cmd.env_remove("ENVSEAL_SESSION_LOG");
        cmd.env_remove("VISUAL");
        cmd.env_remove("EDITOR");
        cmd.env("ENVSEAL_IDENTITY", &self.identity_sec);
        cmd.env("ENVSEAL_TEST_CONFIG_DIR", &self.config_dir);
        cmd.env("ENVSEAL_TEST_HOME", &self.config_dir);
        cmd.env("XDG_CONFIG_HOME", &self.config_dir);
        cmd.env("HOME", &self.config_dir);
        cmd.env("USERPROFILE", &self.config_dir);
        cmd.env("APPDATA", &self.config_dir);
        cmd
    }
}

#[test]
fn test_file_secret_set_and_get_out_roundtrip() {
    let harness = FileTestHarness::new();

    let cert_content =
        b"-----BEGIN CERTIFICATE-----\nMIIDXTCCAkWgAwIBAgIJAP\n-----END CERTIFICATE-----\n";
    let cert_path = harness.local_dir.join("tls.crt");
    fs::write(&cert_path, cert_content).unwrap();

    harness
        .cmd()
        .args([
            "set",
            "TLS_CERT",
            "--file",
            cert_path.to_str().unwrap(),
            "--env-var",
            "CUSTOM_CERT_PATH",
        ])
        .assert()
        .success();

    // Verify list shows the file secret mapping.
    harness
        .cmd()
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("TLS_CERT"));

    // Extract the file secret to a destination path.
    let extracted_path = harness.local_dir.join("extracted.crt");
    harness
        .cmd()
        .args(["get", "TLS_CERT", "-o"])
        .arg(&extracted_path)
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "Extracted file secret 'TLS_CERT' ($CUSTOM_CERT_PATH)",
        ));

    let extracted_bytes = fs::read(&extracted_path).unwrap();
    assert_eq!(extracted_bytes, cert_content);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&extracted_path, fs::Permissions::from_mode(0o644)).unwrap();
        harness
            .cmd()
            .args(["get", "TLS_CERT", "-o"])
            .arg(&extracted_path)
            .assert()
            .success();

        let perms = fs::metadata(&extracted_path).unwrap().permissions();
        assert_eq!(perms.mode() & 0o777, 0o600);
    }
}

#[test]
fn test_file_secret_default_env_var_when_omitted() {
    let harness = FileTestHarness::new();

    let secret_data = b"{\"database\": \"postgres://localhost/prod\"}";
    let secret_path = harness.local_dir.join("db.json");
    fs::write(&secret_path, secret_data).unwrap();

    // Omit --env-var; the env var should default to DB_CONFIG.
    harness
        .cmd()
        .args(["set", "DB_CONFIG", "--file", secret_path.to_str().unwrap()])
        .assert()
        .success();

    let extracted_path = harness.local_dir.join("extracted_db.json");
    harness
        .cmd()
        .args(["get", "DB_CONFIG", "-o", extracted_path.to_str().unwrap()])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "Extracted file secret 'DB_CONFIG' ($DB_CONFIG)",
        ));

    assert_eq!(fs::read(&extracted_path).unwrap(), secret_data);
}

#[test]
fn test_file_secret_piped_stdout() {
    let harness = FileTestHarness::new();

    let binary_data = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0x42];
    let binary_path = harness.local_dir.join("blob.bin");
    fs::write(&binary_path, &binary_data).unwrap();

    harness
        .cmd()
        .args(["set", "BLOB", "--file", binary_path.to_str().unwrap()])
        .assert()
        .success();

    // Piped stdout receives exact bytes.
    let output = harness.cmd().args(["get", "BLOB"]).assert().success();

    assert_eq!(output.get_output().stdout, binary_data);
}

#[test]
fn test_file_secret_run_injection_and_cleanup() {
    let harness = FileTestHarness::new();

    // Set a normal text secret.
    harness
        .cmd()
        .args(["set", "SERVICE_PORT"])
        .write_stdin("9000")
        .assert()
        .success();

    // Set a file secret.
    let token_data = b"ultra-secret-service-token-contents";
    let token_file = harness.local_dir.join("token.txt");
    fs::write(&token_file, token_data).unwrap();

    harness
        .cmd()
        .args([
            "set",
            "SVC_AUTH",
            "--file",
            token_file.to_str().unwrap(),
            "--env-var",
            "SVC_AUTH_FILE",
        ])
        .assert()
        .success();

    // Script verifying both text and file secrets at runtime.
    let script = r#"
        echo "PORT=$SERVICE_PORT"
        echo "TOKEN_PATH=$SVC_AUTH_FILE"
        if [ ! -f "$SVC_AUTH_FILE" ]; then
            echo "ERROR: file secret missing"
            exit 2
        fi
        cat "$SVC_AUTH_FILE"
    "#;

    let output = harness
        .cmd()
        .args(["run", "--", "sh", "-c", script])
        .assert()
        .success()
        .stdout(predicate::str::contains("PORT=9000"))
        .stdout(predicate::str::contains(
            "ultra-secret-service-token-contents",
        ));

    // Verify the temp file path printed by the script was deleted after run.
    let stdout_str = String::from_utf8_lossy(&output.get_output().stdout);
    for line in stdout_str.lines() {
        if let Some(path_str) = line.strip_prefix("TOKEN_PATH=") {
            let temp_path = Path::new(path_str.trim());
            assert!(
                !temp_path.exists(),
                "Temporary secret file should be removed after process exit: {}",
                path_str
            );
        }
    }
}

#[test]
fn test_file_secret_export_skips_with_warning() {
    let harness = FileTestHarness::new();

    harness
        .cmd()
        .args(["set", "NORMAL_VAR"])
        .write_stdin("hello_world")
        .assert()
        .success();

    let cert_path = harness.local_dir.join("ca.crt");
    fs::write(&cert_path, b"CA_CERT_BYTES").unwrap();
    harness
        .cmd()
        .args([
            "set",
            "CA_FILE",
            "--file",
            cert_path.to_str().unwrap(),
            "--env-var",
            "CA_BUNDLE",
        ])
        .assert()
        .success();

    let export_dest = harness.local_dir.join("exported.env");
    harness
        .cmd()
        .args(["export", "-o", export_dest.to_str().unwrap()])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "Warning: Skipping file secret 'CA_FILE' ($CA_BUNDLE)",
        ))
        .stderr(predicate::str::contains(
            "Successfully exported 1 variable(s)",
        ));

    let content = fs::read_to_string(&export_dest).unwrap();
    assert!(content.contains("NORMAL_VAR=hello_world"));
    assert!(!content.contains("CA_FILE"));
    assert!(!content.contains("CA_BUNDLE"));
}

#[test]
fn test_file_secret_load_skips_file_secret() {
    let harness = FileTestHarness::new();

    harness
        .cmd()
        .args(["set", "APP_ENV"])
        .write_stdin("production")
        .assert()
        .success();

    let key_path = harness.local_dir.join("id_rsa");
    fs::write(&key_path, b"PRIVATE_KEY_DATA").unwrap();
    harness
        .cmd()
        .args([
            "set",
            "SSH_KEY",
            "--file",
            key_path.to_str().unwrap(),
            "--env-var",
            "SSH_KEY_PATH",
        ])
        .assert()
        .success();

    // Default load exports text variables but skips file secrets.
    let load_all = harness
        .cmd()
        .arg("load")
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "Warning: Skipping file secret 'SSH_KEY' ($SSH_KEY_PATH)",
        ));
    let load_all_stdout = String::from_utf8_lossy(&load_all.get_output().stdout);
    assert!(load_all_stdout.contains("APP_ENV"));
    assert!(!load_all_stdout.contains("SSH_KEY"));

    // Loading by file secret name warns on stderr.
    harness
        .cmd()
        .args(["load", "SSH_KEY"])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "Warning: Skipping file secret 'SSH_KEY' ($SSH_KEY_PATH)",
        ));
}

#[cfg(unix)]
#[test]
fn test_set_file_rejects_non_regular_input() {
    let harness = FileTestHarness::new();
    harness
        .cmd()
        .args(["set", "DEVICE_SECRET", "--file", "/dev/null"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not a regular file"));
}

#[test]
fn test_file_secret_validation_rules() {
    let harness = FileTestHarness::new();

    let dummy_path = harness.local_dir.join("dummy.txt");
    fs::write(&dummy_path, b"dummy").unwrap();

    // 1. Reject key names with invalid file-identifier characters.
    harness
        .cmd()
        .args([
            "set",
            "bad/key",
            "--file",
            dummy_path.to_str().unwrap(),
            "--env-var",
            "VALID_ENV",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Invalid file identifier: 'bad/key'",
        ));

    // 1b. Accept dots and hyphens with a valid --env-var.
    harness
        .cmd()
        .args([
            "set",
            "ca.cert-2026.pem",
            "--file",
            dummy_path.to_str().unwrap(),
            "--env-var",
            "CA_CERT_PATH",
        ])
        .assert()
        .success();

    // 2. Reject invalid environment variable names.
    harness
        .cmd()
        .args([
            "set",
            "VALID_KEY",
            "--file",
            dummy_path.to_str().unwrap(),
            "--env-var",
            "123_INVALID",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Invalid environment variable name",
        ));

    // 3. Reject oversized files.
    let large_file_path = harness.local_dir.join("large.dat");
    let mut f = File::create(&large_file_path).unwrap();
    let chunk = vec![0u8; 1024 * 1024]; // 1 MB
    for _ in 0..11 {
        f.write_all(&chunk).unwrap(); // Write 11 MB total to exceed the 10 MB limit.
    }
    drop(f);

    harness
        .cmd()
        .args([
            "set",
            "OVERSIZED",
            "--file",
            large_file_path.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "File exceeds the maximum supported size of 10 MB",
        ));
}

#[test]
fn test_file_secret_type_collision_guards() {
    let harness = FileTestHarness::new();

    let dummy_path = harness.local_dir.join("item.txt");
    fs::write(&dummy_path, b"sample text").unwrap();

    // 1. Set a text secret.
    harness
        .cmd()
        .args(["set", "CONFIG_ITEM"])
        .write_stdin("string_value")
        .assert()
        .success();

    // 2. Reject a file secret with the same key name.
    harness
        .cmd()
        .args(["set", "CONFIG_ITEM", "--file", dummy_path.to_str().unwrap()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("currently a text secret"));

    // 3. Remove the text secret and set a file secret.
    harness
        .cmd()
        .args(["remove", "CONFIG_ITEM", "--force"])
        .assert()
        .success();

    harness
        .cmd()
        .args(["set", "CONFIG_ITEM", "--file", dummy_path.to_str().unwrap()])
        .assert()
        .success();

    // 4. Reject a text secret with the same key name.
    harness
        .cmd()
        .args(["set", "CONFIG_ITEM"])
        .write_stdin("new_string_value")
        .assert()
        .failure()
        .stderr(predicate::str::contains("currently a file secret"));
}

#[test]
fn test_file_secret_token_granular_access() {
    let harness = FileTestHarness::new();

    let cert_data = b"SECRET CERTIFICATE PAYLOAD 12345";
    let cert_path = harness.local_dir.join("cert.bin");
    fs::write(&cert_path, cert_data).unwrap();

    harness
        .cmd()
        .args([
            "set",
            "CERT",
            "--file",
            cert_path.to_str().unwrap(),
            "--env-var",
            "CERT_FILE",
        ])
        .assert()
        .success();

    harness
        .cmd()
        .args(["set", "SECRET_KEY"])
        .write_stdin("secret_key_val")
        .assert()
        .success();

    // Create a token scoped only to CERT.
    let token_file = harness.local_dir.join("cert.token");
    harness
        .cmd()
        .args(["token", "-o", token_file.to_str().unwrap(), "CERT"])
        .assert()
        .success();

    // Extract the file secret with the token.
    let token_extracted = harness.local_dir.join("token_extracted.bin");
    harness
        .cmd()
        .args([
            "get",
            "CERT",
            "--token",
            token_file.to_str().unwrap(),
            "-o",
            token_extracted.to_str().unwrap(),
        ])
        .assert()
        .success();

    assert_eq!(fs::read(&token_extracted).unwrap(), cert_data);

    // Reject access to SECRET_KEY without token permission.
    harness
        .cmd()
        .args(["get", "SECRET_KEY", "--token", token_file.to_str().unwrap()])
        .assert()
        .failure();
}

#[test]
fn test_file_secret_zstd_compression_roundtrip() {
    let harness = FileTestHarness::new();

    // Use 50 KB of repeating data for a compressible payload.
    let compressible = "REPEAT_CHUNK_0123456789_".repeat(2000).into_bytes();
    let comp_path = harness.local_dir.join("compressible.txt");
    fs::write(&comp_path, &compressible).unwrap();

    harness
        .cmd()
        .args([
            "set",
            "COMPRESSED_FILE",
            "--file",
            comp_path.to_str().unwrap(),
        ])
        .assert()
        .success();

    let extracted_comp = harness.local_dir.join("extracted_comp.txt");
    harness
        .cmd()
        .args([
            "get",
            "COMPRESSED_FILE",
            "-o",
            extracted_comp.to_str().unwrap(),
        ])
        .assert()
        .success();

    assert_eq!(fs::read(&extracted_comp).unwrap(), compressible);

    // Use pseudo-random bytes for an incompressible payload.
    let mut incompressible = vec![0u8; 4096];
    for (i, b) in incompressible.iter_mut().enumerate() {
        *b = ((i * 104729 + 17) % 256) as u8;
    }
    let incomp_path = harness.local_dir.join("incompressible.bin");
    fs::write(&incomp_path, &incompressible).unwrap();

    harness
        .cmd()
        .args([
            "set",
            "INCOMPRESSED_FILE",
            "--file",
            incomp_path.to_str().unwrap(),
        ])
        .assert()
        .success();

    let extracted_incomp = harness.local_dir.join("extracted_incomp.bin");
    harness
        .cmd()
        .args([
            "get",
            "INCOMPRESSED_FILE",
            "-o",
            extracted_incomp.to_str().unwrap(),
        ])
        .assert()
        .success();

    assert_eq!(fs::read(&extracted_incomp).unwrap(), incompressible);

    // A raw payload (including a zstd archive) must round-trip byte-for-byte
    // even when it starts with the zstd magic header.
    let nested_archive = zstd::encode_all(b"nested archive payload".as_slice(), 3).unwrap();
    assert!(nested_archive.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]));
    let archive_path = harness.local_dir.join("archive.zst");
    fs::write(&archive_path, &nested_archive).unwrap();

    harness
        .cmd()
        .args([
            "set",
            "ARCHIVE_FILE",
            "--file",
            archive_path.to_str().unwrap(),
        ])
        .assert()
        .success();

    let extracted_archive = harness.local_dir.join("extracted_archive.zst");
    harness
        .cmd()
        .args([
            "get",
            "ARCHIVE_FILE",
            "-o",
            extracted_archive.to_str().unwrap(),
        ])
        .assert()
        .success();

    assert_eq!(fs::read(&extracted_archive).unwrap(), nested_archive);
}

#[test]
fn test_tag_inheritance_decrypt_success() {
    // Verify base secrets resolve under a scoped tag such as --tag staging.
    let harness = FileTestHarness::new();

    // 1. Set a base variable.
    harness
        .cmd()
        .args(["set", "INHERITED_BASE_SECRET"])
        .write_stdin("base_value_123")
        .assert()
        .success();

    // 2. Set a staging-only variable.
    harness
        .cmd()
        .args(["set", "--tag", "staging", "STAGING_ONLY_SECRET"])
        .write_stdin("staging_value_456")
        .assert()
        .success();

    // 3. Read the inherited base secret through the staging tag.
    harness
        .cmd()
        .args(["get", "--tag", "staging", "INHERITED_BASE_SECRET"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "INHERITED_BASE_SECRET: base_value_123",
        ));
}

#[test]
fn test_file_secret_edit_collision_prevention() {
    let harness = FileTestHarness::new();

    let cert_data = b"MOCK_CERT";
    let cert_file = harness.local_dir.join("cert.pem");
    fs::write(&cert_file, cert_data).unwrap();

    harness
        .cmd()
        .args([
            "set",
            "CERT_KEY",
            "--file",
            cert_file.to_str().unwrap(),
            "--env-var",
            "CERT_PATH",
        ])
        .assert()
        .success();

    // 1. Reject a text key that collides with a file secret id.
    let editor1 = harness.local_dir.join(if cfg!(windows) {
        "editor1.cmd"
    } else {
        "editor1.sh"
    });
    #[cfg(unix)]
    fs::write(
        &editor1,
        "#!/bin/sh\necho \"CERT_KEY=colliding_text\" >> \"$1\"\n",
    )
    .unwrap();
    #[cfg(windows)]
    fs::write(
        &editor1,
        "@echo off\r\necho CERT_KEY=colliding_text>> \"%~1\"\r\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&editor1, fs::Permissions::from_mode(0o755));
    }
    let editor1_command = if cfg!(windows) {
        format!("cmd.exe /c \"{}\"", editor1.display())
    } else {
        editor1.to_string_lossy().into_owned()
    };

    harness
        .cmd()
        .env("EDITOR", editor1_command)
        .arg("edit")
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "matches an existing file secret identifier",
        ));

    // 2. Reject a text key that collides with the file env var.
    let editor2 = harness.local_dir.join(if cfg!(windows) {
        "editor2.cmd"
    } else {
        "editor2.sh"
    });
    #[cfg(unix)]
    fs::write(
        &editor2,
        "#!/bin/sh\necho \"CERT_PATH=colliding_text\" >> \"$1\"\n",
    )
    .unwrap();
    #[cfg(windows)]
    fs::write(
        &editor2,
        "@echo off\r\necho CERT_PATH=colliding_text>> \"%~1\"\r\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&editor2, fs::Permissions::from_mode(0o755));
    }
    let editor2_command = if cfg!(windows) {
        format!("cmd.exe /c \"{}\"", editor2.display())
    } else {
        editor2.to_string_lossy().into_owned()
    };

    harness
        .cmd()
        .env("EDITOR", editor2_command)
        .arg("edit")
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "is already the target env variable ($CERT_PATH) for file secret 'CERT_KEY'",
        ));
}

#[test]
fn test_file_secret_merge_3way() {
    let harness = FileTestHarness::new();

    // Place the identity in the default locations so cmd_merge can find it.
    let ssh_dir = harness.config_dir.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    fs::write(
        ssh_dir.join("id_ed25519"),
        format!("{}\n", harness.identity_sec),
    )
    .unwrap();

    let app_support = harness
        .config_dir
        .join("Library/Application Support/dev.envseal.envseal");
    fs::create_dir_all(&app_support).unwrap();
    fs::write(
        app_support.join("identity.txt"),
        format!("{}\n", harness.identity_sec),
    )
    .unwrap();

    let base_path = harness.local_dir.join("base.envseal");
    let ours_path = harness.local_dir.join("ours.envseal");
    let theirs_path = harness.local_dir.join("theirs.envseal");

    // Create the common base vault.
    harness
        .cmd()
        .args(["set", "BASE_TEXT"])
        .write_stdin("initial_base")
        .assert()
        .success();

    let base_bytes = fs::read(harness.local_dir.join(".envseal")).unwrap();
    fs::write(&base_path, &base_bytes).unwrap();

    // Ours adds a text variable.
    harness
        .cmd()
        .args(["set", "OURS_VAR"])
        .write_stdin("ours_val")
        .assert()
        .success();
    let ours_bytes = fs::read(harness.local_dir.join(".envseal")).unwrap();
    fs::write(&ours_path, &ours_bytes).unwrap();

    // Reset to base and add a file secret on theirs.
    fs::write(harness.local_dir.join(".envseal"), &base_bytes).unwrap();
    let file_to_merge = harness.local_dir.join("theirs_cert.pem");
    fs::write(&file_to_merge, b"THEIRS_CERT_CONTENT").unwrap();
    harness
        .cmd()
        .args([
            "set",
            "THEIRS_FILE",
            "--file",
            file_to_merge.to_str().unwrap(),
            "--env-var",
            "THEIRS_CERT_PATH",
        ])
        .assert()
        .success();
    let theirs_bytes = fs::read(harness.local_dir.join(".envseal")).unwrap();
    fs::write(&theirs_path, &theirs_bytes).unwrap();

    // Merge theirs into ours.
    harness
        .cmd()
        .args([
            "merge",
            "--base",
            base_path.to_str().unwrap(),
            "--ours",
            ours_path.to_str().unwrap(),
            "--theirs",
            theirs_path.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "Successfully merged and resealed vault",
        ));

    // Verify ours contains both the text and file entries.
    fs::copy(&ours_path, harness.local_dir.join(".envseal")).unwrap();

    harness
        .cmd()
        .args(["get", "OURS_VAR"])
        .assert()
        .success()
        .stdout(predicate::str::contains("OURS_VAR: ours_val"));

    let extracted_theirs = harness.local_dir.join("extracted_theirs.pem");
    harness
        .cmd()
        .args([
            "get",
            "THEIRS_FILE",
            "-o",
            extracted_theirs.to_str().unwrap(),
        ])
        .assert()
        .success();

    assert_eq!(fs::read(&extracted_theirs).unwrap(), b"THEIRS_CERT_CONTENT");
}

#[test]
fn test_file_secret_preserves_extension_and_executable_permissions() {
    let harness = FileTestHarness::new();

    // 1. Store a JSON credential file.
    let json_file = harness.local_dir.join("credentials.json");
    fs::write(&json_file, b"{\"client_id\": \"test-id\"}").unwrap();
    harness
        .cmd()
        .args([
            "set",
            "GCP_CREDS",
            "--file",
            json_file.to_str().unwrap(),
            "--env-var",
            "GOOGLE_APPLICATION_CREDENTIALS",
        ])
        .assert()
        .success();

    // 2. Store an executable helper script.
    let script_file = harness.local_dir.join("helper.sh");
    fs::write(&script_file, b"#!/bin/sh\necho helper-output\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_file, fs::Permissions::from_mode(0o755)).unwrap();
    }
    harness
        .cmd()
        .args([
            "set",
            "HELPER_SCRIPT",
            "--file",
            script_file.to_str().unwrap(),
            "--env-var",
            "AUTH_HELPER",
        ])
        .assert()
        .success();

    // 3. Verify injected paths preserve extensions.
    let runner_script = r#"
        echo "GCP_PATH=$GOOGLE_APPLICATION_CREDENTIALS"
        echo "HELPER_PATH=$AUTH_HELPER"
        "$AUTH_HELPER"
    "#;

    let run_output = harness
        .cmd()
        .args(["run", "--", "sh", "-c", runner_script])
        .assert()
        .success()
        .stdout(predicate::str::contains("helper-output"));

    let stdout = String::from_utf8_lossy(&run_output.get_output().stdout);
    for line in stdout.lines() {
        if let Some(p) = line.strip_prefix("GCP_PATH=") {
            assert!(
                p.ends_with(".json"),
                "Expected .json extension on injected GCP path, got: {p}"
            );
        }
        if let Some(p) = line.strip_prefix("HELPER_PATH=") {
            assert!(
                p.ends_with(".sh"),
                "Expected .sh extension on injected helper path, got: {p}"
            );
        }
    }

    // 4. Verify get -o preserves executable permissions.
    let extracted_script = harness.local_dir.join("extracted_helper.sh");
    harness
        .cmd()
        .args([
            "get",
            "HELPER_SCRIPT",
            "-o",
            extracted_script.to_str().unwrap(),
        ])
        .assert()
        .success();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&extracted_script)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o700,
            "Expected executable permission 0700 on extracted script"
        );
    }
}

#[cfg(unix)]
fn raw_envseal_cmd(
    harness: &FileTestHarness,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_envseal"));
    cmd.current_dir(&harness.local_dir)
        .env_remove("ENVSEAL_TEST_PATH")
        .env_remove("ENVSEAL_TOKEN")
        .env_remove("ENVSEAL_IDENTITY_FILE")
        .env_remove("ENVSEAL_SESSION_LOG")
        .env_remove("VISUAL")
        .env_remove("EDITOR")
        .env("ENVSEAL_IDENTITY", &harness.identity_sec)
        .env("ENVSEAL_TEST_CONFIG_DIR", &harness.config_dir)
        .env("ENVSEAL_TEST_HOME", &harness.config_dir)
        .env("XDG_CONFIG_HOME", &harness.config_dir)
        .env("HOME", &harness.config_dir)
        .env("USERPROFILE", &harness.config_dir)
        .env("APPDATA", &harness.config_dir)
        .envs(extra_env.iter().copied())
        .args(args);
    cmd
}

#[cfg(unix)]
fn spawn_envseal_raw(
    harness: &FileTestHarness,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> std::process::Child {
    let mut cmd = raw_envseal_cmd(harness, args, extra_env);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd.spawn().expect("failed to spawn envseal")
}

#[cfg(unix)]
fn write_test_script(path: &Path, contents: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
fn set_test_file_secret(harness: &FileTestHarness, key: &str, env_var: &str, contents: &[u8]) {
    let secret_file = harness.local_dir.join(format!("{key}.secret"));
    fs::write(&secret_file, contents).unwrap();
    harness
        .cmd()
        .args([
            "set",
            key,
            "--file",
            secret_file.to_str().unwrap(),
            "--env-var",
            env_var,
        ])
        .assert()
        .success();
}

#[cfg(unix)]
fn wait_for_pid_gone(pid: libc::pid_t, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if unsafe { libc::kill(pid, 0) } != 0 {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    false
}

#[cfg(unix)]
fn wait_for_path(path: &Path, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if fs::metadata(path).is_ok_and(|meta| meta.len() > 0) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    false
}

#[cfg(unix)]
fn wait_child_timeout(
    child: &mut std::process::Child,
    timeout: std::time::Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(unix)]
#[test]
fn test_run_and_edit_remove_temp_files_after_signals() {
    use std::time::Duration;

    let harness = FileTestHarness::new();
    set_test_file_secret(&harness, "CERT", "CERT_PATH", b"secret-certificate-bytes");

    let run_script = harness.local_dir.join("hold_run.sh");
    write_test_script(
        &run_script,
        "#!/bin/sh\nprintf '%s' \"$CERT_PATH\" > \"$1\"\nexec sleep 30\n",
    );

    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
        let marker = harness.local_dir.join(format!("run_marker_{signal}.txt"));
        let mut child = spawn_envseal_raw(
            &harness,
            &[
                "run",
                "--",
                run_script.to_str().unwrap(),
                marker.to_str().unwrap(),
            ],
            &[],
        );
        assert!(
            wait_for_path(&marker, Duration::from_secs(5)),
            "run child did not start for signal {signal}"
        );
        let temp_path = fs::read_to_string(&marker).unwrap();
        assert!(
            Path::new(&temp_path).exists(),
            "decrypted temp file should exist while child is running"
        );
        unsafe {
            assert_eq!(libc::kill(child.id() as libc::pid_t, signal), 0);
        }
        let status = wait_child_timeout(&mut child, Duration::from_secs(5))
            .expect("envseal run did not exit after signal");
        assert!(!status.success());
        assert!(
            !Path::new(&temp_path).exists(),
            "decrypted temp file leaked after signal {signal}: {temp_path}"
        );
    }

    let edit_marker = harness.local_dir.join("edit_marker.txt");
    let wrapper = harness.local_dir.join("edit_editor_wrapper.sh");
    write_test_script(
        &wrapper,
        &format!(
            "#!/bin/sh\nprintf '%s' \"$1\" > '{}'\nexec sleep 30\n",
            edit_marker.display()
        ),
    );

    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
        let _ = fs::remove_file(&edit_marker);
        let mut child = spawn_envseal_raw(
            &harness,
            &["edit"],
            &[("EDITOR", wrapper.to_str().unwrap())],
        );
        assert!(
            wait_for_path(&edit_marker, Duration::from_secs(5)),
            "edit child did not start for signal {signal}"
        );
        let temp_path = fs::read_to_string(&edit_marker).unwrap();
        assert!(
            Path::new(&temp_path).exists(),
            "edit temp file should exist while editor is running"
        );
        unsafe {
            assert_eq!(libc::kill(child.id() as libc::pid_t, signal), 0);
        }
        let status = wait_child_timeout(&mut child, Duration::from_secs(5))
            .expect("envseal edit did not exit after signal");
        assert!(!status.success());
        assert!(
            !Path::new(&temp_path).exists(),
            "edit temp file leaked after signal {signal}: {temp_path}"
        );
    }
}

#[test]
fn test_get_out_rejects_text_secret_directory_and_symlink() {
    let harness = FileTestHarness::new();

    harness
        .cmd()
        .args(["set", "PLAIN_TEXT"])
        .write_stdin("text-value")
        .assert()
        .success();

    let text_out = harness.local_dir.join("plain.out");
    harness
        .cmd()
        .args(["get", "PLAIN_TEXT", "-o"])
        .arg(&text_out)
        .assert()
        .failure()
        .stderr(predicate::str::contains("only supported for file secrets"));
    assert!(!text_out.exists());

    let cert_path = harness.local_dir.join("tls.crt");
    fs::write(&cert_path, b"cert-bytes").unwrap();
    harness
        .cmd()
        .args(["set", "TLS_CERT", "--file", cert_path.to_str().unwrap()])
        .assert()
        .success();

    let out_dir = harness.local_dir.join("outdir");
    fs::create_dir(&out_dir).unwrap();
    harness
        .cmd()
        .args(["get", "TLS_CERT", "-o"])
        .arg(&out_dir)
        .assert()
        .failure()
        .stderr(predicate::str::contains("is a directory"));

    #[cfg(unix)]
    {
        let target = harness.local_dir.join("target.txt");
        fs::write(&target, b"original").unwrap();
        let link = harness.local_dir.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        harness
            .cmd()
            .args(["get", "TLS_CERT", "-o"])
            .arg(&link)
            .assert()
            .failure()
            .stderr(predicate::str::contains("symlink"));
        assert_eq!(fs::read(&target).unwrap(), b"original");
    }
}

#[test]
fn test_import_rejects_malformed_line_without_changes() {
    let harness = FileTestHarness::new();
    let import_path = harness.local_dir.join("bad.env");
    fs::write(&import_path, "GOOD_KEY=good_value\nNOT_A_PAIR\n").unwrap();

    harness
        .cmd()
        .args(["import", import_path.to_str().unwrap()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Malformed line 2"));

    harness.cmd().args(["get", "GOOD_KEY"]).assert().failure();
}

#[cfg(unix)]
#[test]
fn test_run_signals_kill_background_descendants() {
    use std::time::Duration;

    let harness = FileTestHarness::new();
    harness
        .cmd()
        .args(["set", "DUMMY"])
        .write_stdin("value")
        .assert()
        .success();

    let script = harness.local_dir.join("background.sh");
    write_test_script(
        &script,
        "#!/bin/sh\nsleep 30 &\nprintf '%s' \"$!\" > \"$1\"\nwait\n",
    );

    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
        let marker = harness.local_dir.join(format!("background_{signal}.pid"));
        let mut child = spawn_envseal_raw(
            &harness,
            &[
                "run",
                "--",
                script.to_str().unwrap(),
                marker.to_str().unwrap(),
            ],
            &[],
        );
        assert!(
            wait_for_path(&marker, Duration::from_secs(5)),
            "background child did not start for signal {signal}"
        );
        let grandchild_pid: libc::pid_t =
            fs::read_to_string(&marker).unwrap().trim().parse().unwrap();

        unsafe {
            assert_eq!(libc::kill(child.id() as libc::pid_t, signal), 0);
        }
        let status = wait_child_timeout(&mut child, Duration::from_secs(6))
            .expect("envseal run did not exit after signal");
        assert!(!status.success(), "run succeeded after signal {signal}");
        assert!(
            wait_for_pid_gone(grandchild_pid, Duration::from_secs(2)),
            "background descendant survived signal {signal}"
        );
    }
}

#[cfg(unix)]
#[test]
fn test_run_waits_for_background_descendants_before_cleanup() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let harness = FileTestHarness::new();
    let secret_file = harness.local_dir.join("cert.pem");
    fs::write(&secret_file, b"secret-certificate-bytes").unwrap();
    harness
        .cmd()
        .args([
            "set",
            "CERT",
            "--file",
            secret_file.to_str().unwrap(),
            "--env-var",
            "CERT_PATH",
        ])
        .assert()
        .success();

    let script = harness.local_dir.join("linger.sh");
    fs::write(
        &script,
        "#!/bin/sh\nprintf '%s' \"$CERT_PATH\" > \"$1\"\nsleep 1 &\nprintf '%s' \"$!\" > \"$2\"\nexit 7\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let path_marker = harness.local_dir.join("temp_path.txt");
    let pid_marker = harness.local_dir.join("descendant_pid.txt");

    let mut child = spawn_envseal_raw(
        &harness,
        &[
            "run",
            "--",
            script.to_str().unwrap(),
            path_marker.to_str().unwrap(),
            pid_marker.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        wait_for_path(&path_marker, Duration::from_secs(5))
            && wait_for_path(&pid_marker, Duration::from_secs(5)),
        "run script did not start"
    );
    let temp_path = fs::read_to_string(&path_marker).unwrap();
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        child.try_wait().unwrap().is_none(),
        "envseal exited before its background descendant"
    );
    assert!(
        Path::new(&temp_path).exists(),
        "secret temp file disappeared while its descendant was running"
    );

    let status = wait_child_timeout(&mut child, Duration::from_secs(5))
        .expect("envseal did not exit after descendant finished");
    assert_eq!(status.code(), Some(7));
    assert!(
        !Path::new(&temp_path).exists(),
        "secret temp file survived session cleanup: {temp_path}"
    );
}

#[cfg(unix)]
#[test]
fn test_run_signal_after_primary_exit_kills_descendants() {
    use std::time::Duration;

    let harness = FileTestHarness::new();
    set_test_file_secret(&harness, "CERT", "CERT_PATH", b"secret-certificate-bytes");

    let script = harness.local_dir.join("background_after_exit.sh");
    write_test_script(
        &script,
        "#!/bin/sh\nprintf '%s' \"$CERT_PATH\" > \"$1\"\nsleep 30 &\nprintf '%s' \"$!\" > \"$2\"\nexit 0\n",
    );

    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
        let path_marker = harness.local_dir.join(format!("temp_path_{signal}.txt"));
        let pid_marker = harness
            .local_dir
            .join(format!("descendant_pid_{signal}.txt"));
        let mut child = spawn_envseal_raw(
            &harness,
            &[
                "run",
                "--",
                script.to_str().unwrap(),
                path_marker.to_str().unwrap(),
                pid_marker.to_str().unwrap(),
            ],
            &[],
        );
        assert!(
            wait_for_path(&path_marker, Duration::from_secs(5))
                && wait_for_path(&pid_marker, Duration::from_secs(5)),
            "run script did not start for signal {signal}"
        );
        let temp_path = fs::read_to_string(&path_marker).unwrap();
        let descendant_pid: libc::pid_t = fs::read_to_string(&pid_marker)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            child.try_wait().unwrap().is_none(),
            "envseal exited before descendants were handled for signal {signal}"
        );
        unsafe {
            assert_eq!(libc::kill(child.id() as libc::pid_t, signal), 0);
        }
        wait_child_timeout(&mut child, Duration::from_secs(6))
            .expect("envseal did not exit after signal");
        assert!(
            !Path::new(&temp_path).exists(),
            "secret temp file survived signal {signal} cleanup: {temp_path}"
        );
        assert!(
            wait_for_pid_gone(descendant_pid, Duration::from_secs(2)),
            "background descendant survived signal {signal} cleanup"
        );
    }
}

#[cfg(unix)]
#[test]
fn test_run_waits_for_nested_descendant_after_primary_exit() {
    use std::time::Duration;

    let harness = FileTestHarness::new();
    set_test_file_secret(
        &harness,
        "NESTED_CERT",
        "NESTED_CERT_PATH",
        b"nested-secret",
    );

    let script = harness.local_dir.join("nested_linger.sh");
    write_test_script(
        &script,
        "#!/bin/sh\nprintf '%s' \"$NESTED_CERT_PATH\" > \"$1\"\nsh -c 'sleep 1 & printf \"%s\" \"$!\" > \"$1\"' sh \"$2\" &\nwait\nexit 11\n",
    );
    let path_marker = harness.local_dir.join("nested_temp_path.txt");
    let pid_marker = harness.local_dir.join("nested_descendant_pid.txt");

    let mut child = spawn_envseal_raw(
        &harness,
        &[
            "run",
            "--",
            script.to_str().unwrap(),
            path_marker.to_str().unwrap(),
            pid_marker.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        wait_for_path(&path_marker, Duration::from_secs(5))
            && wait_for_path(&pid_marker, Duration::from_secs(5)),
        "nested run script did not start"
    );
    let temp_path = fs::read_to_string(&path_marker).unwrap();
    let descendant_pid: libc::pid_t = fs::read_to_string(&pid_marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_none(),
        "envseal exited before its nested descendant"
    );
    assert!(
        Path::new(&temp_path).exists(),
        "secret temp file disappeared while nested descendant was running"
    );

    let status = wait_child_timeout(&mut child, Duration::from_secs(5))
        .expect("envseal did not exit after nested descendant finished");
    assert_eq!(status.code(), Some(11));
    assert!(
        !Path::new(&temp_path).exists(),
        "secret temp file survived nested session cleanup: {temp_path}"
    );
    assert!(
        wait_for_pid_gone(descendant_pid, Duration::from_secs(2)),
        "nested descendant survived session cleanup"
    );
}

#[cfg(unix)]
#[test]
fn test_run_waits_for_descendant_spawned_after_primary_exit() {
    use std::time::Duration;

    let harness = FileTestHarness::new();
    set_test_file_secret(&harness, "LATE_CERT", "LATE_CERT_PATH", b"late-secret");

    let script = harness.local_dir.join("late_descendant.sh");
    write_test_script(
        &script,
        "#!/bin/sh\nprintf '%s' \"$LATE_CERT_PATH\" > \"$1\"\n(sleep 0.3; sleep 2 & printf '%s' \"$!\" > \"$2\") &\nexit 13\n",
    );
    let path_marker = harness.local_dir.join("late_temp_path.txt");
    let pid_marker = harness.local_dir.join("late_descendant_pid.txt");

    let mut child = spawn_envseal_raw(
        &harness,
        &[
            "run",
            "--",
            script.to_str().unwrap(),
            path_marker.to_str().unwrap(),
            pid_marker.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        wait_for_path(&path_marker, Duration::from_secs(5))
            && wait_for_path(&pid_marker, Duration::from_secs(5)),
        "late descendant script did not start"
    );
    let temp_path = fs::read_to_string(&path_marker).unwrap();
    let descendant_pid: libc::pid_t = fs::read_to_string(&pid_marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_none(),
        "envseal exited before a descendant spawned after the primary exited"
    );
    assert!(
        Path::new(&temp_path).exists(),
        "secret temp file disappeared while late descendant was running"
    );

    let status = wait_child_timeout(&mut child, Duration::from_secs(5))
        .expect("envseal did not exit after late descendant finished");
    assert_eq!(status.code(), Some(13));
    assert!(
        !Path::new(&temp_path).exists(),
        "secret temp file survived late descendant cleanup: {temp_path}"
    );
    assert!(
        wait_for_pid_gone(descendant_pid, Duration::from_secs(2)),
        "late descendant survived session cleanup"
    );
}

#[cfg(unix)]
#[test]
fn test_run_waits_for_multiple_descendants_after_primary_exit() {
    use std::time::Duration;

    let harness = FileTestHarness::new();
    set_test_file_secret(&harness, "MULTI_CERT", "MULTI_CERT_PATH", b"multi-secret");

    let script = harness.local_dir.join("multi_descendants.sh");
    write_test_script(
        &script,
        "#!/bin/sh\nprintf '%s' \"$MULTI_CERT_PATH\" > \"$1\"\nsleep 0.2 &\nprintf '%s' \"$!\" > \"$2\"\nsleep 1 &\nprintf '%s' \"$!\" > \"$3\"\nexit 5\n",
    );
    let path_marker = harness.local_dir.join("multi_temp_path.txt");
    let fast_pid_marker = harness.local_dir.join("multi_fast_pid.txt");
    let slow_pid_marker = harness.local_dir.join("multi_slow_pid.txt");

    let mut child = spawn_envseal_raw(
        &harness,
        &[
            "run",
            "--",
            script.to_str().unwrap(),
            path_marker.to_str().unwrap(),
            fast_pid_marker.to_str().unwrap(),
            slow_pid_marker.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        wait_for_path(&path_marker, Duration::from_secs(5))
            && wait_for_path(&fast_pid_marker, Duration::from_secs(5))
            && wait_for_path(&slow_pid_marker, Duration::from_secs(5)),
        "multi descendant script did not start"
    );
    let temp_path = fs::read_to_string(&path_marker).unwrap();
    let fast_pid: libc::pid_t = fs::read_to_string(&fast_pid_marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let slow_pid: libc::pid_t = fs::read_to_string(&slow_pid_marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    std::thread::sleep(Duration::from_millis(400));
    assert!(
        child.try_wait().unwrap().is_none(),
        "envseal exited before the slow descendant finished"
    );
    assert!(
        Path::new(&temp_path).exists(),
        "secret temp file disappeared while the slow descendant was running"
    );
    assert!(
        wait_for_pid_gone(fast_pid, Duration::from_secs(2)),
        "fast descendant survived"
    );

    let status = wait_child_timeout(&mut child, Duration::from_secs(5))
        .expect("envseal did not exit after all descendants finished");
    assert_eq!(status.code(), Some(5));
    assert!(
        !Path::new(&temp_path).exists(),
        "secret temp file survived multi descendant cleanup: {temp_path}"
    );
    assert!(
        wait_for_pid_gone(slow_pid, Duration::from_secs(2)),
        "slow descendant survived session cleanup"
    );
}

#[cfg(unix)]
#[test]
fn test_run_signal_after_primary_exit_escalates_for_stubborn_descendant() {
    use std::time::{Duration, Instant};

    let harness = FileTestHarness::new();
    set_test_file_secret(
        &harness,
        "STUBBORN_LATE_CERT",
        "STUBBORN_LATE_CERT_PATH",
        b"stubborn-late-secret",
    );

    let stubborn = harness.local_dir.join("stubborn_late_loop.sh");
    write_test_script(
        &stubborn,
        "#!/bin/sh\ntrap '' INT TERM HUP QUIT\nprintf '%s' \"$$\" > \"$1\"\nwhile :; do sleep 1; done\n",
    );
    let script = harness.local_dir.join("stubborn_late_primary.sh");
    write_test_script(
        &script,
        "#!/bin/sh\nsh \"$3\" \"$2\" &\nwhile [ ! -s \"$2\" ]; do sleep 0.02; done\nprintf '%s' \"$STUBBORN_LATE_CERT_PATH\" > \"$1\"\nexit 0\n",
    );
    let path_marker = harness.local_dir.join("stubborn_late_temp_path.txt");
    let pid_marker = harness.local_dir.join("stubborn_late_descendant_pid.txt");

    let mut child = spawn_envseal_raw(
        &harness,
        &[
            "run",
            "--",
            script.to_str().unwrap(),
            path_marker.to_str().unwrap(),
            pid_marker.to_str().unwrap(),
            stubborn.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        wait_for_path(&path_marker, Duration::from_secs(5))
            && wait_for_path(&pid_marker, Duration::from_secs(5)),
        "stubborn late-descendant script did not start"
    );
    let temp_path = fs::read_to_string(&path_marker).unwrap();
    let descendant_pid: libc::pid_t = fs::read_to_string(&pid_marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        child.try_wait().unwrap().is_none(),
        "envseal exited before its stubborn orphaned descendant"
    );

    let started = Instant::now();
    unsafe {
        assert_eq!(libc::kill(child.id() as libc::pid_t, libc::SIGTERM), 0);
    }
    wait_child_timeout(&mut child, Duration::from_secs(6))
        .expect("stubborn late-descendant session did not escalate to SIGKILL");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1500),
        "escalated before grace period: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(6),
        "escalation took too long: {elapsed:?}"
    );
    assert!(
        !Path::new(&temp_path).exists(),
        "secret temp file survived stubborn late cleanup: {temp_path}"
    );
    assert!(
        wait_for_pid_gone(descendant_pid, Duration::from_secs(2)),
        "stubborn late descendant survived session cleanup"
    );
}

#[cfg(unix)]
#[test]
fn test_run_coalesced_signals_escalate_immediately() {
    use std::time::{Duration, Instant};

    let harness = FileTestHarness::new();
    set_test_file_secret(
        &harness,
        "COALESCED_CERT",
        "COALESCED_CERT_PATH",
        b"coalesced-secret",
    );

    let script = harness.local_dir.join("coalesced_signals.sh");
    write_test_script(
        &script,
        "#!/bin/sh\ntrap '' INT TERM HUP QUIT\nprintf '%s' \"$COALESCED_CERT_PATH\" > \"$1\"\nsleep 30 &\nprintf '%s' \"$!\" > \"$2\"\nwhile :; do sleep 1; done\n",
    );
    let path_marker = harness.local_dir.join("coalesced_temp_path.txt");
    let pid_marker = harness.local_dir.join("coalesced_descendant_pid.txt");

    let mut child = spawn_envseal_raw(
        &harness,
        &[
            "run",
            "--",
            script.to_str().unwrap(),
            path_marker.to_str().unwrap(),
            pid_marker.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        wait_for_path(&path_marker, Duration::from_secs(5))
            && wait_for_path(&pid_marker, Duration::from_secs(5)),
        "coalesced-signal script did not start"
    );
    let temp_path = fs::read_to_string(&path_marker).unwrap();
    let descendant_pid: libc::pid_t = fs::read_to_string(&pid_marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    let started = Instant::now();
    unsafe {
        assert_eq!(libc::kill(child.id() as libc::pid_t, libc::SIGTERM), 0);
        assert_eq!(libc::kill(child.id() as libc::pid_t, libc::SIGINT), 0);
    }
    wait_child_timeout(&mut child, Duration::from_secs(3))
        .expect("coalesced signals did not escalate to SIGKILL");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(1500),
        "coalesced second signal waited for grace period: {elapsed:?}"
    );
    assert!(
        !Path::new(&temp_path).exists(),
        "secret temp file survived coalesced-signal cleanup: {temp_path}"
    );
    assert!(
        wait_for_pid_gone(descendant_pid, Duration::from_secs(2)),
        "coalesced-signal descendant survived session cleanup"
    );
}

#[cfg(unix)]
#[test]
fn test_run_waits_for_descendant_with_closed_stdio() {
    use std::time::Duration;

    let harness = FileTestHarness::new();
    set_test_file_secret(
        &harness,
        "CLOSED_CERT",
        "CLOSED_CERT_PATH",
        b"closed-secret",
    );

    let script = harness.local_dir.join("closed_stdio_linger.sh");
    write_test_script(
        &script,
        "#!/bin/sh\nprintf '%s' \"$CLOSED_CERT_PATH\" > \"$1\"\nsleep 1 0<&- 1>&- 2>&- &\nprintf '%s' \"$!\" > \"$2\"\nexit 0\n",
    );
    let path_marker = harness.local_dir.join("closed_temp_path.txt");
    let pid_marker = harness.local_dir.join("closed_descendant_pid.txt");

    let mut child = spawn_envseal_raw(
        &harness,
        &[
            "run",
            "--",
            script.to_str().unwrap(),
            path_marker.to_str().unwrap(),
            pid_marker.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        wait_for_path(&path_marker, Duration::from_secs(5))
            && wait_for_path(&pid_marker, Duration::from_secs(5)),
        "closed-stdio run script did not start"
    );
    let temp_path = fs::read_to_string(&path_marker).unwrap();
    let descendant_pid: libc::pid_t = fs::read_to_string(&pid_marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_none(),
        "envseal exited before a descendant with closed stdio"
    );
    assert!(
        Path::new(&temp_path).exists(),
        "secret temp file disappeared while closed-stdio descendant was running"
    );

    let status = wait_child_timeout(&mut child, Duration::from_secs(5))
        .expect("envseal did not exit after closed-stdio descendant finished");
    assert!(status.success());
    assert!(
        !Path::new(&temp_path).exists(),
        "secret temp file survived closed-stdio session cleanup: {temp_path}"
    );
    assert!(
        wait_for_pid_gone(descendant_pid, Duration::from_secs(2)),
        "closed-stdio descendant survived session cleanup"
    );
}

#[cfg(unix)]
#[test]
fn test_run_escalates_to_sigkill_after_grace_period() {
    use std::time::{Duration, Instant};

    let harness = FileTestHarness::new();
    set_test_file_secret(
        &harness,
        "STUBBORN_CERT",
        "STUBBORN_CERT_PATH",
        b"stubborn-secret",
    );

    let script = harness.local_dir.join("stubborn.sh");
    write_test_script(
        &script,
        "#!/bin/sh\ntrap '' INT TERM HUP QUIT\nprintf '%s' \"$STUBBORN_CERT_PATH\" > \"$1\"\nsleep 30 &\nprintf '%s' \"$!\" > \"$2\"\nwhile :; do sleep 1; done\n",
    );
    let path_marker = harness.local_dir.join("stubborn_temp_path.txt");
    let pid_marker = harness.local_dir.join("stubborn_descendant_pid.txt");

    let mut child = spawn_envseal_raw(
        &harness,
        &[
            "run",
            "--",
            script.to_str().unwrap(),
            path_marker.to_str().unwrap(),
            pid_marker.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        wait_for_path(&path_marker, Duration::from_secs(5))
            && wait_for_path(&pid_marker, Duration::from_secs(5)),
        "stubborn run script did not start"
    );
    let temp_path = fs::read_to_string(&path_marker).unwrap();
    let descendant_pid: libc::pid_t = fs::read_to_string(&pid_marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    let started = Instant::now();
    unsafe {
        assert_eq!(libc::kill(child.id() as libc::pid_t, libc::SIGTERM), 0);
    }
    let status = wait_child_timeout(&mut child, Duration::from_secs(8))
        .expect("stubborn session did not escalate to SIGKILL");
    let elapsed = started.elapsed();
    assert!(!status.success());
    assert!(
        elapsed >= Duration::from_millis(1500),
        "escalated before grace period: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(6),
        "escalation took too long: {elapsed:?}"
    );
    assert!(
        !Path::new(&temp_path).exists(),
        "secret temp file survived stubborn session cleanup: {temp_path}"
    );
    assert!(
        wait_for_pid_gone(descendant_pid, Duration::from_secs(2)),
        "stubborn descendant survived session cleanup"
    );
}

#[cfg(unix)]
#[test]
fn test_run_second_signal_escalates_immediately() {
    use std::time::{Duration, Instant};

    let harness = FileTestHarness::new();
    set_test_file_secret(
        &harness,
        "DOUBLE_CERT",
        "DOUBLE_CERT_PATH",
        b"double-signal-secret",
    );

    let script = harness.local_dir.join("double_signal.sh");
    write_test_script(
        &script,
        "#!/bin/sh\ntrap '' INT TERM HUP QUIT\nprintf '%s' \"$DOUBLE_CERT_PATH\" > \"$1\"\nsleep 30 &\nprintf '%s' \"$!\" > \"$2\"\nwhile :; do sleep 1; done\n",
    );
    let path_marker = harness.local_dir.join("double_temp_path.txt");
    let pid_marker = harness.local_dir.join("double_descendant_pid.txt");

    let mut child = spawn_envseal_raw(
        &harness,
        &[
            "run",
            "--",
            script.to_str().unwrap(),
            path_marker.to_str().unwrap(),
            pid_marker.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        wait_for_path(&path_marker, Duration::from_secs(5))
            && wait_for_path(&pid_marker, Duration::from_secs(5)),
        "double-signal run script did not start"
    );
    let temp_path = fs::read_to_string(&path_marker).unwrap();
    let descendant_pid: libc::pid_t = fs::read_to_string(&pid_marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    unsafe {
        assert_eq!(libc::kill(child.id() as libc::pid_t, libc::SIGTERM), 0);
    }
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_none(),
        "stubborn primary exited before second signal"
    );
    let second_signal = Instant::now();
    unsafe {
        assert_eq!(libc::kill(child.id() as libc::pid_t, libc::SIGTERM), 0);
    }
    wait_child_timeout(&mut child, Duration::from_secs(3))
        .expect("second signal did not escalate to SIGKILL");
    let elapsed = second_signal.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "second signal waited for grace period: {elapsed:?}"
    );
    assert!(
        !Path::new(&temp_path).exists(),
        "secret temp file survived double-signal cleanup: {temp_path}"
    );
    assert!(
        wait_for_pid_gone(descendant_pid, Duration::from_secs(2)),
        "double-signal descendant survived session cleanup"
    );
}

#[cfg(unix)]
#[test]
fn test_run_propagates_exit_status_and_signal_exit_code() {
    let harness = FileTestHarness::new();

    harness
        .cmd()
        .args(["run", "--", "sh", "-c", "exit 0"])
        .assert()
        .success();
    harness
        .cmd()
        .args(["run", "--", "sh", "-c", "exit 42"])
        .assert()
        .code(42);
    harness
        .cmd()
        .args(["run", "--", "sh", "-c", "kill -TERM $$"])
        .assert()
        .code(143);
}

#[cfg(unix)]
#[test]
fn test_run_spawn_failure_removes_temp_secrets() {
    let harness = FileTestHarness::new();
    set_test_file_secret(
        &harness,
        "SPAWN_FAIL_CERT",
        "SPAWN_FAIL_CERT_PATH",
        b"spawn-failure-secret",
    );
    let isolated_tmp = harness.local_dir.join("isolated-tmp");
    fs::create_dir_all(&isolated_tmp).unwrap();

    let result = harness
        .cmd()
        .env("TMPDIR", &isolated_tmp)
        .env("ENVSEAL_SESSION_LOG", "1")
        .args(["run", "--", "envseal-no-such-command-xyz"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Failed to execute command"));
    let stderr = String::from_utf8_lossy(&result.get_output().stderr);
    assert!(
        !stderr.contains("session started"),
        "unexpected log: {stderr}"
    );
    let leftovers: Vec<_> = fs::read_dir(&isolated_tmp)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp secrets leaked on spawn failure: {leftovers:?}"
    );
}

#[cfg(unix)]
#[test]
fn test_session_log_tracks_background_descendant_lifecycle() {
    use std::time::Duration;

    let harness = FileTestHarness::new();
    set_test_file_secret(
        &harness,
        "LIFECYCLE_CERT",
        "LIFECYCLE_CERT_PATH",
        b"lifecycle-secret",
    );

    let script = harness.local_dir.join("logged_linger.sh");
    write_test_script(
        &script,
        "#!/bin/sh\nprintf '%s' \"$LIFECYCLE_CERT_PATH\" > \"$1\"\nsleep 1 &\nprintf '%s' \"$!\" > \"$2\"\nexit 0\n",
    );
    let path_marker = harness.local_dir.join("lifecycle_temp_path.txt");
    let pid_marker = harness.local_dir.join("lifecycle_descendant_pid.txt");
    let log_path = harness.local_dir.join("session-lifecycle.log");
    let log_file = File::create(&log_path).unwrap();

    let mut cmd = raw_envseal_cmd(
        &harness,
        &[
            "run",
            "--",
            script.to_str().unwrap(),
            path_marker.to_str().unwrap(),
            pid_marker.to_str().unwrap(),
        ],
        &[("ENVSEAL_SESSION_LOG", "1")],
    );
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(log_file);
    let mut child = cmd.spawn().expect("failed to spawn envseal");

    assert!(
        wait_for_path(&path_marker, Duration::from_secs(5))
            && wait_for_path(&pid_marker, Duration::from_secs(5)),
        "logged run script did not start"
    );
    let temp_path = fs::read_to_string(&path_marker).unwrap();
    std::thread::sleep(Duration::from_millis(250));
    let active_log = fs::read_to_string(&log_path).unwrap();
    assert!(
        active_log.contains("[envseal] session started (pid="),
        "missing active session log: {active_log}"
    );
    assert!(
        !active_log.contains("session ended"),
        "session ended while descendant was still running: {active_log}"
    );
    assert!(
        !active_log.contains("temp secrets removed"),
        "secrets removed while descendant was still running: {active_log}"
    );
    assert!(
        Path::new(&temp_path).exists(),
        "temp secret disappeared while descendant was running"
    );

    let status = wait_child_timeout(&mut child, Duration::from_secs(5))
        .expect("logged session did not finish after descendant exited");
    assert!(status.success());
    let final_log = fs::read_to_string(&log_path).unwrap();
    let started = final_log
        .find("[envseal] session started (pid=")
        .unwrap_or_else(|| panic!("missing start log: {final_log}"));
    let ended = final_log
        .find("[envseal] session ended")
        .unwrap_or_else(|| panic!("missing end log: {final_log}"));
    let removed = final_log
        .find("[envseal] temp secrets removed")
        .unwrap_or_else(|| panic!("missing cleanup log: {final_log}"));
    assert!(
        started < ended && ended < removed,
        "unexpected lifecycle order: {final_log}"
    );
    assert!(!final_log.contains(&temp_path));
    assert!(!final_log.contains("lifecycle-secret"));
}

#[cfg(unix)]
#[test]
fn test_run_session_log_is_opt_in_and_hides_secrets() {
    let harness = FileTestHarness::new();
    let secret_file = harness.local_dir.join("session-secret.txt");
    fs::write(&secret_file, b"session-log-secret-value").unwrap();
    harness
        .cmd()
        .args([
            "set",
            "SESSION_LOG_SECRET",
            "--file",
            secret_file.to_str().unwrap(),
            "--env-var",
            "SESSION_LOG_SECRET_PATH",
        ])
        .assert()
        .success();

    let logged = harness
        .cmd()
        .env("ENVSEAL_SESSION_LOG", "1")
        .args([
            "run",
            "--",
            "sh",
            "-c",
            "printf '%s' \"$SESSION_LOG_SECRET_PATH\"",
        ])
        .assert()
        .success();
    let output = logged.get_output();
    let temp_path = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let started = stderr
        .find("[envseal] session started (pid=")
        .unwrap_or_else(|| panic!("missing session start log: {stderr}"));
    let ended = stderr
        .find("[envseal] session ended")
        .unwrap_or_else(|| panic!("missing session end log: {stderr}"));
    let removed = stderr
        .find("[envseal] temp secrets removed")
        .unwrap_or_else(|| panic!("missing temp secret cleanup log: {stderr}"));
    assert!(
        started < ended && ended < removed,
        "unexpected log order: {stderr}"
    );
    assert!(stderr.contains(", pgid="), "missing pgid: {stderr}");
    assert!(!temp_path.is_empty());
    assert!(!stderr.contains(temp_path.as_ref()));
    assert!(!stderr.contains("session-log-secret-value"));

    for value in [None, Some("0"), Some("true"), Some("")] {
        let mut cmd = harness.cmd();
        if let Some(value) = value {
            cmd.env("ENVSEAL_SESSION_LOG", value);
        }
        let quiet = cmd.args(["run", "--", "true"]).assert().success();
        let quiet_stderr = String::from_utf8_lossy(&quiet.get_output().stderr);
        assert!(
            !quiet_stderr.contains("[envseal] session"),
            "logged for value {value:?}: {quiet_stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn test_edit_does_not_wait_for_background_helper() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let harness = FileTestHarness::new();
    harness
        .cmd()
        .args(["set", "PLAIN_KEY"])
        .write_stdin("value")
        .assert()
        .success();

    let helper_pid = harness.local_dir.join("helper_pid.txt");
    let editor = harness.local_dir.join("helper_editor.sh");
    fs::write(
        &editor,
        format!(
            "#!/bin/sh\nsh -c 'sleep 30 & printf \"%s %s\" \"$$\" \"$!\" > \"{}\"; wait' &\nwhile [ ! -s '{}' ]; do sleep 0.02; done\nexit 0\n",
            helper_pid.display(),
            helper_pid.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&editor, fs::Permissions::from_mode(0o755)).unwrap();

    let mut child = spawn_envseal_raw(&harness, &["edit"], &[("EDITOR", editor.to_str().unwrap())]);
    let status = wait_child_timeout(&mut child, Duration::from_secs(5))
        .expect("edit waited for a background editor helper");
    assert!(status.success());
    assert!(wait_for_path(&helper_pid, Duration::from_secs(1)));
    let pids: Vec<libc::pid_t> = fs::read_to_string(&helper_pid)
        .unwrap()
        .split_whitespace()
        .map(|pid| pid.parse().unwrap())
        .collect();
    assert_eq!(pids.len(), 2, "expected helper and nested helper pids");
    for pid in pids {
        let mut gone = false;
        for _ in 0..100 {
            if unsafe { libc::kill(pid, 0) } != 0 {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if !gone {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        assert!(gone, "background editor helper {pid} survived edit cleanup");
    }
}

#[cfg(unix)]
#[test]
fn test_interactive_edit_kills_background_helper_in_process_group() {
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::Duration;

    let harness = FileTestHarness::new();
    harness
        .cmd()
        .args(["set", "PLAIN_KEY"])
        .write_stdin("value")
        .assert()
        .success();

    let temp_marker = harness.local_dir.join("interactive_temp.txt");
    let helper_pid = harness.local_dir.join("interactive_helper_pid.txt");
    let editor = harness.local_dir.join("interactive_editor.sh");
    write_test_script(
        &editor,
        &format!(
            "#!/bin/sh\nprintf '%s' \"$1\" > '{}'\nsh -c 'sleep 30 & printf \"%s %s\" \"$$\" \"$!\" > \"{}\"; wait' &\nwhile [ ! -s '{}' ]; do sleep 0.02; done\nexit 0\n",
            temp_marker.display(),
            helper_pid.display(),
            helper_pid.display()
        ),
    );

    let (master, slave) = unsafe {
        let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(master >= 0, "posix_openpt failed");
        assert_eq!(libc::grantpt(master), 0);
        assert_eq!(libc::unlockpt(master), 0);
        let name = libc::ptsname(master);
        assert!(!name.is_null(), "ptsname failed");
        let slave_path = std::ffi::CStr::from_ptr(name).to_str().unwrap();
        let slave = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(slave_path)
            .unwrap();
        (File::from_raw_fd(master), slave)
    };

    let mut cmd = raw_envseal_cmd(&harness, &["edit"], &[("EDITOR", editor.to_str().unwrap())]);
    cmd.process_group(0)
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave));
    let mut child = cmd.spawn().expect("failed to spawn envseal");

    let status = wait_child_timeout(&mut child, Duration::from_secs(5))
        .expect("interactive edit waited for a background editor helper");
    drop(master);
    assert!(status.success());

    let temp_path = fs::read_to_string(&temp_marker).unwrap();
    assert!(
        !Path::new(&temp_path).exists(),
        "interactive edit temp file leaked: {temp_path}"
    );
    let pids: Vec<libc::pid_t> = fs::read_to_string(&helper_pid)
        .unwrap()
        .split_whitespace()
        .map(|pid| pid.parse().unwrap())
        .collect();
    assert_eq!(pids.len(), 2, "expected helper and nested helper pids");
    for pid in pids {
        assert!(
            wait_for_pid_gone(pid, Duration::from_secs(2)),
            "interactive editor helper {pid} survived edit cleanup"
        );
    }
}

#[cfg(unix)]
#[test]
fn test_edit_failure_kills_background_helper_and_removes_temp() {
    use std::time::Duration;

    let harness = FileTestHarness::new();
    harness
        .cmd()
        .args(["set", "EDIT_FAIL_KEY"])
        .write_stdin("original")
        .assert()
        .success();

    let temp_marker = harness.local_dir.join("edit_failure_temp.txt");
    let helper_marker = harness.local_dir.join("edit_failure_helper.pid");
    let editor = harness.local_dir.join("failing_editor.sh");
    write_test_script(
        &editor,
        &format!(
            "#!/bin/sh\nprintf '%s' \"$1\" > '{}'\nsleep 30 &\nprintf '%s' \"$!\" > '{}'\nexit 9\n",
            temp_marker.display(),
            helper_marker.display()
        ),
    );

    harness
        .cmd()
        .env("EDITOR", editor.to_str().unwrap())
        .arg("edit")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Editor exited with error status"));

    let temp_path = fs::read_to_string(&temp_marker).unwrap();
    assert!(
        !Path::new(&temp_path).exists(),
        "edit temp file leaked after editor failure: {temp_path}"
    );
    let helper_pid: libc::pid_t = fs::read_to_string(&helper_marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        wait_for_pid_gone(helper_pid, Duration::from_secs(2)),
        "background editor helper survived editor failure"
    );
    harness
        .cmd()
        .args(["get", "EDIT_FAIL_KEY"])
        .assert()
        .success()
        .stdout(predicate::str::contains("EDIT_FAIL_KEY: original"));
}

#[test]
fn test_output_paths_reject_symlinks_and_vault_overwrite() {
    let harness = FileTestHarness::new();

    harness
        .cmd()
        .args(["set", "PLAIN_KEY"])
        .write_stdin("plain-value")
        .assert()
        .success();
    let cert_path = harness.local_dir.join("cert.pem");
    fs::write(&cert_path, b"cert-content").unwrap();
    harness
        .cmd()
        .args([
            "set",
            "CERT_KEY",
            "--file",
            cert_path.to_str().unwrap(),
            "--env-var",
            "CERT_PATH",
        ])
        .assert()
        .success();

    let vault_path = harness.local_dir.join(".envseal");
    let target = harness.local_dir.join("protected.txt");
    fs::write(&target, b"original").unwrap();

    #[cfg(unix)]
    {
        let link = harness.local_dir.join("output-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        for args in [
            vec!["export", "-o", link.to_str().unwrap()],
            vec!["token", "-o", link.to_str().unwrap(), "PLAIN_KEY"],
            vec!["get", "CERT_KEY", "-o", link.to_str().unwrap()],
        ] {
            harness
                .cmd()
                .args(args)
                .assert()
                .failure()
                .stderr(predicate::str::contains("symlink"));
            assert_eq!(fs::read(&target).unwrap(), b"original");
        }
    }

    for args in [
        vec!["export", "-o", vault_path.to_str().unwrap()],
        vec!["token", "-o", vault_path.to_str().unwrap(), "PLAIN_KEY"],
        vec!["get", "CERT_KEY", "-o", vault_path.to_str().unwrap()],
    ] {
        harness
            .cmd()
            .args(args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("vault file"));
    }
    harness
        .cmd()
        .args(["get", "PLAIN_KEY"])
        .assert()
        .success()
        .stdout(predicate::str::contains("PLAIN_KEY: plain-value"));
}

#[cfg(unix)]
#[test]
fn test_lock_file_symlink_is_rejected() {
    let harness = FileTestHarness::new();
    let victim = harness.local_dir.join("victim.txt");
    fs::write(&victim, b"original").unwrap();
    let lock_path = harness.local_dir.join(".envseal.lock");
    let _ = fs::remove_file(&lock_path);
    std::os::unix::fs::symlink(&victim, &lock_path).unwrap();

    for args in [vec!["get", "MISSING"], vec!["set", "KEY"]] {
        harness
            .cmd()
            .args(args)
            .write_stdin("value")
            .assert()
            .failure()
            .stderr(predicate::str::contains("lock file"));
        assert_eq!(fs::read(&victim).unwrap(), b"original");
    }
}

#[test]
fn test_import_rejects_file_secret_collisions() {
    let harness = FileTestHarness::new();
    let cert_path = harness.local_dir.join("cert.pem");
    fs::write(&cert_path, b"cert-bytes").unwrap();
    harness
        .cmd()
        .args([
            "set",
            "CERT_KEY",
            "--file",
            cert_path.to_str().unwrap(),
            "--env-var",
            "CERT_PATH",
        ])
        .assert()
        .success();

    for (name, content, expected) in [
        (
            "file_name.env",
            "GOOD=1\nCERT_KEY=override\n",
            "file secret",
        ),
        (
            "file_env.env",
            "GOOD=1\nCERT_PATH=override\n",
            "target env variable",
        ),
    ] {
        let import_path = harness.local_dir.join(name);
        fs::write(&import_path, content).unwrap();
        harness
            .cmd()
            .args(["import", import_path.to_str().unwrap()])
            .assert()
            .failure()
            .stderr(predicate::str::contains(expected));
        harness
            .cmd()
            .args(["get", "GOOD"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("No entry named 'GOOD' found"));
    }
}
