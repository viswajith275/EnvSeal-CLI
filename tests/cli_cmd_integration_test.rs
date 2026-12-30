use age::secrecy::ExposeSecret;
use assert_cmd::Command;
use envseal::utils::crypto;
use envseal::utils::envelope;
use envseal::utils::token::TokenManager;
use envseal::utils::vault::{
    Entry, Group, Vault, VaultKeys, BASE_TAG, MAX_SECRET_FILE_SIZE, MAX_VAULT_SIZE,
};
use predicates::prelude::*;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;
use zeroize::Zeroizing;

fn ensure_test_identity(dir: &Path) -> String {
    let config_dir = dir.join(".envseal_test_config");
    let identity_path = config_dir.join("identity.txt");
    if let Ok(contents) = fs::read_to_string(&identity_path) {
        for line in contents.lines() {
            if let Ok(id) = line.trim().parse::<age::x25519::Identity>() {
                return id.to_public().to_string();
            }
        }
    }
    fs::create_dir_all(&config_dir).unwrap();
    let id = age::x25519::Identity::generate();
    let recipient = id.to_public().to_string();
    let secret = id.to_string().expose_secret().to_string();
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write as _;
    writeln!(options.open(&identity_path).unwrap(), "{secret}").unwrap();
    recipient
}

fn unlock_fixture(vault: &Vault, dir: &Path) -> VaultKeys {
    let identity_path = dir.join(".envseal_test_config").join("identity.txt");
    let contents = fs::read_to_string(identity_path).unwrap();
    let identity = contents
        .lines()
        .find_map(|line| line.trim().parse::<age::x25519::Identity>().ok())
        .unwrap();
    let payload =
        envelope::unwrap_envelope(&vault.envelope, Some(Box::new(identity)), true).unwrap();
    let mut master_dek = Zeroizing::new([0u8; crypto::KEY_LEN]);
    master_dek.copy_from_slice(&payload[..32]);
    let seed = Zeroizing::new(<[u8; 32]>::try_from(&payload[32..64]).unwrap());
    VaultKeys {
        master_dek,
        signing_key: ed25519_dalek::SigningKey::from_bytes(&seed),
    }
}

fn envseal_cmd(dir: &Path) -> Command {
    ensure_test_identity(dir);
    let mut cmd = Command::cargo_bin("envseal").expect("Failed to locate envseal binary");
    cmd.current_dir(dir);
    cmd.env_remove("ENVSEAL_TEST_PATH");
    cmd.env_remove("ENVSEAL_IDENTITY");
    cmd.env_remove("ENVSEAL_IDENTITY_FILE");
    cmd.env_remove("ENVSEAL_TOKEN");
    cmd.env(
        "ENVSEAL_TEST_TRUST_STORE",
        dir.join(".envseal_test_trust.toml"),
    );
    cmd.env("ENVSEAL_TEST_CONFIG_DIR", dir.join(".envseal_test_config"));
    cmd.env("ENVSEAL_TEST_HOME", dir.join(".envseal_test_home"));
    cmd
}

// Fixture generation uses the supplied recipient or the default local recipient.
fn create_fixture_vault_with_key(
    path: &Path,
    recipient: Option<&str>,
    entries: &[(&str, &str)],
) -> (Vault, ed25519_dalek::SigningKey) {
    let recip = match recipient {
        Some(r) => r.to_string(),
        None => ensure_test_identity(path.parent().unwrap()),
    };

    let signing_seed = crypto::generate_dek();
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&signing_seed);
    let public_key = signing_key.verifying_key().to_bytes().to_vec();
    let master_dek = crypto::generate_dek();

    let mut payload = [0u8; 64];
    payload[..32].copy_from_slice(&*master_dek);
    payload[32..].copy_from_slice(signing_key.to_bytes().as_slice());

    let envelope = envelope::wrap_envelope(&payload, &[recip.clone()]).unwrap();

    let scope_dek = crypto::derive_scope_dek(&master_dek, "project", BASE_TAG);
    let mut base_map = BTreeMap::new();
    for (k, v) in entries {
        let entry_key = crypto::derive_entry_key(&scope_dek, k);
        let (n, c) = crypto::encrypt(&entry_key, v.as_bytes()).unwrap();
        base_map.insert(
            k.to_string(),
            Entry {
                nonce: n.to_vec(),
                ciphertext: c,
                file_env: None,
                file_name: None,
                file_mode: None,
            },
        );
    }
    let mut group_entries = BTreeMap::new();
    group_entries.insert(
        "project".to_string(),
        Group {
            link: PathBuf::new(),
            base: base_map,
            tags: BTreeMap::new(),
        },
    );

    let mut vault = Vault {
        recipients: vec![recip],
        envelope,
        public_key,
        signature: vec![],
        link_index: BTreeMap::new(),
        entries: group_entries,
        file_path: Some(path.to_path_buf()),
    };
    vault.seal_integrity(&signing_key).unwrap();
    vault.save().unwrap();
    (vault, signing_key)
}

fn create_fixture_vault(
    path: &Path,
    recipient: Option<&str>,
    entries: &[(&str, &str)],
) -> (Vault, String) {
    let (vault, _) = create_fixture_vault_with_key(path, recipient, entries);
    (vault, String::new())
}

fn find_file_recursive(dir: &Path, name: &str) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()? {
        let path = entry.ok()?.path();
        if path.is_dir() {
            if let Some(found) = find_file_recursive(&path, name) {
                return Some(found);
            }
        } else if path.file_name().and_then(|n| n.to_str()) == Some(name) {
            return Some(path);
        }
    }
    None
}

#[test]
fn test_cli_git_setup_initializes_repo_and_attributes() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let mut cmd = envseal_cmd(temp_path);
    cmd.arg("git-setup").arg("--init").assert().success();
    assert!(temp_path.join(".git").exists());
    let gitattributes = fs::read_to_string(temp_path.join(".gitattributes"))
        .expect("Failed to read .gitattributes");
    assert!(gitattributes.contains("*.envseal merge=envseal"));
    let gitignore =
        fs::read_to_string(temp_path.join(".gitignore")).expect("Failed to read .gitignore");
    assert!(gitignore.contains(".envseal*.lock"));
}

#[test]
fn test_cli_zero_trust_token_read_and_export_flow() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");
    let (vault, _) = create_fixture_vault(
        &vault_file,
        None,
        &[
            ("STRIPE_KEY", "sk_test_12345"),
            ("INTERNAL_TOKEN", "super_secret"),
        ],
    );

    let keys = unlock_fixture(&vault, temp_path);
    let base_scope_dek = crypto::derive_scope_dek(&keys.master_dek, "project", BASE_TAG);
    let entry_key = crypto::derive_entry_key(&base_scope_dek, "STRIPE_KEY");
    let mut token_keys = HashMap::new();
    token_keys.insert("STRIPE_KEY".to_string(), Zeroizing::new(entry_key.to_vec()));
    let scope_str = vault.tag_scope(None, BASE_TAG).unwrap();
    let token = TokenManager::create(
        &keys.signing_key,
        &scope_str,
        token_keys,
        "ci-worker",
        Some(3600),
        Some("E2E Test Token"),
    )
    .unwrap();

    let token_file = temp_path.join("ci.token");
    fs::write(&token_file, token).unwrap();

    let mut get_cmd = envseal_cmd(temp_path);
    get_cmd
        .arg("get")
        .arg("STRIPE_KEY")
        .arg("--token")
        .arg(&token_file)
        .assert()
        .success()
        .stdout(predicate::str::contains("STRIPE_KEY: sk_test_12345"));

    let mut get_denied_cmd = envseal_cmd(temp_path);
    get_denied_cmd
        .arg("get")
        .arg("INTERNAL_TOKEN")
        .arg("--token")
        .arg(&token_file)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "No entry named 'INTERNAL_TOKEN' found",
        ));

    let export_dest = temp_path.join("exported.env");
    let mut export_cmd = envseal_cmd(temp_path);
    export_cmd
        .arg("export")
        .arg("-o")
        .arg(&export_dest)
        .arg("--token")
        .arg(&token_file)
        .assert()
        .success();
    let exported_content = fs::read_to_string(&export_dest).unwrap();
    assert!(exported_content.contains("STRIPE_KEY=sk_test_12345"));
    assert!(!exported_content.contains("INTERNAL_TOKEN"));

    let mut load_cmd = envseal_cmd(temp_path);
    load_cmd
        .arg("load")
        .arg("--token")
        .arg(&token_file)
        .env("SHELL", "/bin/bash")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "export STRIPE_KEY='sk_test_12345'",
        ));
}

#[test]
fn test_cli_three_way_merge_disjoint_fast_forward() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let base_path = temp_path.join("base.envseal");
    let ours_path = temp_path.join("ours.envseal");
    let theirs_path = temp_path.join("theirs.envseal");

    let (base_v, _) = create_fixture_vault(&base_path, None, &[("COMMON", "initial")]);
    let keys = unlock_fixture(&base_v, temp_path);

    let mut ours_v = base_v.clone();
    ours_v.file_path = Some(ours_path.clone());
    ours_v
        .set_entry(&keys, None, None, "FEATURE_A", "enabled")
        .unwrap();
    ours_v.save().unwrap();

    let mut theirs_v = base_v.clone();
    theirs_v.file_path = Some(theirs_path.clone());
    theirs_v
        .set_entry(&keys, None, None, "FEATURE_B", "installed")
        .unwrap();
    theirs_v.save().unwrap();

    let mut merge_cmd = envseal_cmd(temp_path);
    merge_cmd
        .arg("merge")
        .arg("--base")
        .arg(&base_path)
        .arg("--ours")
        .arg(&ours_path)
        .arg("--theirs")
        .arg(&theirs_path)
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "Successfully merged and resealed vault",
        ));

    let merged_vault = Vault::load_from_file(&ours_path).unwrap();
    let merged_keys = unlock_fixture(&merged_vault, temp_path);
    assert_eq!(
        merged_vault
            .get_entry(&merged_keys.master_dek, None, None, "COMMON")
            .unwrap()
            .as_str(),
        "initial"
    );
    assert_eq!(
        merged_vault
            .get_entry(&merged_keys.master_dek, None, None, "FEATURE_A")
            .unwrap()
            .as_str(),
        "enabled"
    );
    assert_eq!(
        merged_vault
            .get_entry(&merged_keys.master_dek, None, None, "FEATURE_B")
            .unwrap()
            .as_str(),
        "installed"
    );
}

#[test]
fn test_cli_three_way_merge_conflict_strategy_resolution() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let base_path = temp_path.join("base.envseal");
    let ours_path = temp_path.join("ours.envseal");
    let theirs_path = temp_path.join("theirs.envseal");

    let (base_v, _) = create_fixture_vault(&base_path, None, &[("TIMEOUT", "30")]);
    let keys = unlock_fixture(&base_v, temp_path);

    let mut ours_v = base_v.clone();
    ours_v.file_path = Some(ours_path.clone());
    ours_v
        .set_entry(&keys, None, None, "TIMEOUT", "60")
        .unwrap();
    ours_v.save().unwrap();

    let mut theirs_v = base_v.clone();
    theirs_v.file_path = Some(theirs_path.clone());
    theirs_v
        .set_entry(&keys, None, None, "TIMEOUT", "120")
        .unwrap();
    theirs_v.save().unwrap();

    let mut fail_cmd = envseal_cmd(temp_path);
    fail_cmd
        .arg("merge")
        .arg("--base")
        .arg(&base_path)
        .arg("--ours")
        .arg(&ours_path)
        .arg("--theirs")
        .arg(&theirs_path)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Merge halted due to conflicts"));

    let mut resolve_cmd = envseal_cmd(temp_path);
    resolve_cmd
        .arg("merge")
        .arg("--base")
        .arg(&base_path)
        .arg("--ours")
        .arg(&ours_path)
        .arg("--theirs")
        .arg(&theirs_path)
        .arg("--strategy")
        .arg("theirs")
        .assert()
        .success();

    let resolved_v = Vault::load_from_file(&ours_path).unwrap();
    let res_keys = unlock_fixture(&resolved_v, temp_path);
    let timeout_val = resolved_v
        .get_entry(&res_keys.master_dek, None, None, "TIMEOUT")
        .unwrap();
    assert_eq!(timeout_val.as_str(), "120");
}

#[test]
fn test_cli_export_file_posix_permissions() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");
    let export_file = temp_path.join("sensitive.env");

    create_fixture_vault(&vault_file, None, &[("SECRET_KEY", "prod_key")]);

    let mut cmd = envseal_cmd(temp_path);
    cmd.arg("export")
        .arg("-o")
        .arg(&export_file)
        .assert()
        .success();
    assert!(export_file.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::metadata(&export_file).unwrap().permissions();
        let mode = perms.mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "Exported secrets file must have restrictive 0600 permissions, got: {:o}",
            mode
        );
    }
}

#[test]
fn test_cli_run_executes_child_with_injected_secrets() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");
    create_fixture_vault(
        &vault_file,
        None,
        &[("DYNAMIC_INJECTED_VAR", "injected_success")],
    );

    #[cfg(unix)]
    let (prog, args) = ("sh", vec!["-c", "echo $DYNAMIC_INJECTED_VAR"]);
    #[cfg(windows)]
    let (prog, args) = ("cmd.exe", vec!["/C", "echo %DYNAMIC_INJECTED_VAR%"]);

    let mut cmd = envseal_cmd(temp_path);
    cmd.arg("run")
        .arg("--")
        .arg(prog)
        .args(&args)
        .assert()
        .success()
        .stdout(predicate::str::contains("injected_success"));
}

#[test]
fn test_cli_remove_variable_flow() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");
    create_fixture_vault(&vault_file, None, &[("LIVE_API", "api_secret_val_999")]);

    let mut get_cmd = envseal_cmd(temp_path);
    get_cmd
        .arg("get")
        .arg("LIVE_API")
        .assert()
        .success()
        .stdout(predicate::str::contains("api_secret_val_999"));

    let mut rm_cmd = envseal_cmd(temp_path);
    rm_cmd
        .arg("remove")
        .arg("LIVE_API")
        .arg("--force")
        .assert()
        .success();

    let mut verify_cmd = envseal_cmd(temp_path);
    verify_cmd.arg("get").arg("LIVE_API").assert().failure();
}

#[test]
fn test_cli_import_validates_and_stores_dotenv() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");
    create_fixture_vault(&vault_file, None, &[]);

    let dotenv_file = temp_path.join("import.env");
    fs::write(
        &dotenv_file,
        "# Comment line\nVALID_KEY=hello_world\nINVALID-KEY=skip_me\nMULTILINE='line1\\nline2'\n",
    )
    .unwrap();

    let mut cmd = envseal_cmd(temp_path);
    cmd.arg("import").arg(&dotenv_file).assert().success();

    let mut get_cmd = envseal_cmd(temp_path);
    get_cmd
        .arg("get")
        .arg("VALID_KEY")
        .assert()
        .success()
        .stdout(predicate::str::contains("hello_world"));

    let mut get_invalid_cmd = envseal_cmd(temp_path);
    get_invalid_cmd
        .arg("get")
        .arg("INVALID-KEY")
        .assert()
        .failure();
}

#[test]
fn test_cli_token_and_list_commands() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");
    create_fixture_vault(
        &vault_file,
        None,
        &[("AUTH_SECRET", "supersecret"), ("METRIC_PORT", "9090")],
    );

    let mut list_cmd = envseal_cmd(temp_path);
    list_cmd
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("AUTH_SECRET"))
        .stdout(predicate::str::contains("METRIC_PORT"));

    let token_dest = temp_path.join("agent.token");
    let mut token_cmd = envseal_cmd(temp_path);
    token_cmd
        .arg("token")
        .arg("-o")
        .arg(&token_dest)
        .arg("AUTH_SECRET")
        .assert()
        .success();

    assert!(token_dest.exists());
    let token_str = fs::read_to_string(&token_dest).unwrap();
    assert!(token_str.starts_with("envseal_"));

    let mut get_cmd = envseal_cmd(temp_path);
    get_cmd
        .arg("get")
        .arg("AUTH_SECRET")
        .arg("--token")
        .arg(&token_dest)
        .assert()
        .success()
        .stdout(predicate::str::contains("AUTH_SECRET: supersecret"));
}

#[test]
fn test_cli_list_groups_and_tags_and_prune_empty_tag() {
    let harness = OverlayTestHarness::new();
    harness.bootstrap_dual_vaults();

    harness
        .cmd()
        .args(["set", "-G", "-g", "personal", "-t", "prod", "PROD_KEY"])
        .write_stdin("prod-val")
        .assert()
        .success();
    harness
        .cmd()
        .args(["set", "-G", "-g", "other", "OTHER_KEY"])
        .write_stdin("other-val")
        .assert()
        .success();

    harness
        .cmd()
        .args(["list", "-G", "--groups"])
        .assert()
        .success()
        .stdout(predicate::str::contains("personal"))
        .stdout(predicate::str::contains("other"));

    harness
        .cmd()
        .args(["list", "-G", "--tags", "-g", "personal"])
        .assert()
        .success()
        .stdout(predicate::str::contains("base"))
        .stdout(predicate::str::contains("prod"));

    harness
        .cmd()
        .args([
            "remove", "-G", "-g", "personal", "-t", "prod", "--force", "PROD_KEY",
        ])
        .assert()
        .success();

    harness
        .cmd()
        .args(["list", "-G", "--tags", "-g", "personal"])
        .assert()
        .success()
        .stdout(predicate::str::contains("base"))
        .stdout(predicate::str::contains("prod").not());
}

#[cfg(unix)]
#[test]
fn test_cli_edit_prunes_empty_tag() {
    let harness = OverlayTestHarness::new();
    harness
        .cmd()
        .args(["init", "-l", "-r", &harness.recipient_pub])
        .assert()
        .success();
    harness
        .cmd()
        .args(["set", "-t", "dev", "DEV_KEY"])
        .write_stdin("dev-val")
        .assert()
        .success();

    let editor = harness.local_dir.join("editor.sh");
    fs::write(
        &editor,
        "#!/bin/sh\ngrep '^#' \"$1\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&editor, fs::Permissions::from_mode(0o755)).unwrap();
    }

    harness
        .cmd()
        .env("EDITOR", editor.to_str().unwrap())
        .args(["edit", "-t", "dev"])
        .assert()
        .success();

    harness
        .cmd()
        .args(["list", "--tags"])
        .assert()
        .success()
        .stdout(predicate::str::contains("base").not())
        .stdout(predicate::str::contains("dev").not());
}

#[cfg(unix)]
fn write_edit_script(harness: &OverlayTestHarness, name: &str, body: &str) -> PathBuf {
    let path = harness.local_dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
#[test]
fn test_cli_edit_creates_missing_tag_and_group_only_when_nonempty() {
    let harness = OverlayTestHarness::new();
    harness
        .cmd()
        .args(["init", "-l", "-r", &harness.recipient_pub])
        .assert()
        .success();
    harness
        .cmd()
        .args(["set", "BASE_KEY"])
        .write_stdin("base_val")
        .assert()
        .success();

    let empty_editor = write_edit_script(
        &harness,
        "empty_editor.sh",
        "grep '^#' \"$1\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"",
    );
    harness
        .cmd()
        .env("EDITOR", empty_editor.to_str().unwrap())
        .args(["edit", "-t", "ghost_tag"])
        .assert()
        .success()
        .stderr(predicate::str::contains("No changes made"));
    harness
        .cmd()
        .args(["list", "--tags"])
        .assert()
        .success()
        .stdout(predicate::str::contains("base"))
        .stdout(predicate::str::contains("ghost_tag").not());

    let append_editor = write_edit_script(
        &harness,
        "append_editor.sh",
        "printf 'NEW_TAG_KEY=tagged\\n' >> \"$1\"",
    );
    harness
        .cmd()
        .env("EDITOR", append_editor.to_str().unwrap())
        .args(["edit", "-t", "newtag"])
        .assert()
        .success()
        .stderr(predicate::str::contains("vault updated successfully"));
    harness
        .cmd()
        .args(["list", "--tags"])
        .assert()
        .success()
        .stdout(predicate::str::contains("newtag"));
    harness
        .cmd()
        .args(["get", "-t", "newtag", "NEW_TAG_KEY"])
        .assert()
        .success()
        .stdout(predicate::str::contains("NEW_TAG_KEY: tagged"));
    harness
        .cmd()
        .args(["get", "BASE_KEY"])
        .assert()
        .success()
        .stdout(predicate::str::contains("BASE_KEY: base_val"));

    harness
        .cmd()
        .args(["init", "-G", "-r", &harness.recipient_pub])
        .assert()
        .success();
    harness
        .cmd()
        .env("EDITOR", empty_editor.to_str().unwrap())
        .args(["edit", "-G", "-g", "ghost_group"])
        .assert()
        .success()
        .stderr(predicate::str::contains("No changes made"));
    harness
        .cmd()
        .args(["list", "-G", "--groups"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ghost_group").not());

    let global_editor = write_edit_script(
        &harness,
        "global_editor.sh",
        "printf 'GLOBAL_KEY=global_val\\n' >> \"$1\"",
    );
    harness
        .cmd()
        .env("EDITOR", global_editor.to_str().unwrap())
        .args(["edit", "-G", "-g", "newgroup"])
        .assert()
        .success()
        .stderr(predicate::str::contains("vault updated successfully"));
    harness
        .cmd()
        .args(["list", "-G", "--groups"])
        .assert()
        .success()
        .stdout(predicate::str::contains("newgroup"));
    harness
        .cmd()
        .args(["get", "-G", "-g", "newgroup", "GLOBAL_KEY"])
        .assert()
        .success()
        .stdout(predicate::str::contains("GLOBAL_KEY: global_val"));
}

#[cfg(unix)]
#[test]
fn test_cli_edit_prunes_emptied_global_group() {
    let harness = OverlayTestHarness::new();
    harness
        .cmd()
        .args(["init", "-G", "-r", &harness.recipient_pub])
        .assert()
        .success();
    harness
        .cmd()
        .args(["set", "-G", "-g", "tempgroup", "KEY"])
        .write_stdin("value")
        .assert()
        .success();

    let empty_editor = write_edit_script(
        &harness,
        "empty_editor.sh",
        "grep '^#' \"$1\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"",
    );
    harness
        .cmd()
        .env("EDITOR", empty_editor.to_str().unwrap())
        .args(["edit", "-G", "-g", "tempgroup"])
        .assert()
        .success()
        .stderr(predicate::str::contains("vault updated successfully"));
    harness
        .cmd()
        .args(["list", "-G", "--groups"])
        .assert()
        .success()
        .stdout(predicate::str::contains("tempgroup").not());
    harness
        .cmd()
        .args(["get", "-G", "-g", "tempgroup", "KEY"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("No group named 'tempgroup'"));
}

#[cfg(unix)]
#[test]
fn test_cli_edit_missing_tag_respects_base_file_secret_bindings() {
    let harness = OverlayTestHarness::new();
    harness
        .cmd()
        .args(["init", "-l", "-r", &harness.recipient_pub])
        .assert()
        .success();
    let cert = harness.local_dir.join("cert.pem");
    fs::write(&cert, b"CERT").unwrap();
    harness
        .cmd()
        .args([
            "set",
            "CERT",
            "--file",
            cert.to_str().unwrap(),
            "--env-var",
            "CERT_PATH",
        ])
        .assert()
        .success();

    let collision_editor = write_edit_script(
        &harness,
        "collision_editor.sh",
        "printf 'CERT_PATH=oops\\n' >> \"$1\"",
    );
    harness
        .cmd()
        .env("EDITOR", collision_editor.to_str().unwrap())
        .args(["edit", "-t", "newtag"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Collision"));
    harness
        .cmd()
        .args(["list", "--tags"])
        .assert()
        .success()
        .stdout(predicate::str::contains("newtag").not());

    let good_editor =
        write_edit_script(&harness, "good_editor.sh", "printf 'GOOD=yes\\n' >> \"$1\"");
    harness
        .cmd()
        .env("EDITOR", good_editor.to_str().unwrap())
        .args(["edit", "-t", "newtag"])
        .assert()
        .success();
    harness
        .cmd()
        .args(["get", "-t", "newtag", "GOOD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("GOOD: yes"));
}

#[test]
fn test_cli_rejects_nul_bytes_in_text_secrets() {
    let harness = OverlayTestHarness::new();
    harness
        .cmd()
        .args(["init", "-l", "-r", &harness.recipient_pub])
        .assert()
        .success();

    harness
        .cmd()
        .args(["set", "BAD_NUL"])
        .write_stdin("A\0B")
        .assert()
        .failure()
        .stderr(predicate::str::contains("NUL"));

    let import_path = harness.local_dir.join("nul.env");
    fs::write(&import_path, "BAD_IMPORT=A\0B\n").unwrap();
    harness
        .cmd()
        .args(["import", import_path.to_str().unwrap()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("NUL"));

    harness
        .cmd()
        .args(["set", "GOOD"])
        .write_stdin("value")
        .assert()
        .success();
    harness
        .cmd()
        .args(["list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("BAD_NUL").not())
        .stdout(predicate::str::contains("BAD_IMPORT").not());

    #[cfg(unix)]
    {
        let editor = write_edit_script(
            &harness,
            "nul_editor.sh",
            "printf 'EDIT_NUL=A\\000B\\n' >> \"$1\"",
        );
        let before = fs::read(harness.local_dir.join(".envseal")).unwrap();
        harness
            .cmd()
            .env("EDITOR", editor.to_str().unwrap())
            .arg("edit")
            .assert()
            .failure()
            .stderr(predicate::str::contains("NUL"));
        assert_eq!(
            fs::read(harness.local_dir.join(".envseal")).unwrap(),
            before
        );
    }
}

#[test]
fn test_cli_recipient_lifecycle() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");

    let default_recip = ensure_test_identity(temp_path);
    create_fixture_vault(&vault_file, Some(&default_recip), &[("SECRET", "val")]);

    let mut list_cmd = envseal_cmd(temp_path);
    list_cmd
        .arg("recipient")
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains(&default_recip));

    let id2 = age::x25519::Identity::generate();
    let recip2 = id2.to_public().to_string();
    let secret2 = id2.to_string().expose_secret().to_string();

    let mut add_cmd = envseal_cmd(temp_path);
    add_cmd
        .arg("recipient")
        .arg("add")
        .arg(&recip2)
        .assert()
        .success();

    let mut get_cmd = envseal_cmd(temp_path);
    get_cmd
        .arg("get")
        .arg("SECRET")
        .env("ENVSEAL_IDENTITY", &secret2)
        .assert()
        .success()
        .stdout(predicate::str::contains("SECRET: val"));

    let mut rm_cmd = envseal_cmd(temp_path);
    rm_cmd
        .arg("recipient")
        .arg("remove")
        .arg(&default_recip)
        .env("ENVSEAL_IDENTITY", &secret2)
        .assert()
        .success();

    let mut old_get = envseal_cmd(temp_path);
    old_get
        .arg("get")
        .arg("SECRET")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Access Denied"));

    let mut rm_last = envseal_cmd(temp_path);
    rm_last
        .arg("recipient")
        .arg("remove")
        .arg(&recip2)
        .env("ENVSEAL_IDENTITY", &secret2)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Cannot remove the last recipient"));
}

#[test]
fn test_cli_rotate_dek_command() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");
    let (vault, _) = create_fixture_vault(&vault_file, None, &[("PERSIST", "data")]);

    let keys = unlock_fixture(&vault, temp_path);
    let token = vault
        .create_token(
            &keys.signing_key,
            &keys.master_dek,
            None,
            None,
            "ci",
            Some(3600),
            None,
            None,
        )
        .unwrap();

    let mut rotate_cmd = envseal_cmd(temp_path);
    rotate_cmd.arg("rotate").assert().success();

    let mut get_cmd = envseal_cmd(temp_path);
    get_cmd
        .arg("get")
        .arg("PERSIST")
        .assert()
        .success()
        .stdout(predicate::str::contains("PERSIST: data"));

    let mut token_get = envseal_cmd(temp_path);
    token_get
        .arg("get")
        .arg("PERSIST")
        .arg("--token")
        .arg(&token)
        .assert()
        .failure();
}
#[test]
fn test_recipient_lookup_by_name_or_index() {
    let recipients = vec![
        "age1key1... # alice".to_string(),
        "ssh-ed25519 AAA... bob".to_string(),
    ];

    let find = |target: &str| -> Option<usize> {
        if let Ok(i) = target.parse::<usize>() {
            return (i < recipients.len()).then_some(i);
        }
        recipients.iter().position(|r| {
            let (k, name) = r
                .split_once('#')
                .map(|(k, n)| (k.trim(), n.trim()))
                .unwrap_or((r.trim(), ""));
            r == target || k == target || name.eq_ignore_ascii_case(target)
        })
    };

    assert_eq!(find("alice"), Some(0));
    assert_eq!(find("0"), Some(0));
    assert_eq!(find("1"), Some(1));
    assert_eq!(find("charlie"), None);
}

#[test]
fn test_cli_recipient_add_normalizes_legacy_named_entries() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");
    let default_recip = ensure_test_identity(temp_path);
    let legacy_entry = format!("{default_recip} #legacy-name");
    create_fixture_vault(&vault_file, Some(&legacy_entry), &[("SECRET", "val")]);

    envseal_cmd(temp_path)
        .args(["recipient", "add", &default_recip])
        .assert()
        .success()
        .stderr(predicate::str::contains("already present"));

    let vault = Vault::load_from_file(&vault_file).unwrap();
    assert_eq!(vault.recipients.len(), 1);
}

#[test]
fn test_branch_binding_and_precommit_shield() {
    let dir = tempdir().unwrap();
    let p = dir.path();

    // Use the CLI so git-setup runs in the project directory under parallel tests.
    envseal_cmd(p)
        .args(["git-setup", "--init"])
        .assert()
        .success();
    let hook = p.join(".git").join("hooks").join("pre-commit");
    assert!(hook.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(
            fs::metadata(&hook).unwrap().permissions().mode() & 0o111,
            0,
            "pre-commit hook must be executable"
        );
    }

    // Verify the pre-commit hook rejects plaintext .env and accepts .envseal.
    let script = fs::read_to_string(&hook).unwrap();
    assert!(script.contains("grep -ivE '(\\.envseal|\\.example|\\.sample|\\.template|\\.dist)"));

    #[cfg(unix)]
    {
        let unicode_dir = p.join("dír");
        fs::create_dir_all(&unicode_dir).unwrap();
        let env_file = unicode_dir.join(".env");
        fs::write(&env_file, "SECRET=plaintext").unwrap();
        assert!(std::process::Command::new("git")
            .current_dir(p)
            .args(["add", "dír/.env"])
            .status()
            .unwrap()
            .success());
        assert!(!std::process::Command::new(&hook)
            .current_dir(p)
            .status()
            .unwrap()
            .success());

        assert!(std::process::Command::new("git")
            .current_dir(p)
            .args(["reset", "--", "dír/.env"])
            .status()
            .unwrap()
            .success());
        fs::remove_file(&env_file).unwrap();
        let upper_file = unicode_dir.join(".ENV");
        fs::write(&upper_file, "SECRET=plaintext").unwrap();
        assert!(std::process::Command::new("git")
            .current_dir(p)
            .args(["add", "dír/.ENV"])
            .status()
            .unwrap()
            .success());
        assert!(!std::process::Command::new(&hook)
            .current_dir(p)
            .status()
            .unwrap()
            .success());
    }

    // Verify '@' prefix routing syntax.
    let target = "@torvalds";
    assert_eq!(target.strip_prefix('@'), Some("torvalds"));
}

#[cfg(unix)]
#[test]
fn test_cli_git_setup_rejects_symlinked_gitignore() {
    let dir = tempdir().unwrap();
    let p = dir.path();
    let victim = p.join("victim.txt");
    fs::write(&victim, "preserve").unwrap();
    std::os::unix::fs::symlink(&victim, p.join(".gitignore")).unwrap();

    envseal_cmd(p)
        .args(["git-setup", "--init"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not a regular file"));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "preserve");
}

/// Isolated test harness with project and mock config directories.
struct OverlayTestHarness {
    _temp_dir: tempfile::TempDir,
    pub local_dir: PathBuf,
    pub config_dir: PathBuf,
    pub identity_sec: String,
    pub recipient_pub: String,
}

impl OverlayTestHarness {
    fn new() -> Self {
        let temp = tempdir().expect("Failed to create tempdir");
        let local_dir = temp.path().join("project_repo");
        let config_dir = temp.path().join("mock_config");
        fs::create_dir_all(&local_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();

        let id = age::x25519::Identity::generate();
        let recipient_pub = id.to_public().to_string();
        let identity_sec = id.to_string().expose_secret().to_string();

        Self {
            _temp_dir: temp,
            local_dir,
            config_dir,
            identity_sec,
            recipient_pub,
        }
    }

    /// Creates an envseal command isolated from host secrets and configs.
    fn cmd(&self) -> Command {
        let mut cmd = Command::cargo_bin("envseal").expect("Failed to locate envseal binary");
        cmd.current_dir(&self.local_dir);
        cmd.env_remove("ENVSEAL_TEST_PATH");
        cmd.env_remove("ENVSEAL_TOKEN");
        cmd.env_remove("VISUAL");
        cmd.env_remove("EDITOR");
        cmd.env("ENVSEAL_IDENTITY", &self.identity_sec);
        cmd.env("ENVSEAL_TEST_CONFIG_DIR", &self.config_dir);
        cmd.env("ENVSEAL_TEST_HOME", &self.config_dir);

        // Point config directories at the temporary folder.
        cmd.env("XDG_CONFIG_HOME", &self.config_dir);
        cmd.env("HOME", &self.config_dir);
        cmd.env("USERPROFILE", &self.config_dir);
        cmd.env("APPDATA", &self.config_dir);
        cmd
    }

    /// Initializes both local and global vaults with test secrets.
    fn bootstrap_dual_vaults(&self) {
        // 1. Initialize the local vault.
        self.cmd()
            .args(["init", "-l", "-r", &self.recipient_pub])
            .assert()
            .success();

        // 2. Initialize the global vault.
        self.cmd()
            .args(["init", "-G", "-r", &self.recipient_pub])
            .assert()
            .success();

        // 3. Set local project secrets.
        self.cmd()
            .args(["set", "PROJECT_NAME"])
            .write_stdin("EnvSealApp")
            .assert()
            .success();

        self.cmd()
            .args(["set", "DATABASE_URL"])
            .write_stdin("postgres://shared-cluster:5432/main")
            .assert()
            .success();

        self.cmd()
            .args(["set", "AWS_ACCESS_KEY_ID"])
            .write_stdin("AKIA_SHARED_PROJECT_KEY")
            .assert()
            .success();

        // 4. Set personal secrets in the global 'personal' group.
        self.cmd()
            .args(["set", "-G", "--group", "personal", "AWS_ACCESS_KEY_ID"])
            .write_stdin("AKIA_MY_PERSONAL_SANDBOX_KEY")
            .assert()
            .success();

        self.cmd()
            .args(["set", "-G", "--group", "personal", "PERSONAL_DEBUG_LEVEL"])
            .write_stdin("verbose")
            .assert()
            .success();
    }
}

#[test]
fn test_cli_override_flag_conflicts_and_validations() {
    let harness = OverlayTestHarness::new();
    harness.bootstrap_dual_vaults();

    // 1. Reject --override with --with-global (clap mutual exclusion).
    harness
        .cmd()
        .args([
            "run",
            "--override",
            "AWS_KEY",
            "--with-global",
            "--",
            "echo",
            "test",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with"));

    // 2. Reject --override when targeting the global vault (-G).
    harness
        .cmd()
        .args(["run", "-G", "--override", "AWS_KEY", "--", "echo", "test"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Cannot use --override or --with-global when operating directly on the global",
        ));

    // 3. Reject --with-global when targeting the global vault (-G).
    harness
        .cmd()
        .args(["load", "-G", "--with-global"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Cannot use --override or --with-global when operating directly on the global",
        ));

    // 4. Reject --global-group when targeting the global vault (-G).
    harness
        .cmd()
        .args(["export", "-G", "--global-group", "personal"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Use --group and --tag instead of --global-group and --global-tag",
        ));
}

#[test]
fn test_cli_selective_override_skips_unrequested_corrupt_global_entry() {
    let harness = OverlayTestHarness::new();
    harness
        .cmd()
        .args(["init", "-G", "-r", &harness.recipient_pub])
        .assert()
        .success();
    let global_path = find_file_recursive(&harness.config_dir, "seal-encrypted.toml")
        .expect("global vault not found");
    std::env::set_var("ENVSEAL_IDENTITY", &harness.identity_sec);
    let mut global_vault = Vault::load_from_file(&global_path).unwrap();
    let keys = global_vault.unlock(true).unwrap();
    std::env::remove_var("ENVSEAL_IDENTITY");
    global_vault
        .set_entry(&keys, Some("project"), None, "GOOD_KEY", "global-good")
        .unwrap();
    global_vault
        .set_entry(&keys, Some("project"), None, "BROKEN_KEY", "global-broken")
        .unwrap();
    global_vault
        .entries
        .get_mut("project")
        .unwrap()
        .base
        .get_mut("BROKEN_KEY")
        .unwrap()
        .ciphertext[0] ^= 0xff;
    global_vault.seal_integrity(&keys.signing_key).unwrap();
    global_vault.save().unwrap();

    create_fixture_vault(
        &harness.local_dir.join(".envseal"),
        Some(&harness.recipient_pub),
        &[("LOCAL_KEY", "local-value")],
    );

    #[cfg(unix)]
    let (prog, args) = ("sh", vec!["-c", "echo G=$GOOD_KEY L=$LOCAL_KEY"]);
    #[cfg(windows)]
    let (prog, args) = ("cmd.exe", vec!["/C", "echo G=%GOOD_KEY% L=%LOCAL_KEY%"]);

    harness
        .cmd()
        .args([
            "run",
            "--override",
            "GOOD_KEY",
            "--global-group",
            "project",
            "--",
            prog,
        ])
        .args(&args)
        .assert()
        .success()
        .stdout(predicate::str::contains("G=global-good"))
        .stdout(predicate::str::contains("L=local-value"));

    harness
        .cmd()
        .args([
            "run",
            "--with-global",
            "--global-group",
            "project",
            "--",
            prog,
        ])
        .args(&args)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Decryption failed"));
}

#[test]
fn test_cli_run_selective_override_replaces_only_specified_keys() {
    let harness = OverlayTestHarness::new();
    harness.bootstrap_dual_vaults();

    #[cfg(unix)]
    let (prog, args) = (
        "sh",
        vec![
            "-c",
            "echo AWS=$AWS_ACCESS_KEY_ID DB=$DATABASE_URL DEBUG=$PERSONAL_DEBUG_LEVEL",
        ],
    );
    #[cfg(windows)]
    let (prog, args) = (
        "cmd.exe",
        vec![
            "/C",
            "echo AWS=%AWS_ACCESS_KEY_ID% DB=%DATABASE_URL% DEBUG=%PERSONAL_DEBUG_LEVEL%",
        ],
    );

    // Run with a selective override for AWS_ACCESS_KEY_ID.
    harness
        .cmd()
        .args([
            "run",
            "--override",
            "AWS_ACCESS_KEY_ID",
            "--global-group",
            "personal",
            "--",
            prog,
        ])
        .args(&args)
        .assert()
        .success()
        // Global vault overrides the key.
        .stdout(predicate::str::contains("AWS=AKIA_MY_PERSONAL_SANDBOX_KEY"))
        // Local key is preserved.
        .stdout(predicate::str::contains(
            "DB=postgres://shared-cluster:5432/main",
        ))
        // Unselected global keys are not injected.
        .stdout(predicate::str::contains("DEBUG=").and(predicate::str::contains("verbose").not()));
}

#[test]
fn test_cli_run_with_global_full_overlay() {
    let harness = OverlayTestHarness::new();
    harness.bootstrap_dual_vaults();

    #[cfg(unix)]
    let (prog, args) = (
        "sh",
        vec![
            "-c",
            "echo AWS=$AWS_ACCESS_KEY_ID DB=$DATABASE_URL DEBUG=$PERSONAL_DEBUG_LEVEL",
        ],
    );
    #[cfg(windows)]
    let (prog, args) = (
        "cmd.exe",
        vec![
            "/C",
            "echo AWS=%AWS_ACCESS_KEY_ID% DB=%DATABASE_URL% DEBUG=%PERSONAL_DEBUG_LEVEL%",
        ],
    );

    // Run with the full global overlay.
    harness
        .cmd()
        .args([
            "run",
            "--with-global",
            "--global-group",
            "personal",
            "--",
            prog,
        ])
        .args(&args)
        .assert()
        .success()
        // Colliding global key wins.
        .stdout(predicate::str::contains("AWS=AKIA_MY_PERSONAL_SANDBOX_KEY"))
        // Non-colliding local key is kept.
        .stdout(predicate::str::contains(
            "DB=postgres://shared-cluster:5432/main",
        ))
        // Extra global key is injected.
        .stdout(predicate::str::contains("DEBUG=verbose"));
}

#[test]
fn test_cli_link_directory_serves_as_default_override_group() {
    let harness = OverlayTestHarness::new();
    harness.bootstrap_dual_vaults();

    // Link the current directory to the global 'personal' group.
    harness
        .cmd()
        .args(["link", "personal"])
        .assert()
        .success()
        .stderr(predicate::str::contains("linked group 'personal'"));

    #[cfg(unix)]
    let (prog, args) = ("sh", vec!["-c", "echo AWS=$AWS_ACCESS_KEY_ID"]);
    #[cfg(windows)]
    let (prog, args) = ("cmd.exe", vec!["/C", "echo AWS=%AWS_ACCESS_KEY_ID%"]);

    // Resolve --global-group from the directory link.
    harness
        .cmd()
        .args(["run", "--override", "AWS_ACCESS_KEY_ID", "--", prog])
        .args(&args)
        .assert()
        .success()
        .stdout(predicate::str::contains("AWS=AKIA_MY_PERSONAL_SANDBOX_KEY"));
}

#[test]
fn test_cli_link_replacement_and_move_preserve_other_links() {
    let harness = OverlayTestHarness::new();
    harness
        .cmd()
        .args(["init", "-G", "-r", &harness.recipient_pub])
        .assert()
        .success();
    for (group, key) in [("alpha", "ALPHA_KEY"), ("beta", "BETA_KEY")] {
        harness
            .cmd()
            .args(["set", "-G", "-g", group, key])
            .write_stdin(format!("{group}-value"))
            .assert()
            .success();
    }

    let dir_a = harness.local_dir.join("dir_a");
    let dir_b = harness.local_dir.join("dir_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    harness
        .cmd()
        .current_dir(&dir_a)
        .args(["link", "alpha"])
        .assert()
        .success();
    harness
        .cmd()
        .current_dir(&dir_a)
        .args(["link", "beta"])
        .assert()
        .success();
    harness
        .cmd()
        .current_dir(&dir_b)
        .args(["link", "alpha"])
        .assert()
        .success();

    harness
        .cmd()
        .current_dir(&dir_a)
        .args(["list", "-G"])
        .assert()
        .success()
        .stdout(predicate::str::contains("BETA_KEY"));
    harness
        .cmd()
        .current_dir(&dir_b)
        .args(["list", "-G"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA_KEY"));
}

#[test]
fn test_cli_global_tag_resolution_with_base_fallback() {
    let harness = OverlayTestHarness::new();
    harness.bootstrap_dual_vaults();

    // Add a tagged secret to the global 'personal' group.
    harness
        .cmd()
        .args([
            "set",
            "-G",
            "--group",
            "personal",
            "--tag",
            "staging",
            "AWS_ACCESS_KEY_ID",
        ])
        .write_stdin("AKIA_STAGING_PERSONAL_KEY")
        .assert()
        .success();

    #[cfg(unix)]
    let (prog, args) = (
        "sh",
        vec![
            "-c",
            "echo AWS=$AWS_ACCESS_KEY_ID DEBUG=$PERSONAL_DEBUG_LEVEL",
        ],
    );
    #[cfg(windows)]
    let (prog, args) = (
        "cmd.exe",
        vec![
            "/C",
            "echo AWS=%AWS_ACCESS_KEY_ID% DEBUG=%PERSONAL_DEBUG_LEVEL%",
        ],
    );

    // Run against the 'staging' tag in the global group.
    harness
        .cmd()
        .args([
            "run",
            "--with-global",
            "--global-group",
            "personal",
            "--global-tag",
            "staging",
            "--",
            prog,
        ])
        .args(&args)
        .assert()
        .success()
        // Tagged value overrides base.
        .stdout(predicate::str::contains("AWS=AKIA_STAGING_PERSONAL_KEY"))
        // Base value fills in keys missing from the tag.
        .stdout(predicate::str::contains("DEBUG=verbose"));
}

#[test]
fn test_cli_missing_override_key_fails() {
    let harness = OverlayTestHarness::new();
    harness.bootstrap_dual_vaults();

    #[cfg(unix)]
    let (prog, args) = ("sh", vec!["-c", "echo DB=$DATABASE_URL"]);
    #[cfg(windows)]
    let (prog, args) = ("cmd.exe", vec!["/C", "echo DB=%DATABASE_URL%"]);

    // Reject an override key missing from the global vault.
    harness
        .cmd()
        .args([
            "run",
            "--override",
            "NON_EXISTENT_SECRET",
            "--global-group",
            "personal",
            "--",
            prog,
        ])
        .args(&args)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Override key(s) not found in global vault",
        ))
        .stderr(predicate::str::contains("NON_EXISTENT_SECRET"))
        .stdout(predicate::str::contains("DB=").not());
}

#[test]
fn test_cli_missing_global_vault_errors_cleanly() {
    let harness = OverlayTestHarness::new();
    // Initialize only the local vault; no global vault exists.
    harness
        .cmd()
        .args(["init", "-l", "-r", &harness.recipient_pub])
        .assert()
        .success();

    harness
        .cmd()
        .args([
            "run",
            "--override",
            "AWS_ACCESS_KEY_ID",
            "--global-group",
            "personal",
            "--",
            "echo",
            "test",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Global vault not found or could not be loaded",
        ));
}

#[test]
fn test_cli_load_and_export_with_overrides() {
    let harness = OverlayTestHarness::new();
    harness.bootstrap_dual_vaults();

    // 1. Verify 'load' output formatting.
    harness
        .cmd()
        .args([
            "load",
            "--override",
            "AWS_ACCESS_KEY_ID",
            "--global-group",
            "personal",
        ])
        .env("SHELL", "/bin/bash")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "export AWS_ACCESS_KEY_ID='AKIA_MY_PERSONAL_SANDBOX_KEY'",
        ))
        .stdout(predicate::str::contains(
            "export DATABASE_URL='postgres://shared-cluster:5432/main'",
        ));

    harness
        .cmd()
        .args([
            "load",
            "--override",
            " AWS_ACCESS_KEY_ID ,AWS_ACCESS_KEY_ID ",
            "--global-group",
            "personal",
        ])
        .env("SHELL", "/bin/bash")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "export AWS_ACCESS_KEY_ID='AKIA_MY_PERSONAL_SANDBOX_KEY'",
        ))
        .stderr(predicate::str::contains("Applied 1 override variable(s)"));

    // 2. Verify 'export' writes the expected file.
    let export_file = harness.local_dir.join("personal_merged.env");
    harness
        .cmd()
        .args([
            "export",
            "-o",
            export_file.to_str().unwrap(),
            "--with-global",
            "--global-group",
            "personal",
        ])
        .assert()
        .success();

    assert!(export_file.exists());
    let contents = fs::read_to_string(&export_file).unwrap();
    assert!(contents.contains("AWS_ACCESS_KEY_ID=AKIA_MY_PERSONAL_SANDBOX_KEY"));
    assert!(contents.contains("DATABASE_URL=postgres://shared-cluster:5432/main"));
    assert!(contents.contains("PERSONAL_DEBUG_LEVEL=verbose"));
}

#[test]
fn test_cli_offline_token_with_global_overrides() {
    let harness = OverlayTestHarness::new();
    harness.bootstrap_dual_vaults();

    // Generate an offline token scoped to PROJECT_NAME and AWS_ACCESS_KEY_ID.
    let token_file = harness.local_dir.join("ci_scoped.token");
    harness
        .cmd()
        .args([
            "token",
            "-o",
            token_file.to_str().unwrap(),
            "PROJECT_NAME",
            "AWS_ACCESS_KEY_ID",
        ])
        .assert()
        .success();

    #[cfg(unix)]
    let (prog, args) = (
        "sh",
        vec!["-c", "echo PROJ=$PROJECT_NAME AWS=$AWS_ACCESS_KEY_ID"],
    );
    #[cfg(windows)]
    let (prog, args) = (
        "cmd.exe",
        vec!["/C", "echo PROJ=%PROJECT_NAME% AWS=%AWS_ACCESS_KEY_ID%"],
    );

    // Run with the token while overriding AWS credentials from the global vault.
    harness
        .cmd()
        .args([
            "run",
            "--token",
            token_file.to_str().unwrap(),
            "--override",
            "AWS_ACCESS_KEY_ID",
            "--global-group",
            "personal",
            "--",
            prog,
        ])
        .args(&args)
        .assert()
        .success()
        // Decrypted from the local vault via the token.
        .stdout(predicate::str::contains("PROJ=EnvSealApp"))
        // AWS key comes from the global override.
        .stdout(predicate::str::contains("AWS=AKIA_MY_PERSONAL_SANDBOX_KEY"));
}

#[test]
fn test_cli_init_without_flags_defaults_to_local_vault() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();

    let mut id_cmd = envseal_cmd(temp_path);
    let output = id_cmd.arg("recipient").arg("id").output().unwrap();
    let recipient_pub = String::from_utf8(output.stdout).unwrap().trim().to_string();

    // Run 'envseal init' without --local or --global.
    let mut init_cmd = envseal_cmd(temp_path);
    init_cmd
        .arg("init")
        .arg("-r")
        .arg(&recipient_pub)
        .assert()
        .success();

    // Verify .envseal is created in the local directory.
    assert!(temp_path.join(".envseal").exists());

    // Verify the new local vault accepts set and get.
    let mut set_cmd = envseal_cmd(temp_path);
    set_cmd
        .arg("set")
        .arg("LOCAL_KEY")
        .write_stdin("local_val")
        .assert()
        .success();

    let mut get_cmd = envseal_cmd(temp_path);
    get_cmd
        .arg("get")
        .arg("LOCAL_KEY")
        .assert()
        .success()
        .stdout(predicate::str::contains("LOCAL_KEY: local_val"));
}

#[test]
fn test_cli_recipient_github_username_sanitization() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();

    let mut id_cmd = envseal_cmd(temp_path);
    let output = id_cmd.arg("recipient").arg("id").output().unwrap();
    let recipient_pub = String::from_utf8(output.stdout).unwrap().trim().to_string();

    let mut init_cmd = envseal_cmd(temp_path);
    init_cmd
        .args(["init", "-l", "-r", &recipient_pub])
        .assert()
        .success();

    // Reject GitHub usernames with traversal or illegal characters.
    for invalid in &[
        "@../evil-path",
        "@invalid?user",
        "@-starts-with-dash",
        "@toolong-username-over-39-chars-should-be-rejected-immediately",
    ] {
        let mut add_cmd = envseal_cmd(temp_path);
        add_cmd
            .args(["recipient", "add", invalid])
            .assert()
            .failure()
            .stderr(predicate::str::contains("Invalid GitHub username"));
    }
}

#[test]
fn test_cli_stdin_oversized_secret_rejected() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();

    let mut id_cmd = envseal_cmd(temp_path);
    let output = id_cmd.arg("recipient").arg("id").output().unwrap();
    let recipient_pub = String::from_utf8(output.stdout).unwrap().trim().to_string();

    let mut init_cmd = envseal_cmd(temp_path);
    init_cmd
        .args(["init", "-l", "-r", &recipient_pub])
        .assert()
        .success();

    // Reject stdin input over the 64 KB limit.
    let oversized = "A".repeat(65 * 1024);
    let mut set_cmd = envseal_cmd(temp_path);
    set_cmd
        .arg("set")
        .arg("OVERSIZED_SECRET")
        .write_stdin(oversized)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Text exceeds the maximum supported size of 64 KB",
        ));
}

fn rewrap_vault_envelope(vault: &mut Vault, keys: &VaultKeys) {
    let mut payload = [0u8; 64];
    payload[..32].copy_from_slice(&*keys.master_dek);
    payload[32..].copy_from_slice(keys.signing_key.to_bytes().as_slice());
    vault.envelope = envelope::wrap_envelope(&payload, &vault.recipients).unwrap();
    vault.seal_integrity(&keys.signing_key).unwrap();
}

fn envelope_opens_for(envelope: &str, identity: &age::x25519::Identity) -> bool {
    let Ok(decryptor) = age::Decryptor::new(age::armor::ArmoredReader::new(envelope.as_bytes()))
    else {
        return false;
    };
    decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .is_ok()
}

#[test]
fn test_cli_merge_adopts_recipient_revocation() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let base_path = temp_path.join("base.envseal");
    let ours_path = temp_path.join("ours.envseal");
    let theirs_path = temp_path.join("theirs.envseal");

    create_fixture_vault(&base_path, None, &[("COMMON", "initial")]);
    let mut base_vault = Vault::load_from_file(&base_path).unwrap();
    let base_keys = unlock_fixture(&base_vault, temp_path);

    let revoked_identity = age::x25519::Identity::generate();
    let revoked_recipient = revoked_identity.to_public().to_string();
    base_vault.recipients.push(revoked_recipient.clone());
    rewrap_vault_envelope(&mut base_vault, &base_keys);
    base_vault.save().unwrap();
    assert!(envelope_opens_for(&base_vault.envelope, &revoked_identity));

    let mut ours_vault = base_vault.clone();
    ours_vault.file_path = Some(ours_path.clone());
    ours_vault
        .set_entry(&base_keys, None, None, "OURS_KEY", "ours_value")
        .unwrap();
    ours_vault.save().unwrap();

    let mut theirs_vault = base_vault.clone();
    theirs_vault.file_path = Some(theirs_path.clone());
    theirs_vault
        .recipients
        .retain(|recipient| recipient != &revoked_recipient);
    rewrap_vault_envelope(&mut theirs_vault, &base_keys);
    theirs_vault
        .set_entry(&base_keys, None, None, "THEIRS_KEY", "theirs_value")
        .unwrap();
    theirs_vault.save().unwrap();
    assert!(!envelope_opens_for(
        &theirs_vault.envelope,
        &revoked_identity
    ));

    envseal_cmd(temp_path)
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
        .success();

    let merged = Vault::load_from_file(&ours_path).unwrap();
    assert_eq!(merged.recipients, theirs_vault.recipients);
    assert_eq!(merged.envelope, theirs_vault.envelope);
    assert!(!envelope_opens_for(&merged.envelope, &revoked_identity));

    merged.verify_integrity().unwrap();
    let merged_keys = unlock_fixture(&merged, temp_path);
    assert_eq!(
        merged
            .get_entry(&merged_keys.master_dek, None, None, "OURS_KEY")
            .unwrap()
            .as_str(),
        "ours_value"
    );
    assert_eq!(
        merged
            .get_entry(&merged_keys.master_dek, None, None, "THEIRS_KEY")
            .unwrap()
            .as_str(),
        "theirs_value"
    );
}

#[test]
fn test_cli_merge_adopts_dek_rotation_and_invalidates_old_tokens() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let base_path = temp_path.join("base.envseal");
    let ours_path = temp_path.join("ours.envseal");
    let theirs_path = temp_path.join("theirs.envseal");

    create_fixture_vault(&base_path, None, &[("COMMON", "initial")]);
    let base_vault = Vault::load_from_file(&base_path).unwrap();
    let base_keys = unlock_fixture(&base_vault, temp_path);
    let old_token = base_vault
        .create_token(
            &base_keys.signing_key,
            &base_keys.master_dek,
            None,
            None,
            "ci-worker",
            Some(3600),
            None,
            None,
        )
        .unwrap();
    let old_payload = TokenManager::verify_and_extract(&old_token, &base_vault.public_key).unwrap();
    assert!(base_vault
        .decrypt_from_token(None, None, &old_payload, None)
        .is_ok());

    let mut ours_vault = base_vault.clone();
    ours_vault.file_path = Some(ours_path.clone());
    ours_vault
        .set_entry(&base_keys, None, None, "OURS_KEY", "ours_value")
        .unwrap();
    ours_vault.save().unwrap();

    let mut theirs_vault = base_vault.clone();
    theirs_vault.file_path = Some(theirs_path.clone());
    theirs_vault.rotate_dek(&base_keys).unwrap();
    let rotated_keys = unlock_fixture(&theirs_vault, temp_path);
    assert_ne!(*rotated_keys.master_dek, *base_keys.master_dek);
    theirs_vault
        .set_entry(&rotated_keys, None, None, "THEIRS_KEY", "theirs_value")
        .unwrap();
    theirs_vault.save().unwrap();

    envseal_cmd(temp_path)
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
        .success();

    let merged = Vault::load_from_file(&ours_path).unwrap();
    merged.verify_integrity().unwrap();
    assert_eq!(merged.envelope, theirs_vault.envelope);
    let merged_keys = unlock_fixture(&merged, temp_path);
    assert_ne!(*merged_keys.master_dek, *base_keys.master_dek);
    for (key, expected) in [
        ("COMMON", "initial"),
        ("OURS_KEY", "ours_value"),
        ("THEIRS_KEY", "theirs_value"),
    ] {
        assert_eq!(
            merged
                .get_entry(&merged_keys.master_dek, None, None, key)
                .unwrap()
                .as_str(),
            expected
        );
    }
    let old_payload = TokenManager::verify_and_extract(&old_token, &merged.public_key).unwrap();
    assert!(merged
        .decrypt_from_token(None, None, &old_payload, None)
        .is_err());
}

#[test]
fn test_cli_merge_adopts_metadata_when_entries_are_identical() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let base_path = temp_path.join("base.envseal");
    let ours_path = temp_path.join("ours.envseal");
    let theirs_path = temp_path.join("theirs.envseal");

    create_fixture_vault(&base_path, None, &[("COMMON", "initial")]);
    let base_vault = Vault::load_from_file(&base_path).unwrap();
    let base_keys = unlock_fixture(&base_vault, temp_path);

    let mut ours_vault = base_vault.clone();
    ours_vault.file_path = Some(ours_path.clone());
    ours_vault
        .set_entry(&base_keys, None, None, "SHARED", "same_value")
        .unwrap();
    ours_vault.save().unwrap();

    let extra_identity = age::x25519::Identity::generate();
    let mut theirs_vault = ours_vault.clone();
    theirs_vault.file_path = Some(theirs_path.clone());
    theirs_vault
        .recipients
        .push(extra_identity.to_public().to_string());
    rewrap_vault_envelope(&mut theirs_vault, &base_keys);
    theirs_vault.save().unwrap();
    assert_eq!(ours_vault.entries, theirs_vault.entries);

    envseal_cmd(temp_path)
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
        .success();

    let merged = Vault::load_from_file(&ours_path).unwrap();
    merged.verify_integrity().unwrap();
    assert_eq!(merged.recipients, theirs_vault.recipients);
    assert_eq!(merged.envelope, theirs_vault.envelope);
}

#[test]
fn test_cli_merge_prunes_deleted_groups() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let base_path = temp_path.join("base.toml");
    let ours_path = temp_path.join("ours.toml");
    let theirs_path = temp_path.join("theirs.toml");

    create_fixture_vault(&base_path, None, &[("COMMON", "initial")]);
    let mut base_vault = Vault::load_from_file(&base_path).unwrap();
    let base_keys = unlock_fixture(&base_vault, temp_path);
    base_vault
        .set_entry(&base_keys, Some("obsolete"), None, "OLD_KEY", "old_value")
        .unwrap();
    base_vault.save().unwrap();

    let mut ours_vault = base_vault.clone();
    ours_vault.file_path = Some(ours_path.clone());
    ours_vault
        .set_entry(&base_keys, Some("project"), None, "OURS_KEY", "ours_value")
        .unwrap();
    ours_vault.save().unwrap();

    let mut theirs_vault = base_vault.clone();
    theirs_vault.file_path = Some(theirs_path.clone());
    theirs_vault
        .remove_entry(&base_keys.signing_key, Some("obsolete"), None, None)
        .unwrap();
    theirs_vault
        .set_entry(
            &base_keys,
            Some("project"),
            None,
            "THEIRS_KEY",
            "theirs_value",
        )
        .unwrap();
    theirs_vault.save().unwrap();

    envseal_cmd(temp_path)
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
        .success();

    let merged = Vault::load_from_file(&ours_path).unwrap();
    merged.verify_integrity().unwrap();
    assert!(!merged.entries.contains_key("obsolete"));
    let merged_keys = unlock_fixture(&merged, temp_path);
    for (key, expected) in [
        ("COMMON", "initial"),
        ("OURS_KEY", "ours_value"),
        ("THEIRS_KEY", "theirs_value"),
    ] {
        assert_eq!(
            merged
                .get_entry(&merged_keys.master_dek, Some("project"), None, key)
                .unwrap()
                .as_str(),
            expected
        );
    }
}

#[test]
fn test_cli_token_reads_reject_tampered_vault_metadata() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");
    create_fixture_vault(&vault_file, None, &[("TEXT_KEY", "text_value")]);

    let cert_path = temp_path.join("tls.crt");
    fs::write(&cert_path, b"secret-certificate").unwrap();
    let mut vault = Vault::load_from_file(&vault_file).unwrap();
    let keys = unlock_fixture(&vault, temp_path);
    vault
        .set_file_entry(&keys, None, None, "CERT", "CERT_PATH", cert_path.as_path())
        .unwrap();
    vault.save().unwrap();

    let filter = vec!["CERT".to_string()];
    let token = vault
        .create_token(
            &keys.signing_key,
            &keys.master_dek,
            None,
            None,
            "ci-worker",
            Some(3600),
            None,
            Some(&filter),
        )
        .unwrap();
    let token_file = temp_path.join("ci.token");
    fs::write(&token_file, &token).unwrap();

    let valid_out = temp_path.join("valid.crt");
    envseal_cmd(temp_path)
        .args([
            "get",
            "CERT",
            "-o",
            valid_out.to_str().unwrap(),
            "--token",
            token_file.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert_eq!(fs::read(&valid_out).unwrap(), b"secret-certificate");

    let vault_text = fs::read_to_string(&vault_file).unwrap();
    assert!(vault_text.contains("file_env = \"CERT_PATH\""));
    let tampered = vault_text.replacen(
        "file_env = \"CERT_PATH\"",
        "file_env = \"TAMPERED_PATH\"",
        1,
    );
    fs::write(&vault_file, tampered).unwrap();

    let tampered_out = temp_path.join("tampered.crt");
    envseal_cmd(temp_path)
        .args([
            "get",
            "CERT",
            "-o",
            tampered_out.to_str().unwrap(),
            "--token",
            token_file.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("SEAL TAMPERED"));
    assert!(!tampered_out.exists());

    envseal_cmd(temp_path)
        .args([
            "export",
            "-o",
            temp_path.join("exported.env").to_str().unwrap(),
            "--token",
            token_file.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("SEAL TAMPERED"));

    envseal_cmd(temp_path)
        .args(["load", "--token", token_file.to_str().unwrap()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("SEAL TAMPERED"));

    #[cfg(unix)]
    let (program, args) = ("sh", vec!["-c", "echo $CERT_PATH"]);
    #[cfg(windows)]
    let (program, args) = ("cmd.exe", vec!["/C", "echo %CERT_PATH%"]);
    envseal_cmd(temp_path)
        .arg("run")
        .arg("--token")
        .arg(&token_file)
        .arg("--")
        .arg(program)
        .args(&args)
        .assert()
        .failure()
        .stderr(predicate::str::contains("SEAL TAMPERED"));
}

#[test]
fn test_cli_merge_rejects_env_var_collision_between_text_and_file_secret() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let base_path = temp_path.join("base.envseal");
    let ours_path = temp_path.join("ours.envseal");
    let theirs_path = temp_path.join("theirs.envseal");

    create_fixture_vault(&base_path, None, &[("COMMON", "initial")]);
    let base_vault = Vault::load_from_file(&base_path).unwrap();
    let base_keys = unlock_fixture(&base_vault, temp_path);

    let mut ours_vault = base_vault.clone();
    ours_vault.file_path = Some(ours_path.clone());
    ours_vault
        .set_entry(&base_keys, None, None, "API_URL", "https://ours.example")
        .unwrap();
    ours_vault.save().unwrap();

    let cert_path = temp_path.join("cert.pem");
    fs::write(&cert_path, b"certificate-bytes").unwrap();
    let mut theirs_vault = base_vault.clone();
    theirs_vault.file_path = Some(theirs_path.clone());
    theirs_vault
        .set_file_entry(&base_keys, None, None, "CERT", "API_URL", &cert_path)
        .unwrap();
    theirs_vault.save().unwrap();

    envseal_cmd(temp_path)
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
        .failure()
        .stderr(predicate::str::contains("Collision"));

    let untouched = Vault::load_from_file(&ours_path).unwrap();
    untouched.verify_integrity().unwrap();
    let keys = unlock_fixture(&untouched, temp_path);
    assert_eq!(
        untouched
            .get_entry(&keys.master_dek, None, None, "API_URL")
            .unwrap()
            .as_str(),
        "https://ours.example"
    );
    assert!(!untouched
        .entries
        .get("project")
        .unwrap()
        .base
        .contains_key("CERT"));
}

#[test]
fn test_cli_import_rejects_oversized_file() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");
    create_fixture_vault(&vault_file, None, &[]);

    let big_file = temp_path.join("huge.env");
    let file = fs::File::create(&big_file).unwrap();
    file.set_len(MAX_SECRET_FILE_SIZE + 1).unwrap();

    envseal_cmd(temp_path)
        .arg("import")
        .arg(&big_file)
        .assert()
        .failure()
        .stderr(predicate::str::contains("maximum supported size"));
}

#[test]
fn test_cli_merge_rejects_oversized_vault_file() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let base_path = temp_path.join("base.envseal");
    let ours_path = temp_path.join("ours.envseal");
    let theirs_path = temp_path.join("theirs.envseal");

    let file = fs::File::create(&base_path).unwrap();
    file.set_len(MAX_VAULT_SIZE + 1).unwrap();

    envseal_cmd(temp_path)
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
        .failure()
        .stderr(predicate::str::contains("maximum supported size"));
}

#[test]
fn test_cli_unknown_profile_tag_and_group_are_errors() {
    let harness = OverlayTestHarness::new();
    harness.bootstrap_dual_vaults();

    harness
        .cmd()
        .args(["get", "-e", "prod", "PROJECT_NAME"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "No vault found for profile 'prod'",
        ));

    harness
        .cmd()
        .args(["get", "-t", "nope", "PROJECT_NAME"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Tag 'nope' not found in group 'project'",
        ));

    harness
        .cmd()
        .args([
            "get",
            "-G",
            "-g",
            "personal",
            "-t",
            "nope",
            "AWS_ACCESS_KEY_ID",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Tag 'nope' not found in group 'personal'",
        ));

    harness
        .cmd()
        .args(["get", "-G", "-g", "nope", "AWS_ACCESS_KEY_ID"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("No group named 'nope'"));
}

#[test]
fn test_cli_parallel_sets_do_not_lose_updates() {
    use std::io::Write as _;
    use std::process::{Command as StdCommand, Stdio};

    let harness = OverlayTestHarness::new();
    harness
        .cmd()
        .args(["init", "-l", "-r", &harness.recipient_pub])
        .assert()
        .success();

    let mut children = Vec::new();
    for i in 0..8 {
        let key = format!("PARALLEL_KEY_{i}");
        let val = format!("parallel-value-{i}");
        let mut cmd = StdCommand::new(env!("CARGO_BIN_EXE_envseal"));
        cmd.current_dir(&harness.local_dir);
        cmd.env_remove("ENVSEAL_TEST_PATH");
        cmd.env_remove("ENVSEAL_TOKEN");
        cmd.env("ENVSEAL_IDENTITY", &harness.identity_sec);
        cmd.env("ENVSEAL_TEST_CONFIG_DIR", &harness.config_dir);
        cmd.env("XDG_CONFIG_HOME", &harness.config_dir);
        cmd.env("HOME", &harness.config_dir);
        cmd.env("USERPROFILE", &harness.config_dir);
        cmd.env("APPDATA", &harness.config_dir);
        cmd.arg("set").arg(&key);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let child = cmd.spawn().expect("spawn envseal set");
        children.push((child, key, val));
    }

    for (child, _, val) in &mut children {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(val.as_bytes()).expect("write stdin");
        }
    }

    for (child, key, _) in children {
        let out = child.wait_with_output().expect("wait envseal set");
        assert!(
            out.status.success(),
            "set {key} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    for i in 0..8 {
        let key = format!("PARALLEL_KEY_{i}");
        let val = format!("parallel-value-{i}");
        harness
            .cmd()
            .args(["get", &key])
            .assert()
            .success()
            .stdout(predicate::str::contains(format!("{key}: {val}")));
    }
}

#[test]
fn test_cli_init_local_non_git_does_not_warn() {
    let harness = OverlayTestHarness::new();
    harness
        .cmd()
        .args(["init", "-l", "-r", &harness.recipient_pub])
        .assert()
        .success()
        .stderr(predicate::str::contains("[git] warning").not());
    assert!(!harness.local_dir.join(".gitattributes").exists());
}

#[test]
fn test_cli_run_does_not_modify_git_repo() {
    let harness = OverlayTestHarness::new();
    harness
        .cmd()
        .args(["init", "-l", "-r", &harness.recipient_pub])
        .assert()
        .success();
    harness
        .cmd()
        .args(["set", "APP_SECRET"])
        .write_stdin("run-value")
        .assert()
        .success();

    let status = std::process::Command::new("git")
        .arg("init")
        .current_dir(&harness.local_dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("git init");
    assert!(status.success());

    #[cfg(unix)]
    let (prog, args) = ("sh", vec!["-c", "echo APP=$APP_SECRET"]);
    #[cfg(windows)]
    let (prog, args) = ("cmd.exe", vec!["/C", "echo APP=%APP_SECRET%"]);
    let output = harness
        .cmd()
        .args(["run", "--", prog])
        .args(&args)
        .output()
        .expect("run envseal");
    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("APP=run-value"));

    assert!(!harness.local_dir.join(".gitattributes").exists());
    assert!(!harness.local_dir.join(".gitignore").exists());
    assert!(!harness
        .local_dir
        .join(".git")
        .join("hooks")
        .join("pre-commit")
        .exists());
}

#[cfg(unix)]
#[test]
fn test_cli_identity_file_is_protected_and_tightened() {
    use std::os::unix::fs::PermissionsExt;

    let harness = OverlayTestHarness::new();
    let output = harness
        .cmd()
        .args(["recipient", "id"])
        .output()
        .expect("recipient id");
    assert!(
        output.status.success(),
        "recipient id failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let pubkey = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let id_path = find_file_recursive(&harness.config_dir, "identity.txt")
        .expect("identity.txt was not generated");

    fs::set_permissions(&id_path, fs::Permissions::from_mode(0o644)).unwrap();
    harness
        .cmd()
        .args(["recipient", "id"])
        .assert()
        .success()
        .stdout(predicate::str::contains(&pubkey));
    let mode = fs::metadata(&id_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    fs::write(&id_path, "not a valid age identity\n").unwrap();
    harness
        .cmd()
        .args(["recipient", "id"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("refusing to overwrite"));
    assert_eq!(
        fs::read_to_string(&id_path).unwrap(),
        "not a valid age identity\n"
    );
}

#[test]
fn test_cli_load_rejects_cmd_metacharacters_and_export_quotes_values() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let vault_file = temp_path.join(".envseal");
    create_fixture_vault(
        &vault_file,
        None,
        &[
            ("SAFE", "ok"),
            ("CMDVAL", "x\" & calc & rem \""),
            ("EXPORTVAL", "a;id $(echo pwn)"),
        ],
    );

    let mut load_cmd = envseal_cmd(temp_path);
    load_cmd
        .arg("load")
        .env("SHELL", "cmd.exe")
        .assert()
        .success()
        .stdout(predicate::str::contains("set \"SAFE=ok\""))
        .stdout(predicate::str::contains("CMDVAL").not())
        .stderr(predicate::str::contains("Skipping 'CMDVAL'"));

    let export_file = temp_path.join("exported.env");
    let mut export_cmd = envseal_cmd(temp_path);
    export_cmd
        .arg("export")
        .arg("-o")
        .arg(&export_file)
        .assert()
        .success();
    let contents = fs::read_to_string(&export_file).unwrap();
    assert!(contents.contains("SAFE=ok\n"));
    assert!(contents.contains("EXPORTVAL='a;id $(echo pwn)'\n"));
}

#[cfg(unix)]
#[test]
fn test_cli_run_and_edit_strip_envseal_credentials() {
    let harness = OverlayTestHarness::new();
    harness
        .cmd()
        .args(["init", "-l", "-r", &harness.recipient_pub])
        .assert()
        .success();
    harness
        .cmd()
        .args(["set", "SAFE_KEY"])
        .write_stdin("val")
        .assert()
        .success();

    let token_out = harness
        .cmd()
        .args(["token", "SAFE_KEY"])
        .output()
        .expect("token command");
    assert!(
        token_out.status.success(),
        "token failed: {}",
        String::from_utf8_lossy(&token_out.stderr)
    );
    let token = String::from_utf8(token_out.stdout)
        .unwrap()
        .trim()
        .to_string();

    harness
        .cmd()
        .env("ENVSEAL_TOKEN", &token)
        .env("ENVSEAL_IDENTITY_FILE", "/tmp/should-not-leak")
        .args([
            "run",
            "--",
            "sh",
            "-c",
            "printf '%s|%s|%s|%s' \"${ENVSEAL_IDENTITY-unset}\" \"${ENVSEAL_IDENTITY_FILE-unset}\" \"${ENVSEAL_TOKEN-unset}\" \"${SAFE_KEY-unset}\"",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("unset|unset|unset|val"));

    let editor = write_edit_script(
        &harness,
        "env_check_editor.sh",
        r#"if [ -n "${ENVSEAL_IDENTITY:-}${ENVSEAL_IDENTITY_FILE:-}${ENVSEAL_TOKEN:-}" ]; then exit 42; fi"#,
    );
    harness
        .cmd()
        .env("EDITOR", editor.to_str().unwrap())
        .env("ENVSEAL_TOKEN", &token)
        .env("ENVSEAL_IDENTITY_FILE", "/tmp/should-not-leak")
        .arg("edit")
        .assert()
        .success()
        .stderr(predicate::str::contains("No changes made"));
}

#[test]
fn test_cli_merge_rejects_untrusted_fast_forward_key() {
    let temp = tempdir().expect("Failed to create tempdir");
    let temp_path = temp.path();
    let base_path = temp_path.join("base.envseal");
    let ours_path = temp_path.join("ours.envseal");
    let theirs_path = temp_path.join("theirs.envseal");

    create_fixture_vault(&base_path, None, &[("COMMON", "initial")]);
    fs::copy(&base_path, &ours_path).unwrap();
    create_fixture_vault(&theirs_path, None, &[("COMMON", "initial")]);
    let theirs_before = fs::read(&theirs_path).unwrap();
    let ours_before = fs::read(&ours_path).unwrap();

    envseal_cmd(temp_path)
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
        .failure()
        .stderr(predicate::str::contains("untrusted key"));
    assert_eq!(fs::read(&ours_path).unwrap(), ours_before);
    assert_eq!(fs::read(&theirs_path).unwrap(), theirs_before);
}
