#[cfg(test)]
mod vault_integration_tests {
    use age::secrecy::ExposeSecret;
    use envseal::utils::crypto;
    use envseal::utils::envelope;
    use envseal::utils::is_valid_env_key;
    use envseal::utils::resolve;
    use envseal::utils::token::TokenManager;
    use envseal::utils::vault::{
        DecryptedValue, Entry, Group, Vault, BASE_TAG, LOCAL_GROUP_NAME, MAX_SECRET_FILE_SIZE,
    };
    use std::collections::{BTreeMap, HashMap};
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Mutex, MutexGuard};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tempfile::{tempdir, TempDir};
    use zeroize::Zeroizing;

    // Serializes env-var mutations across parallel test threads.
    static ENV_MUTEX: Mutex<()> = Mutex::new(());

    struct TestEnv {
        _guard: MutexGuard<'static, ()>,
        _temp_dir: TempDir,
        pub vault_path: PathBuf,
        pub recipient: String,
    }

    impl TestEnv {
        fn new(filename: &str) -> Self {
            let guard = ENV_MUTEX
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let temp_dir = tempdir().expect("Failed to create isolated tempdir");
            let vault_path = temp_dir.path().join(filename);

            let id = age::x25519::Identity::generate();
            let recipient = id.to_public().to_string();
            let identity_secret = id.to_string().expose_secret().to_string();

            let trust_path = temp_dir.path().join("trusted_vaults.toml");
            env::set_var("ENVSEAL_TEST_PATH", vault_path.to_str().unwrap());
            env::set_var("ENVSEAL_TEST_TRUST_STORE", &trust_path);
            env::set_var("ENVSEAL_IDENTITY", &identity_secret);

            Self {
                _guard: guard,
                _temp_dir: temp_dir,
                vault_path,
                recipient,
            }
        }
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            env::remove_var("ENVSEAL_TEST_PATH");
            env::remove_var("ENVSEAL_TEST_TRUST_STORE");
            env::remove_var("ENVSEAL_IDENTITY");
            env::remove_var("ENVSEAL_TOKEN");
        }
    }

    #[test]
    fn test_vault_initialization_and_overwrite_protection() {
        let env = TestEnv::new(".envseal");
        let init_result = Vault::init(vec![env.recipient.clone()], true, false, None);
        assert!(init_result.is_ok(), "Vault should initialize successfully");
        let overwrite_result = Vault::init(vec![env.recipient.clone()], true, false, None);
        assert!(
            overwrite_result.is_err(),
            "Vault must refuse to overwrite an existing seal"
        );
        assert!(overwrite_result
            .unwrap_err()
            .to_string()
            .contains("already exists"));
    }

    #[test]
    fn test_vault_key_replacement_rejected_by_trust_anchor() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();

        let attacker_seed = crypto::generate_dek();
        let attacker_signing = ed25519_dalek::SigningKey::from_bytes(&attacker_seed);
        let attacker_master = crypto::generate_dek();
        let envelope = envelope::wrap_vault_payload(
            &attacker_master,
            &attacker_signing,
            &[env.recipient.clone()],
        )
        .unwrap();
        let mut attacker = Vault {
            recipients: vec![env.recipient.clone()],
            envelope,
            public_key: attacker_signing.verifying_key().to_bytes().to_vec(),
            signature: vec![],
            link_index: BTreeMap::new(),
            entries: BTreeMap::new(),
            file_path: Some(env.vault_path.clone()),
        };
        attacker.seal_integrity(&attacker_signing).unwrap();
        attacker.save().unwrap();

        let loaded = Vault::load(false, None).unwrap();
        let err = loaded.unlock(true).unwrap_err().to_string();
        assert!(err.contains("trust anchor"), "unexpected error: {err}");
    }

    #[test]
    fn test_signature_tamper_detection() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "API_KEY", "secret-123")
            .unwrap();
        vault.entries.get_mut("project").unwrap().base.insert(
            "INJECTED_KEY".to_string(),
            Entry {
                nonce: vec![0u8; 12],
                ciphertext: vec![0u8; 16],
                file_env: None,
                file_name: None,
                file_mode: None,
            },
        );
        vault.save().unwrap();
        let tampered_vault = Vault::load(false, None).unwrap();
        let unlock_result = tampered_vault.unlock(true);
        assert!(unlock_result.is_err());
        let err_msg = unlock_result.unwrap_err().to_string();
        assert!(
            err_msg.contains("signature verification failed") || err_msg.contains("SEAL TAMPERED"),
            "Expected tamper error, got: {err_msg}"
        );
    }

    #[test]
    fn test_raw_disk_corruption_detection() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut raw_bytes = fs::read(&env.vault_path).unwrap();
        let len = raw_bytes.len();
        raw_bytes[len - 5] ^= 0xFF;
        fs::write(&env.vault_path, raw_bytes).unwrap();
        let vault_res = Vault::load_from_file(&env.vault_path);
        if let Ok(vault) = vault_res {
            assert!(
                vault.verify_integrity().is_err(),
                "Vault with corrupted payload bytes must fail verification"
            );
        }
    }

    #[test]
    fn test_base_and_tag_workflow() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();

        vault
            .set_entry(&keys, None, None, "API_KEY", "secret-123")
            .unwrap();
        let retrieved = vault
            .get_entry(&keys.master_dek, None, None, "API_KEY")
            .unwrap();
        assert_eq!(retrieved.as_str(), "secret-123");

        vault
            .set_entry(&keys, None, Some("prod"), "DB_PASS", "prod-db-123")
            .unwrap();
        let retrieved_tag = vault
            .get_entry(&keys.master_dek, None, Some("prod"), "DB_PASS")
            .unwrap();
        assert_eq!(retrieved_tag.as_str(), "prod-db-123");

        let inherited_val = vault
            .get_entry(&keys.master_dek, None, Some("prod"), "API_KEY")
            .unwrap();
        assert_eq!(inherited_val.as_str(), "secret-123");
    }

    #[test]
    fn test_tag_overrides_base_variable_precedence() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault.set_entry(&keys, None, None, "PORT", "3000").unwrap();
        vault
            .set_entry(&keys, None, Some("prod"), "PORT", "8080")
            .unwrap();
        let base_val = vault
            .get_entry(&keys.master_dek, None, None, "PORT")
            .unwrap();
        assert_eq!(base_val.as_str(), "3000");
        let prod_val = vault
            .get_entry(&keys.master_dek, None, Some("prod"), "PORT")
            .unwrap();
        assert_eq!(prod_val.as_str(), "8080");
    }

    #[test]
    fn test_entry_removal_edge_cases() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault.set_entry(&keys, None, None, "KEY1", "val1").unwrap();

        let remove_base_err = vault.remove_entry(&keys.signing_key, None, Some("base"), None);
        assert!(remove_base_err.is_err());
        assert!(remove_base_err
            .unwrap_err()
            .to_string()
            .contains("Cannot remove default 'base' tag"));

        vault
            .remove_entry(&keys.signing_key, None, None, Some("KEY1"))
            .unwrap();
        let get_err = vault.get_entry(&keys.master_dek, None, None, "KEY1");
        assert!(get_err.is_err());

        vault
            .set_entry(&keys, None, Some("dev"), "DEV_KEY", "val")
            .unwrap();
        vault
            .remove_entry(&keys.signing_key, None, Some("dev"), None)
            .unwrap();
        assert!(vault
            .get_entry(&keys.master_dek, None, Some("dev"), "DEV_KEY")
            .is_err());
    }

    #[test]
    fn test_local_vault_group_isolation() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let resolve_err = vault.resolve_group_name(Some("CUSTOM_GROUP"));
        assert!(resolve_err.is_err());
        assert!(resolve_err
            .unwrap_err()
            .to_string()
            .contains("do not support multiple groups"));

        let keys = vault.unlock(true).unwrap();
        let link_err = vault.link_group(&keys.signing_key, "NEW_GROUP");
        assert!(link_err.is_err());
        assert!(link_err
            .unwrap_err()
            .to_string()
            .contains("cannot configure linking"));
    }

    #[test]
    fn test_failed_authentication_attempts() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let vault = Vault::load(false, None).unwrap();

        let wrong_id = age::x25519::Identity::generate();
        env::set_var("ENVSEAL_IDENTITY", wrong_id.to_string().expose_secret());
        let bad_unlock = vault.unlock(true);
        assert!(bad_unlock.is_err());
        assert!(bad_unlock
            .unwrap_err()
            .to_string()
            .contains("Access Denied"));

        env::remove_var("ENVSEAL_IDENTITY");
        assert!(vault.unlock(false).is_err());
    }

    #[test]
    fn test_recipient_rotation_preserves_entries() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "STATIC_KEY", "important_secret")
            .unwrap();

        let new_id = age::x25519::Identity::generate();
        let new_recip = new_id.to_public().to_string();
        vault.recipients = vec![new_recip];
        let mut payload = [0u8; 64];
        payload[..32].copy_from_slice(&*keys.master_dek);
        payload[32..].copy_from_slice(keys.signing_key.to_bytes().as_slice());
        vault.envelope = envelope::wrap_envelope(&payload, &vault.recipients).unwrap();
        vault.seal_integrity(&keys.signing_key).unwrap();
        vault.save().unwrap();

        let reloaded = Vault::load(false, None).unwrap();
        assert!(reloaded.unlock(true).is_err());

        env::set_var("ENVSEAL_IDENTITY", new_id.to_string().expose_secret());
        let new_keys = reloaded.unlock(true).unwrap();
        let val = reloaded
            .get_entry(&new_keys.master_dek, None, None, "STATIC_KEY")
            .unwrap();
        assert_eq!(val.as_str(), "important_secret");
    }

    #[test]
    fn test_custom_profile_naming() {
        let env = TestEnv::new(".prod.envseal");
        Vault::init(vec![env.recipient.clone()], true, false, Some("prod")).unwrap();
        assert!(env.vault_path.exists());
        let vault = Vault::load(false, Some("prod")).unwrap();
        assert!(vault.is_local());
    }

    #[test]
    fn test_list_groups_and_tags_and_prune_empty_tags() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault.set_entry(&keys, None, None, "BASE_KEY", "v").unwrap();
        vault
            .set_entry(&keys, None, Some("dev"), "DEV_KEY", "v")
            .unwrap();
        vault
            .set_entry(&keys, None, Some("staging"), "STAGE_KEY", "v")
            .unwrap();

        assert_eq!(vault.list_groups(), vec!["project".to_string()]);
        assert_eq!(
            vault.list_tags(None).unwrap(),
            vec!["base".to_string(), "dev".to_string(), "staging".to_string()]
        );

        vault
            .remove_entry(&keys.signing_key, None, Some("dev"), Some("DEV_KEY"))
            .unwrap();
        assert_eq!(
            vault.list_tags(None).unwrap(),
            vec!["base".to_string(), "staging".to_string()]
        );
        assert!(!vault.entries["project"].tags.contains_key("dev"));
    }

    #[test]
    fn test_list_all_keys() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "BASE_KEY_1", "v1")
            .unwrap();
        vault
            .set_entry(&keys, None, None, "BASE_KEY_2", "v2")
            .unwrap();
        vault
            .set_entry(&keys, None, Some("dev"), "DEV_KEY_1", "v3")
            .unwrap();

        let base_keys: Vec<String> = vault
            .list_secrets(None, None)
            .unwrap()
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(base_keys.len(), 2);
        assert!(base_keys.contains(&"BASE_KEY_1".to_string()));

        let dev_keys: Vec<String> = vault
            .list_secrets(None, Some("dev"))
            .unwrap()
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(dev_keys.len(), 3);
        assert!(dev_keys.contains(&"DEV_KEY_1".to_string()));
        assert!(dev_keys.contains(&"BASE_KEY_1".to_string()));
    }

    #[test]
    fn test_resolve_environment_with_token_and_tag_inheritance() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "SHARED_HOST", "base.internal")
            .unwrap();
        vault.set_entry(&keys, None, None, "PORT", "3000").unwrap();
        vault
            .set_entry(&keys, None, Some("prod"), "PORT", "8080")
            .unwrap();
        vault
            .set_entry(
                &keys,
                None,
                Some("prod"),
                "PROD_SECRET",
                "super-secure-token",
            )
            .unwrap();

        let token_string = vault
            .create_token(
                &keys.signing_key,
                &keys.master_dek,
                None,
                Some("prod"),
                "ci-worker",
                Some(1800),
                Some("Automated regression test token"),
                None,
            )
            .unwrap();

        let token_file_path = env.vault_path.parent().unwrap().join("scoped.token");
        fs::write(&token_file_path, &token_string).unwrap();

        let loaded = resolve::load_token(Some(token_file_path.to_str().unwrap())).unwrap();
        let resolved = resolve::resolve_environment(
            &vault,
            None,
            Some("prod"),
            loaded.as_ref().map(|t| t.as_str()),
            false,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            resolved.get("SHARED_HOST").and_then(|v| match v {
                DecryptedValue::Text(s) => Some(s.as_str()),
                _ => None,
            }),
            Some("base.internal")
        );
        assert_eq!(
            resolved.get("PORT").and_then(|v| match v {
                DecryptedValue::Text(s) => Some(s.as_str()),
                _ => None,
            }),
            Some("8080")
        );
        assert_eq!(
            resolved.get("PROD_SECRET").and_then(|v| match v {
                DecryptedValue::Text(s) => Some(s.as_str()),
                _ => None,
            }),
            Some("super-secure-token")
        );
        assert_eq!(resolved.len(), 3);
    }

    #[test]
    fn test_zero_trust_token_generation_and_granular_access() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "GRANTED_KEY", "access-granted")
            .unwrap();
        vault
            .set_entry(&keys, None, None, "DENIED_KEY", "access-denied")
            .unwrap();

        let token_string = vault
            .create_token(
                &keys.signing_key,
                &keys.master_dek,
                None,
                None,
                "ci-agent",
                Some(3600),
                Some("Integration test execution"),
                Some(&["GRANTED_KEY".to_string()]),
            )
            .unwrap();

        let payload = TokenManager::verify_and_extract(&token_string, &vault.public_key).unwrap();
        let decrypted = vault
            .decrypt_from_token(None, None, &payload, None)
            .unwrap();
        assert_eq!(decrypted.len(), 1);
        match decrypted.get("GRANTED_KEY").unwrap() {
            DecryptedValue::Text(s) => assert_eq!(s.as_str(), "access-granted"),
            _ => panic!("Expected text value"),
        }
        assert!(!decrypted.contains_key("DENIED_KEY"));
    }

    #[test]
    fn test_token_tampering_and_expiration_rejections() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        let base_scope_dek = crypto::derive_scope_dek(&keys.master_dek, "project", BASE_TAG);
        let entry_key = crypto::derive_entry_key(&base_scope_dek, "API");
        let mut token_keys = HashMap::new();
        token_keys.insert("API".to_string(), Zeroizing::new(entry_key.to_vec()));
        let scope_str = vault.tag_scope(None, BASE_TAG).unwrap();

        let expired_token = TokenManager::create(
            &keys.signing_key,
            &scope_str,
            token_keys.clone(),
            "ci",
            Some(0),
            None,
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let err = TokenManager::verify_and_extract(&expired_token, &vault.public_key).unwrap_err();
        assert!(err.to_string().contains("Token expired"));

        let valid_token = TokenManager::create(
            &keys.signing_key,
            &scope_str,
            token_keys,
            "ci",
            Some(600),
            None,
        )
        .unwrap();
        let mut tampered_token = valid_token.clone();
        tampered_token.push_str("tamper");
        assert!(TokenManager::verify_and_extract(&tampered_token, &vault.public_key).is_err());
    }

    #[test]
    fn test_dek_rotation_invalidates_active_tokens() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "ROTATE_KEY", "sensitive-val")
            .unwrap();

        let token = vault
            .create_token(
                &keys.signing_key,
                &keys.master_dek,
                None,
                None,
                "agent",
                Some(3600),
                None,
                None,
            )
            .unwrap();
        let payload = TokenManager::verify_and_extract(&token, &vault.public_key).unwrap();
        assert!(vault.decrypt_from_token(None, None, &payload, None).is_ok());

        vault.rotate_dek(&keys).unwrap();
        let decryption_attempt = vault.decrypt_from_token(None, None, &payload, None);
        assert!(decryption_attempt.is_err());
        assert!(decryption_attempt
            .unwrap_err()
            .to_string()
            .contains("revoked"));
    }

    #[test]
    fn test_token_scope_mismatch_rejection() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault.set_entry(&keys, None, None, "SECRET", "val").unwrap();

        let token_string = vault
            .create_token(
                &keys.signing_key,
                &keys.master_dek,
                None,
                None,
                "ci-agent",
                Some(3600),
                None,
                None,
            )
            .unwrap();

        let resolve_err = resolve::resolve_environment(
            &vault,
            None,
            Some("staging"),
            Some(&token_string),
            false,
            None,
            None,
        );
        assert!(resolve_err.is_err());
        let err = resolve_err.unwrap_err().to_string();
        assert!(err.contains("Token scope mismatch"));
        assert!(!err.contains("_group_"));
        assert!(!err.contains("master_"));
    }

    #[test]
    fn test_token_scope_survives_envelope_changes_and_accepts_old_scope() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        let token = vault
            .create_token(
                &keys.signing_key,
                &keys.master_dek,
                None,
                None,
                "ci-agent",
                Some(3600),
                None,
                None,
            )
            .unwrap();
        let current_scope = TokenManager::verify_and_extract(&token, &vault.public_key)
            .unwrap()
            .scope;
        let envelope_bound_scope = format!("{}_group_7:project_tag_4:base", vault.master_scope());
        let v6_0_0_scope = format!("{}_group_7:project_tag_4:base", vault.legacy_master_scope());
        assert_eq!(current_scope, v6_0_0_scope);

        vault.envelope.push_str("changed");
        assert!(vault
            .token_scope_matches(None, BASE_TAG, &current_scope)
            .unwrap());
        assert!(vault
            .token_scope_matches(None, BASE_TAG, &envelope_bound_scope)
            .unwrap());
        assert!(!vault
            .token_scope_matches(None, "staging", &current_scope)
            .unwrap());
    }

    #[test]
    fn test_envelope_bound_legacy_token_resolves_end_to_end() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "LEGACY_TOKEN_KEY", "legacy-value")
            .unwrap();

        let token_keys = vault
            .generate_token_keys(&keys.master_dek, None, None, None)
            .unwrap();
        let envelope_bound_scope = format!("{}_group_7:project_tag_4:base", vault.master_scope());
        let token = TokenManager::create(
            &keys.signing_key,
            &envelope_bound_scope,
            token_keys,
            "legacy-ci",
            Some(3600),
            None,
        )
        .unwrap();

        let resolved =
            resolve::resolve_environment(&vault, None, None, Some(&token), false, None, None)
                .unwrap();
        assert_eq!(
            resolved
                .get("LEGACY_TOKEN_KEY")
                .and_then(|value| match value {
                    DecryptedValue::Text(text) => Some(text.as_str()),
                    _ => None,
                }),
            Some("legacy-value")
        );
    }

    #[test]
    fn test_selective_key_filter_skips_unrequested_entries() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "GOOD_KEY", "good-value")
            .unwrap();
        vault
            .set_entry(&keys, None, None, "BROKEN_KEY", "broken-value")
            .unwrap();
        let token = vault
            .create_token(
                &keys.signing_key,
                &keys.master_dek,
                None,
                None,
                "ci-agent",
                Some(3600),
                None,
                None,
            )
            .unwrap();
        let payload = TokenManager::verify_and_extract(&token, &vault.public_key).unwrap();

        let broken = vault
            .entries
            .get_mut("project")
            .unwrap()
            .base
            .get_mut("BROKEN_KEY")
            .unwrap();
        broken.ciphertext[0] ^= 0xff;
        vault.seal_integrity(&keys.signing_key).unwrap();

        let filtered = vault
            .decrypt_all(&keys.master_dek, None, None, Some(&["GOOD_KEY"]))
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert!(filtered.contains_key("GOOD_KEY"));
        assert!(vault
            .decrypt_all(&keys.master_dek, None, None, None)
            .is_err());

        let token_filtered = vault
            .decrypt_from_token(None, None, &payload, Some(&["GOOD_KEY"]))
            .unwrap();
        assert_eq!(token_filtered.len(), 1);
        assert!(token_filtered.contains_key("GOOD_KEY"));
        assert!(vault
            .decrypt_from_token(None, None, &payload, None)
            .is_err());
    }

    #[test]
    fn test_partial_tag_inheritance_resolution() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "COMMON_URL", "https://api.domain.com")
            .unwrap();
        vault
            .set_entry(&keys, None, None, "TIMEOUT_SEC", "30")
            .unwrap();
        vault
            .set_entry(&keys, None, Some("staging"), "TIMEOUT_SEC", "120")
            .unwrap();

        let inherited = vault
            .get_entry(&keys.master_dek, None, Some("staging"), "COMMON_URL")
            .unwrap();
        assert_eq!(inherited.as_str(), "https://api.domain.com");

        let overridden = vault
            .get_entry(&keys.master_dek, None, Some("staging"), "TIMEOUT_SEC")
            .unwrap();
        assert_eq!(overridden.as_str(), "120");

        let non_existent = vault.get_entry(&keys.master_dek, None, Some("staging"), "NOT_FOUND");
        assert!(non_existent.is_err());
    }

    #[test]
    fn test_crypto_primitives_roundtrip_and_domain_separation() {
        let key = crypto::generate_dek();
        let plaintext = b"secret-cryptographic-payload";
        let (nonce, ciphertext) = crypto::encrypt(&key, plaintext).unwrap();
        let decrypted = crypto::decrypt(&key, &nonce, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);

        let mut corrupted_ct = ciphertext.clone();
        corrupted_ct[0] ^= 0x01;
        assert!(crypto::decrypt(&key, &nonce, &corrupted_ct).is_err());

        let scope_dek_a = crypto::derive_scope_dek(&key, "proj", "base");
        let scope_dek_b = crypto::derive_scope_dek(&key, "proj", "prod");
        assert_ne!(*scope_dek_a, *scope_dek_b);
        let var_key_1 = crypto::derive_entry_key(&scope_dek_a, "VAR_1");
        let var_key_2 = crypto::derive_entry_key(&scope_dek_a, "VAR_2");
        assert_ne!(*var_key_1, *var_key_2);
    }

    #[test]
    fn test_global_vault_link_and_upward_resolution() {
        let temp_parent = tempdir().unwrap();
        let child_dir = temp_parent.path().join("sub").join("nested");
        fs::create_dir_all(&child_dir).unwrap();
        let env = TestEnv::new("seal-encrypted.toml");
        Vault::init(vec![env.recipient.clone()], false, true, None).unwrap();
        let mut vault = Vault::load_from_file(&env.vault_path).unwrap();
        let keys = vault.unlock(true).unwrap();

        // link_group uses the current directory; pass an explicit link path if the API gains one.
        let prev_dir = env::current_dir().unwrap();
        env::set_current_dir(temp_parent.path()).unwrap();
        vault
            .set_entry(&keys, Some("microservice"), None, "LINK_KEY", "v")
            .unwrap();
        vault.link_group(&keys.signing_key, "microservice").unwrap();
        vault.save().unwrap();

        env::set_current_dir(&child_dir).unwrap();
        let resolved = vault.resolve_group_name(None).unwrap();
        assert_eq!(resolved, "microservice");
        env::set_current_dir(prev_dir).unwrap();
    }

    #[test]
    fn toml_vault_hex_and_tables_roundtrip() {
        let mut vault = Vault::default();
        vault.recipients = vec!["age1testrecipient".to_string()];
        vault.envelope = "test-envelope".to_string();
        vault.public_key = vec![0x01, 0x02, 0x03, 0x04];
        vault.signature = vec![0xaa, 0xbb];
        vault
            .entries
            .insert(LOCAL_GROUP_NAME.to_string(), Group::default());
        let raw_toml = toml::to_string_pretty(&vault).expect("serialization failed");
        assert!(raw_toml.contains("age1testrecipient"));
        assert!(raw_toml.contains("public_key = \"01020304\""));
        assert!(raw_toml.contains("signature = \"aabb\""));
        let parsed: Vault = toml::from_str(&raw_toml).expect("deserialization failed");
        assert_eq!(vault, parsed);
    }

    #[test]
    fn test_valid_env_key_syntax_validation() {
        assert!(is_valid_env_key("API_KEY"));
        assert!(is_valid_env_key("_SECRET"));
        assert!(is_valid_env_key("PORT_8080"));
        assert!(is_valid_env_key("v"));
        assert!(!is_valid_env_key("8080_PORT"));
        assert!(!is_valid_env_key("API-KEY"));
        assert!(!is_valid_env_key("ENV.KEY"));
        assert!(!is_valid_env_key("API KEY"));
        assert!(!is_valid_env_key(""));
    }

    #[test]
    fn test_override_spec_is_active_detection() {
        let empty_vals = resolve::OverrideVals::default();
        assert!(!empty_vals.is_active());

        let keys = vec!["AWS_KEY".to_string()];
        let selective_vals = resolve::OverrideVals {
            keys: &keys,
            with_global: false,
            global_group: None,
            global_tag: None,
        };
        assert!(selective_vals.is_active());

        let global_vals = resolve::OverrideVals {
            keys: &[],
            with_global: true,
            global_group: None,
            global_tag: None,
        };
        assert!(global_vals.is_active());
    }

    #[test]
    fn test_resolve_environment_rejects_overrides_when_primary_is_global() {
        let env = TestEnv::new("seal-encrypted.toml");
        // Create a global vault.
        Vault::init(vec![env.recipient.clone()], false, true, None).unwrap();
        let mut vault = Vault::load_from_file(&env.vault_path).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, Some("personal"), None, "KEY", "val")
            .unwrap();

        let override_keys = vec!["KEY".to_string()];
        let vals = resolve::OverrideVals {
            keys: &override_keys,
            with_global: false,
            global_group: Some("personal"),
            global_tag: None,
        };

        // Overrides are rejected when the primary vault is global.
        let result = resolve::resolve_environment(
            &vault,
            Some("personal"),
            None,
            None,
            true,
            Some(&vals),
            None,
        );

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Cannot apply global overrides when already targeting a global vault"),
            "Expected global vault conflict error, got: {err_msg}"
        );
    }

    #[test]
    fn test_sudo_unlock_fresh_verification_rejects_tampered_vault() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "SECRET_VAR", "super_secret")
            .unwrap();
        vault.save().unwrap();

        // 1. Verify unlock works before tampering.
        let initial_unlock = envseal::utils::unlock::sudo_unlock(&vault, None, true);
        assert!(initial_unlock.is_ok());

        // 2. Tamper with ciphertext without updating the signature.
        vault.entries.get_mut("project").unwrap().base.insert(
            "MALICIOUS_KEY".to_string(),
            Entry {
                nonce: vec![0u8; 12],
                ciphertext: vec![0u8; 16],
                file_env: None,
                file_name: None,
                file_mode: None,
            },
        );
        vault.save().unwrap();

        // 3. Reload the tampered vault.
        let tampered_vault = Vault::load(false, None).unwrap();

        // 4. Confirm sudo_unlock rejects the tampered vault.
        let result = envseal::utils::unlock::sudo_unlock(&tampered_vault, None, true);
        assert!(result.is_err());
        let err_msg = format!("{:#}", result.unwrap_err());
        assert!(
            err_msg.contains("signature verification failed") || err_msg.contains("SEAL TAMPERED"),
            "Expected tamper error, got: {err_msg}"
        );
    }

    #[test]
    fn test_parse_env_lines_multiline_and_escaping() {
        use envseal::utils::parse_env_lines;

        let raw = r#"
# Comments should be skipped
NORMAL_KEY=simple_value
QUOTED_KEY='single quoted'
BASH_ESCAPED_KEY='can'\''t stop'
DOUBLE_QUOTED="hello \"world\" \n test"
MULTILINE_SINGLE='first line
second line
third line'
MULTILINE_DOUBLE="line a
line b"
export EXPORTED_VAR='exported value'
"#;

        let parsed: HashMap<String, Zeroizing<String>> =
            parse_env_lines(raw).unwrap().into_iter().collect();
        assert_eq!(parsed.get("NORMAL_KEY").unwrap().as_str(), "simple_value");
        assert_eq!(parsed.get("QUOTED_KEY").unwrap().as_str(), "single quoted");
        assert_eq!(
            parsed.get("BASH_ESCAPED_KEY").unwrap().as_str(),
            "can't stop"
        );
        assert_eq!(
            parsed.get("DOUBLE_QUOTED").unwrap().as_str(),
            "hello \"world\" \n test"
        );
        assert_eq!(
            parsed.get("MULTILINE_SINGLE").unwrap().as_str(),
            "first line\nsecond line\nthird line"
        );
        assert_eq!(
            parsed.get("MULTILINE_DOUBLE").unwrap().as_str(),
            "line a\nline b"
        );
        assert_eq!(
            parsed.get("EXPORTED_VAR").unwrap().as_str(),
            "exported value"
        );
    }

    fn fixture_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join(name)
    }

    fn fixture_identity(index: usize) -> String {
        fs::read_to_string(fixture_path("v6_test_identities.txt"))
            .expect("missing v6 test identities")
            .lines()
            .nth(index)
            .expect("missing v6 test identity")
            .trim()
            .to_string()
    }

    #[test]
    fn test_text_vault_uses_v6_string_entry_format() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "V6_BASE_KEY", "v6.0.0-value")
            .unwrap();
        vault.save().unwrap();

        let raw = fs::read_to_string(&env.vault_path).unwrap();
        assert!(raw.contains("V6_BASE_KEY = \""));
        assert!(!raw.contains("[entries.project.base.V6_BASE_KEY]"));
    }

    #[test]
    fn test_v6_0_0_fixture_loads_and_decrypts() {
        let _env = TestEnv::new(".envseal");
        env::set_var("ENVSEAL_IDENTITY", fixture_identity(0));

        let path = fixture_path("v6_0_0.envseal");
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.contains("V6_BASE_KEY = \""));
        assert!(!raw.contains("[entries.project.base.V6_BASE_KEY]"));

        let vault = Vault::load_from_file(&path).unwrap();
        vault.verify_integrity().unwrap();
        let keys = vault.unlock(true).unwrap();
        assert_eq!(
            vault
                .get_entry(&keys.master_dek, None, None, "V6_BASE_KEY")
                .unwrap()
                .as_str(),
            "v6.0.0-value"
        );
        assert_eq!(
            vault
                .get_entry(&keys.master_dek, None, Some("staging"), "API_HOST")
                .unwrap()
                .as_str(),
            "staging.host"
        );
    }

    #[test]
    fn test_v6_2_1_fixture_loads_and_decrypts_for_each_recipient() {
        let _env = TestEnv::new(".envseal");
        let path = fixture_path("v6_2_1.envseal");
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.contains("V6_BASE_KEY = \""));
        assert!(!raw.contains("[entries.project.base.V6_BASE_KEY]"));

        for index in 0..2 {
            env::set_var("ENVSEAL_IDENTITY", fixture_identity(index));
            let vault = Vault::load_from_file(&path).unwrap();
            vault.verify_integrity().unwrap();
            let keys = vault.unlock(true).unwrap();
            assert_eq!(
                vault
                    .get_entry(&keys.master_dek, None, None, "V6_BASE_KEY")
                    .unwrap()
                    .as_str(),
                "v6.2.1-value"
            );
        }
    }

    #[test]
    fn test_token_decrypt_rejects_tampered_vault_metadata() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "SECRET_KEY", "secret-value")
            .unwrap();
        let token = vault
            .create_token(
                &keys.signing_key,
                &keys.master_dek,
                None,
                None,
                "ci-worker",
                Some(3600),
                None,
                None,
            )
            .unwrap();
        let payload = TokenManager::verify_and_extract(&token, &vault.public_key).unwrap();
        assert!(vault.decrypt_from_token(None, None, &payload, None).is_ok());

        vault.recipients.push("age1tamperedmetadata".to_string());
        assert!(vault
            .decrypt_from_token(None, None, &payload, None)
            .is_err());
    }

    #[test]
    fn test_entry_decrypt_rejects_invalid_utf8() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "BAD_UTF8", "placeholder")
            .unwrap();

        let scope_dek = crypto::derive_scope_dek(&keys.master_dek, "project", BASE_TAG);
        let entry_key = crypto::derive_entry_key(&scope_dek, "BAD_UTF8");
        let (nonce, ciphertext) = crypto::encrypt(&entry_key, &[0xff, 0xfe, 0xfd]).unwrap();
        let entry = vault
            .entries
            .get_mut("project")
            .unwrap()
            .base
            .get_mut("BAD_UTF8")
            .unwrap();
        entry.nonce = nonce.to_vec();
        entry.ciphertext = ciphertext;
        vault.seal_integrity(&keys.signing_key).unwrap();

        let err = vault
            .get_entry(&keys.master_dek, None, None, "BAD_UTF8")
            .unwrap_err();
        assert!(err.to_string().contains("not valid UTF-8"));
    }

    #[test]
    fn test_file_secret_decrypt_rejects_oversized_payload() {
        let scope_dek = crypto::generate_dek();
        let entry_key = crypto::derive_entry_key(&scope_dek, "BOMB_FILE");
        let big = vec![0u8; (MAX_SECRET_FILE_SIZE + 1) as usize];

        let compressed = zstd::encode_all(big.as_slice(), 3).unwrap();
        let (nonce, ciphertext) = crypto::encrypt(&entry_key, &compressed).unwrap();
        let entry = Entry {
            nonce: nonce.to_vec(),
            ciphertext,
            file_env: Some("BOMB_FILE".to_string()),
            file_name: None,
            file_mode: None,
        };
        let err = entry.decrypt(&entry_key).unwrap_err();
        assert!(err.to_string().contains("maximum supported size"));

        let (nonce, ciphertext) = crypto::encrypt(&entry_key, &big).unwrap();
        let entry = Entry {
            nonce: nonce.to_vec(),
            ciphertext,
            file_env: Some("BOMB_FILE".to_string()),
            file_name: None,
            file_mode: None,
        };
        let err = entry.decrypt(&entry_key).unwrap_err();
        assert!(err.to_string().contains("maximum supported size"));
    }

    #[test]
    fn test_token_decrypt_rejects_malformed_key_length() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault
            .set_entry(&keys, None, None, "SECRET_KEY", "value")
            .unwrap();

        let mut token_keys = HashMap::new();
        token_keys.insert("SECRET_KEY".to_string(), Zeroizing::new(vec![1u8; 8]));
        let scope = vault.tag_scope(None, BASE_TAG).unwrap();
        let token = TokenManager::create(
            &keys.signing_key,
            &scope,
            token_keys,
            "bad-token",
            Some(3600),
            None,
        )
        .unwrap();
        let payload = TokenManager::verify_and_extract(&token, &vault.public_key).unwrap();
        let err = vault
            .decrypt_from_token(None, None, &payload, None)
            .unwrap_err();
        assert!(err.to_string().contains("Token is revoked or invalid"));
    }

    #[test]
    fn test_lock_path_appends_lock_suffix() {
        assert_eq!(
            Vault::lock_path(&PathBuf::from("custom.envseal")),
            PathBuf::from("custom.envseal.lock")
        );
        assert_eq!(
            Vault::lock_path(&PathBuf::from(".envseal")),
            PathBuf::from(".envseal.lock")
        );
    }

    #[test]
    fn test_wait_for_child_propagates_exit_status() {
        #[cfg(unix)]
        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 7"])
            .spawn()
            .unwrap();
        #[cfg(windows)]
        let mut child = std::process::Command::new("cmd")
            .args(["/C", "exit 7"])
            .spawn()
            .unwrap();
        let status =
            envseal::utils::wait_for_child(&mut child, envseal::utils::WaitMode::Shared).unwrap();
        assert_eq!(status.code(), Some(7));
    }

    #[test]
    fn test_load_token_rejects_oversized_file() {
        let temp = tempdir().unwrap();
        let token_path = temp.path().join("oversized.token");
        fs::write(
            &token_path,
            vec![b'a'; resolve::MAX_TOKEN_INPUT_SIZE as usize + 1],
        )
        .unwrap();

        let err = resolve::load_token(Some(token_path.to_str().unwrap())).unwrap_err();
        assert!(err.to_string().contains("maximum supported size"));
    }

    #[test]
    fn test_load_token_accepts_large_valid_token() {
        let temp = tempdir().unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&crypto::generate_dek());
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut keys = HashMap::new();
        for i in 0..600 {
            let mut material = [0u8; 32];
            for byte in &mut material {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            keys.insert(
                format!("LARGE_TOKEN_KEY_{i:04}"),
                Zeroizing::new(material.to_vec()),
            );
        }
        let token = TokenManager::create(
            &signing_key,
            "test_scope",
            keys,
            "large-token-test",
            Some(3600),
            None,
        )
        .unwrap();
        assert!(token.len() > 16 * 1024);
        assert!(token.len() as u64 <= resolve::MAX_TOKEN_INPUT_SIZE);

        let token_path = temp.path().join("large.token");
        fs::write(&token_path, &token).unwrap();
        let loaded = resolve::load_token(Some(token_path.to_str().unwrap()))
            .unwrap()
            .unwrap();
        assert_eq!(loaded.as_str(), token.as_str());

        let payload = TokenManager::verify_and_extract(
            loaded.as_str(),
            &signing_key.verifying_key().to_bytes(),
        )
        .unwrap();
        assert_eq!(payload.scope, "test_scope");
    }

    #[test]
    fn test_effective_entries_rejects_unknown_tag_and_group() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault.set_entry(&keys, None, None, "BASE_KEY", "v").unwrap();

        let tag_err = vault
            .effective_entries("project", "nope")
            .unwrap_err()
            .to_string();
        assert!(tag_err.contains("Tag 'nope' not found in group 'project'"));

        let group_err = vault
            .effective_entries("nope", BASE_TAG)
            .unwrap_err()
            .to_string();
        assert!(group_err.contains("No group named 'nope'"));
    }

    #[test]
    fn test_remove_entry_rejects_unknown_tag() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();

        let err = vault
            .remove_entry(&keys.signing_key, None, Some("nope"), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Tag 'nope' not found in group 'project'"));
    }

    #[test]
    fn test_list_tags_omits_empty_base() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let vault = Vault::load(false, None).unwrap();
        assert!(vault.list_tags(None).unwrap().is_empty());
    }

    #[test]
    fn test_parse_env_lines_rejects_malformed_line() {
        use envseal::utils::parse_env_lines;

        let err = parse_env_lines("# comment\nGOOD=1\nNOT_A_PAIR\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("Malformed line 3"));

        let err = parse_env_lines("GOOD=1\nBROKEN='unclosed\nNEXT=2\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("Malformed line 2: unclosed quote"));
    }

    #[test]
    fn test_token_generation_rejects_unknown_key() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        vault.set_entry(&keys, None, None, "KNOWN", "v").unwrap();

        let err = vault
            .generate_token_keys(&keys.master_dek, None, None, Some(&["MISSING".to_string()]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("No entry named 'MISSING' found"));
    }

    #[test]
    fn test_token_creation_rejects_overflowing_ttl() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();

        let err = TokenManager::create(
            &keys.signing_key,
            "scope",
            HashMap::new(),
            "ci",
            Some(u64::MAX),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("expiry duration is too large"));
    }

    #[test]
    fn test_verify_rejects_malformed_token_without_internal_error() {
        let env = TestEnv::new(".envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let vault = Vault::load(false, None).unwrap();

        let err = TokenManager::verify_and_extract("envseal_%%%.%%%.%%%", &vault.public_key)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Invalid token format"));
        assert!(!err.contains("Invalid symbol"));
    }

    #[test]
    fn test_load_token_reports_missing_file() {
        let temp = tempdir().unwrap();
        let missing = temp.path().join("missing.token");

        let err = resolve::load_token(Some(missing.to_str().unwrap()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("Token file"));
        assert!(err.contains("not found"));
    }

    #[test]
    fn test_load_token_path_errors_cover_prefixed_and_dotted_paths() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let prefixed = format!("envseal_missing_{unique}/token");
        let err = resolve::load_token(Some(&prefixed))
            .unwrap_err()
            .to_string();
        assert!(err.contains("Token file"));
        assert!(err.contains("not found"));

        let dotted = format!("missing_{unique}.token.bak.old");
        let err = resolve::load_token(Some(&dotted)).unwrap_err().to_string();
        assert!(err.contains("Token file"));
        assert!(err.contains("not found"));
    }

    #[test]
    fn test_load_token_rejects_empty_and_non_regular_inputs() {
        let err = resolve::load_token(Some("   ")).unwrap_err().to_string();
        assert!(err.contains("Token input is empty"));

        let temp = tempdir().unwrap();
        let err = resolve::load_token(Some(temp.path().to_str().unwrap()))
            .unwrap_err()
            .to_string();
        assert!(err.to_lowercase().contains("token file"));
    }

    #[cfg(unix)]
    #[test]
    fn test_load_token_rejects_device_file() {
        let err = resolve::load_token(Some("/dev/null"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a regular file"));
    }

    #[test]
    fn test_save_preserves_nonempty_legacy_lock_file() {
        let env = TestEnv::new(".prod.envseal");
        Vault::init(vec![env.recipient.clone()], true, false, None).unwrap();
        let mut vault = Vault::load(false, None).unwrap();
        let keys = vault.unlock(true).unwrap();
        let legacy_lock = env.vault_path.with_extension("lock");
        assert_ne!(legacy_lock, Vault::lock_path(&env.vault_path));

        fs::write(&legacy_lock, b"important").unwrap();
        vault
            .set_entry(&keys, None, None, "SAVE_KEY", "value")
            .unwrap();
        vault.save().unwrap();
        assert_eq!(fs::read(&legacy_lock).unwrap(), b"important");

        fs::write(&legacy_lock, b"").unwrap();
        vault
            .set_entry(&keys, None, None, "SAVE_KEY_2", "value")
            .unwrap();
        vault.save().unwrap();
        assert!(!legacy_lock.exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_shred_on_drop_does_not_follow_symlinks() {
        use envseal::utils::ShredOnDrop;

        let temp = tempdir().unwrap();
        let victim = temp.path().join("victim.txt");
        fs::write(&victim, b"preserve").unwrap();
        let temp_file = tempfile::NamedTempFile::new_in(temp.path()).unwrap();
        let path = temp_file.path().to_path_buf();
        let shred = ShredOnDrop(temp_file.into_temp_path());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        drop(shred);
        assert_eq!(fs::read(&victim).unwrap(), b"preserve");
    }

    #[cfg(unix)]
    #[test]
    fn test_shred_on_drop_dir_recurses_without_following_symlinks() {
        use envseal::utils::ShredOnDropDir;

        let parent = tempdir().unwrap();
        let root = tempfile::Builder::new()
            .prefix("envseal-shred-")
            .tempdir_in(parent.path())
            .unwrap();
        let root_path = root.path().to_path_buf();
        let nested_dir = root.path().join("nested").join("deeper");
        fs::create_dir_all(&nested_dir).unwrap();
        let nested_file = nested_dir.join("secrets.env");
        let secret = b"nested-secret-value";
        fs::write(&nested_file, secret).unwrap();

        let hardlink = parent.path().join("shred-check.txt");
        fs::hard_link(&nested_file, &hardlink).unwrap();

        let victim = parent.path().join("victim.txt");
        fs::write(&victim, b"preserve").unwrap();
        std::os::unix::fs::symlink(&victim, root.path().join("link")).unwrap();
        std::os::unix::fs::symlink(parent.path(), root.path().join("dir-link")).unwrap();

        drop(ShredOnDropDir(root));
        assert!(!root_path.exists());
        assert_eq!(fs::read(&hardlink).unwrap(), vec![0; secret.len()]);
        assert_eq!(fs::read(&victim).unwrap(), b"preserve");
    }

    #[cfg(unix)]
    #[test]
    fn test_load_from_file_rejects_non_regular_vault() {
        let err = Vault::load_from_file(&PathBuf::from("/dev/null")).unwrap_err();
        assert!(format!("{err:#}").contains("not a regular file"));
    }

    #[test]
    fn test_limited_read_rejects_oversized_input() {
        let mut input = std::io::Cursor::new(vec![b'a'; 17]);
        let err = envseal::utils::read_string_limited(&mut input, 16, "Test input").unwrap_err();
        assert!(err.to_string().contains("maximum supported size"));
    }
}
