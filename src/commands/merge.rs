use crate::cli::MergeStrategy;
use crate::utils::vault::{
    DecryptedValue, Vault, BASE_TAG, LOCAL_GROUP_NAME, MAX_TOTAL_DECRYPTED_SIZE, MAX_VAULT_SIZE,
};
use crate::utils::{crypto, open_regular_read, read_bytes_limited, strip_envseal_env};
use anyhow::{anyhow, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn parse_strategy_string(val: &str) -> Option<MergeStrategy> {
    match val.trim().to_lowercase().as_str() {
        "ours" => Some(MergeStrategy::Ours),
        "theirs" => Some(MergeStrategy::Theirs),
        "fail" => Some(MergeStrategy::Fail),
        _ => None,
    }
}

fn resolve_strategy(cli_strategy: &MergeStrategy) -> MergeStrategy {
    if cli_strategy != &MergeStrategy::Fail {
        return *cli_strategy;
    }

    let mut git_cmd = Command::new("git");
    strip_envseal_env(&mut git_cmd);
    if let Ok(output) = git_cmd.args(["config", "envseal.merge.strategy"]).output() {
        if output.status.success() {
            let config_val = String::from_utf8_lossy(&output.stdout);
            if let Some(strategy) = parse_strategy_string(&config_val) {
                eprintln!(
                    "[envseal] Using strategy '{}' from git config (envseal.merge.strategy)",
                    config_val.trim()
                );
                return strategy;
            }
        }
    }

    MergeStrategy::Fail
}

fn resolve_entry<'a>(
    b: Option<&'a DecryptedValue>,
    o: Option<&'a DecryptedValue>,
    t: Option<&'a DecryptedValue>,
    strategy: MergeStrategy,
) -> Option<Option<&'a DecryptedValue>> {
    match (b, o, t) {
        (_, Some(ours), Some(theirs)) if ours == theirs => Some(Some(ours)),
        (b, o, Some(theirs)) if b == o => Some(Some(theirs)),
        (b, o, None) if b == o => Some(None),
        (b, Some(ours), t) if b == t => Some(Some(ours)),
        (b, None, t) if b == t => Some(None),
        (_, None, None) => Some(None),
        _ => match strategy {
            MergeStrategy::Ours => Some(o),
            MergeStrategy::Theirs => Some(t),
            MergeStrategy::Fail => None,
        },
    }
}

#[derive(Clone, Copy)]
enum GroupAction {
    Delete,
    UseOurs,
    UseTheirs,
    Merge,
}

fn read_vault_file(path: &Path) -> Result<Vec<u8>> {
    let file = open_regular_read(path)?;
    read_bytes_limited(file, MAX_VAULT_SIZE, "Vault file")
}

pub fn cmd_merge(
    base_path: &PathBuf,
    ours_path: &PathBuf,
    theirs_path: &PathBuf,
    cli_strategy: &MergeStrategy,
) -> Result<()> {
    eprintln!("[envseal] Starting 3-way cryptographic merge driver...");

    let strategy = &resolve_strategy(cli_strategy);

    let base_bytes = read_vault_file(base_path)
        .with_context(|| format!("Failed to read ancestor vault: {}", base_path.display()))?;
    let ours_bytes = read_vault_file(ours_path).with_context(|| {
        format!(
            "Failed to read current branch vault: {}",
            ours_path.display()
        )
    })?;
    let theirs_bytes = read_vault_file(theirs_path).with_context(|| {
        format!(
            "Failed to read incoming branch vault: {}",
            theirs_path.display()
        )
    })?;

    let ours_vault = Vault::load_from_file(ours_path)
        .context("Failed to load current branch (ours) vault from Git")?;
    ours_vault
        .verify_integrity()
        .context("Current 'ours' vault signature check failed!")?;

    if ours_bytes == theirs_bytes {
        eprintln!("[envseal] Vaults on both branches are identical. No merge required.");
        return Ok(());
    }

    if theirs_bytes == base_bytes {
        eprintln!(
            "[envseal] Incoming branch made no changes to vault. Keeping current branch state."
        );
        return Ok(());
    }

    if ours_bytes == base_bytes {
        eprintln!(
            "[envseal] Current branch made no changes. Fast-forwarding to incoming branch vault..."
        );
        let theirs_vault = Vault::load_from_file(theirs_path)
            .context("Failed to load incoming vault for fast-forward")?;
        theirs_vault
            .verify_signature()
            .context("Incoming vault integrity verification failed!")?;
        if theirs_vault.public_key != ours_vault.public_key {
            anyhow::bail!("Incoming vault is signed by an untrusted key; refusing fast-forward");
        }
        fs::copy(theirs_path, ours_path).with_context(|| {
            format!("Failed to copy incoming vault to '{}'", ours_path.display())
        })?;
        return Ok(());
    }

    let base_vault = Vault::load_from_file(base_path)
        .context("Failed to load ancestor (base) vault from Git")?;
    let theirs_vault = Vault::load_from_file(theirs_path)
        .context("Failed to load incoming branch (theirs) vault from Git")?;

    base_vault
        .verify_signature()
        .context("Ancestor 'base' vault signature check failed!")?;
    theirs_vault
        .verify_signature()
        .context("Incoming 'theirs' vault signature check failed!")?;
    if base_vault.public_key != ours_vault.public_key
        || theirs_vault.public_key != ours_vault.public_key
    {
        anyhow::bail!("Merge inputs are not signed by the trusted vault key");
    }

    if ours_vault.recipients == theirs_vault.recipients
        && ours_vault.envelope == theirs_vault.envelope
        && ours_vault.public_key == theirs_vault.public_key
        && ours_vault.entries == theirs_vault.entries
    {
        eprintln!("[envseal] Vault contents are identical. No reconciliation required.");
        return Ok(());
    }

    let ours_keys = ours_vault
        .unlock_verified(true)
        .context("Failed to unlock vault for 'current branch 'ours'' !!")?;
    let base_keys = base_vault
        .unlock_verified(true)
        .context("Failed to unlock vault for 'ancestor 'base'' !!")?;
    let theirs_keys = theirs_vault
        .unlock_verified(true)
        .context("Failed to unlock vault for 'incoming branch 'theirs'' !!")?;

    let ours_state = (
        &ours_vault.recipients,
        &ours_vault.envelope,
        &ours_vault.public_key,
    );
    let theirs_state = (
        &theirs_vault.recipients,
        &theirs_vault.envelope,
        &theirs_vault.public_key,
    );
    let base_state = (
        &base_vault.recipients,
        &base_vault.envelope,
        &base_vault.public_key,
    );
    let use_theirs = if ours_state == theirs_state {
        false
    } else if ours_state == base_state {
        true
    } else if theirs_state == base_state {
        false
    } else {
        match strategy {
            MergeStrategy::Ours => false,
            MergeStrategy::Theirs => true,
            MergeStrategy::Fail => {
                return Err(anyhow!(
                    "Merge conflict: recipients or vault key material changed differently on both branches."
                ));
            }
        }
    };
    let result_keys = if use_theirs { &theirs_keys } else { &ours_keys };

    let mut result_vault = if use_theirs {
        theirs_vault.clone()
    } else {
        ours_vault.clone()
    };
    result_vault.file_path = Some(ours_path.clone());

    let all_groups: BTreeSet<String> = base_vault
        .entries
        .keys()
        .chain(ours_vault.entries.keys())
        .chain(theirs_vault.entries.keys())
        .cloned()
        .collect();

    let mut conflicts = Vec::new();

    for group_name in all_groups {
        let base_g = base_vault.entries.get(&group_name);
        let ours_g = ours_vault.entries.get(&group_name);
        let theirs_g = theirs_vault.entries.get(&group_name);

        let action = match (base_g.is_some(), ours_g.is_some(), theirs_g.is_some()) {
            (true, true, false) if ours_g == base_g => GroupAction::Delete,
            (true, true, false) => match strategy {
                MergeStrategy::Ours => GroupAction::UseOurs,
                MergeStrategy::Theirs => GroupAction::Delete,
                MergeStrategy::Fail => {
                    conflicts.push(format!(
                        "Group '{group_name}' modified locally but deleted on incoming branch."
                    ));
                    continue;
                }
            },
            (true, false, true) if theirs_g == base_g => GroupAction::Delete,
            (true, false, true) => match strategy {
                MergeStrategy::Ours => GroupAction::Delete,
                MergeStrategy::Theirs => GroupAction::UseTheirs,
                MergeStrategy::Fail => {
                    conflicts.push(format!(
                        "Group '{group_name}' deleted locally but modified on incoming branch."
                    ));
                    continue;
                }
            },
            (true, false, false) => GroupAction::Delete,
            _ => GroupAction::Merge,
        };

        if matches!(action, GroupAction::Delete) {
            result_vault.entries.remove(&group_name);
            continue;
        }

        let mut all_tags = BTreeSet::new();
        all_tags.insert(BASE_TAG.to_string());
        for g in [base_g, ours_g, theirs_g].into_iter().flatten() {
            all_tags.extend(g.tags.keys().cloned());
        }

        for tag_name in all_tags {
            let tag_opt = (tag_name != BASE_TAG).then_some(tag_name.as_str());

            let base_entries =
                fetch_scope_map(&base_vault, &group_name, tag_opt, &base_keys.master_dek)?;
            let ours_entries =
                fetch_scope_map(&ours_vault, &group_name, tag_opt, &ours_keys.master_dek)?;
            let theirs_entries =
                fetch_scope_map(&theirs_vault, &group_name, tag_opt, &theirs_keys.master_dek)?;
            let result_entries = if use_theirs {
                &theirs_entries
            } else {
                &ours_entries
            };

            let mut all_keys = BTreeSet::new();
            match action {
                GroupAction::UseOurs => {
                    all_keys.extend(ours_entries.keys().chain(result_entries.keys()).cloned())
                }
                GroupAction::UseTheirs => {
                    all_keys.extend(theirs_entries.keys().chain(result_entries.keys()).cloned())
                }
                GroupAction::Merge => all_keys.extend(
                    base_entries
                        .keys()
                        .chain(ours_entries.keys())
                        .chain(theirs_entries.keys())
                        .cloned(),
                ),
                GroupAction::Delete => unreachable!(),
            }

            for key in all_keys {
                let current = result_entries.get(&key);
                let resolved: Option<&DecryptedValue> = match action {
                    GroupAction::UseOurs => ours_entries.get(&key),
                    GroupAction::UseTheirs => theirs_entries.get(&key),
                    GroupAction::Merge => match resolve_entry(
                        base_entries.get(&key),
                        ours_entries.get(&key),
                        theirs_entries.get(&key),
                        *strategy,
                    ) {
                        Some(value) => value,
                        None => {
                            conflicts.push(format!(
                                "Key '{key}' in group '{group_name}' [tag: '{tag_name}'] (conflicting modifications)"
                            ));
                            continue;
                        }
                    },
                    GroupAction::Delete => unreachable!(),
                };
                if resolved == current {
                    continue;
                }

                match resolved {
                    Some(DecryptedValue::Text(val)) => {
                        if matches!(current, Some(DecryptedValue::File { .. })) {
                            result_vault.remove_entry(
                                &result_keys.signing_key,
                                Some(&group_name),
                                tag_opt,
                                Some(&key),
                            )?;
                        }
                        result_vault.set_entry(
                            result_keys,
                            Some(&group_name),
                            tag_opt,
                            &key,
                            val.as_str(),
                        )?;
                    }
                    Some(DecryptedValue::File {
                        env_name,
                        bytes,
                        file_name,
                        file_mode,
                    }) => {
                        if matches!(current, Some(DecryptedValue::Text(_))) {
                            result_vault.remove_entry(
                                &result_keys.signing_key,
                                Some(&group_name),
                                tag_opt,
                                Some(&key),
                            )?;
                        }
                        result_vault.set_file_entry_raw(
                            result_keys,
                            Some(&group_name),
                            tag_opt,
                            &key,
                            env_name,
                            bytes.as_slice(),
                            file_name.clone(),
                            *file_mode,
                        )?;
                    }
                    None => {
                        if current.is_some() {
                            result_vault.remove_entry(
                                &result_keys.signing_key,
                                Some(&group_name),
                                tag_opt,
                                Some(&key),
                            )?;
                        }
                    }
                }
            }
        }
    }

    if !conflicts.is_empty() {
        eprintln!("[envseal] Merge conflict(s) encountered:");
        for c in &conflicts {
            eprintln!("  - {c}");
        }
        return Err(anyhow!("Merge halted due to conflicts. Resolve manually or re-run with --strategy=ours or --strategy=theirs."));
    }

    let is_local = result_vault.is_local();
    result_vault.entries.retain(|group_name, group| {
        group.tags.retain(|_, tag| !tag.entries.is_empty());
        !group.base.is_empty()
            || !group.tags.is_empty()
            || (is_local && group_name == LOCAL_GROUP_NAME)
    });

    result_vault.validate_bindings()?;
    result_vault.seal_integrity(&result_keys.signing_key)?;
    // Git passes an ephemeral %A path, so avoid leaving a persistent .lock sidecar next to it.
    result_vault.save_unlocked()?;

    eprintln!(
        "[envseal] Successfully merged and resealed vault at '{}'",
        ours_path.display()
    );
    Ok(())
}

fn fetch_scope_map(
    vault: &Vault,
    group_name: &str,
    tag: Option<&str>,
    master_dek: &[u8; crypto::KEY_LEN],
) -> Result<BTreeMap<String, DecryptedValue>> {
    let mut map = BTreeMap::new();
    let scope_tag = tag.unwrap_or(BASE_TAG);
    let Some(entries) = vault.scope_entries(group_name, scope_tag) else {
        return Ok(map);
    };
    let scope_dek = crypto::derive_scope_dek(master_dek, group_name, scope_tag);
    let mut total_size = 0u64;

    for (k, entry) in entries {
        let entry_key = crypto::derive_entry_key(&scope_dek, k);
        let value = entry.decrypt(&entry_key)?;
        let size = match &value {
            DecryptedValue::Text(text) => text.len() as u64,
            DecryptedValue::File { bytes, .. } => bytes.len() as u64,
        };
        total_size = total_size.saturating_add(size);
        if total_size > MAX_TOTAL_DECRYPTED_SIZE {
            anyhow::bail!(
                "Decrypted merge inputs exceed the maximum supported total size of {} MB",
                MAX_TOTAL_DECRYPTED_SIZE / (1024 * 1024)
            );
        }
        map.insert(k.clone(), value);
    }

    Ok(map)
}
