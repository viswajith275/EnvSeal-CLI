use crate::utils::format_env_value;
use crate::utils::parse_env_lines;
use crate::utils::{
    crypto, install_interrupt_handler, read_string_limited, stdio_is_terminal, strip_envseal_env,
    unlock, vault::validate_text_value, vault::Entry, vault::Vault, vault::BASE_TAG,
    vault::LOCAL_GROUP_NAME, vault::MAX_VAULT_SIZE, wait_for_child, ShredOnDropDir, WaitMode,
};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use zeroize::Zeroizing;

pub fn cmd_edit(
    group: Option<&str>,
    tag: Option<&str>,
    global: bool,
    pref: Option<&str>,
    allow_env: bool,
) -> Result<()> {
    // Keep the vault lock while the editor is open.
    let (mut vault, _lock) = Vault::load_for_update(global, pref)?;
    let master_keys = unlock::sudo_unlock(&vault, Some("edit"), allow_env)?;
    let group_name = vault.resolve_group_name(group)?;
    let active_tag = tag.unwrap_or(BASE_TAG);

    let scope_exists = vault
        .entries
        .get(&group_name)
        .is_some_and(|group| active_tag == BASE_TAG || group.tags.contains_key(active_tag));
    let (existing_text_keys, file_secrets): (Vec<String>, Vec<(String, String)>) = {
        let mut text_k = Vec::new();
        let mut file_k = BTreeMap::new();
        if scope_exists {
            for (name, (entry, entry_tag)) in vault.effective_entries(&group_name, active_tag)? {
                if let Some(ref env_name) = entry.file_env {
                    file_k.insert(name.to_string(), env_name.clone());
                } else if entry_tag == active_tag {
                    text_k.push(name.to_string());
                }
            }
        } else if let Some(group) = vault.entries.get(&group_name) {
            for (name, entry) in &group.base {
                if let Some(ref env_name) = entry.file_env {
                    file_k.insert(name.clone(), env_name.clone());
                }
            }
        }
        (text_k, file_k.into_iter().collect())
    };

    let mut initial_content = Zeroizing::new(String::new());
    initial_content.push_str(&format!(
        "# ==============================================================================\n\
         # envseal edit :: group='{group_name}', tag='{active_tag}'\n\
         # ==============================================================================\n"
    ));

    if !file_secrets.is_empty() {
        initial_content.push_str(
            "#\n\
             # ACTIVE FILE SECRETS (READ-ONLY IN THIS BUFFER)\n\
             # Decrypted to isolated temp paths during 'envseal run' and injected via:\n\
             #\n\
             #   SECRET IDENTIFIER          INJECTED ENV VARIABLE ($ENV_NAME)\n\
             #   ----------------------------------------------------------------------\n",
        );
        for (key, env_name) in &file_secrets {
            initial_content.push_str(&format!("#   {:<26} -> ${}\n", key, env_name));
        }
        initial_content.push_str(
            "#\n\
             # Note: Text variables below cannot reuse any of these keys or env_name values.\n\
             # To add/update: 'envseal set <KEY> --file <PATH> [--env-var <VAR>]'\n\
             # To remove:     'envseal remove <KEY>'\n\
             # ==============================================================================\n\n",
        );
    } else {
        initial_content.push_str(
            "# (No encrypted file secrets stored in this scope)\n\
             # ==============================================================================\n\n",
        );
    }

    for key in &existing_text_keys {
        if let Ok(val) = vault.get_entry(&master_keys.master_dek, Some(&group_name), tag, key) {
            initial_content.push_str(key);
            initial_content.push('=');
            initial_content.push_str(&format_env_value(&val));
            initial_content.push('\n');
        }
    }

    install_interrupt_handler();
    let temp_dir = ShredOnDropDir(tempfile::Builder::new().prefix("envseal-edit-").tempdir()?);
    let temp_path = temp_dir.0.path().join("secrets.env");
    {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut temp_file = options.open(&temp_path)?;
        temp_file.write_all(initial_content.as_bytes())?;
        temp_file.flush()?;
    }

    let fallback = if cfg!(windows) { "notepad" } else { "nano" };
    let editor_var = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_default();

    let trimmed = editor_var.trim();

    let parts: Vec<String> = if trimmed.is_empty() {
        vec![fallback.to_string()]
    } else if Path::new(trimmed).is_file() {
        vec![trimmed.to_string()]
    } else {
        let mut tokens = Vec::new();
        let mut current = String::new();
        let mut in_quotes = false;

        for c in trimmed.chars() {
            match c {
                '"' => in_quotes = !in_quotes,
                c if c.is_whitespace() && !in_quotes => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                _ => current.push(c),
            }
        }
        if !current.is_empty() {
            tokens.push(current);
        }

        if tokens.is_empty() {
            vec![fallback.to_string()]
        } else {
            tokens
        }
    };

    let mut editor = Command::new(&parts[0]);
    strip_envseal_env(&mut editor);
    editor.args(&parts[1..]).arg(&temp_path);
    let interactive = stdio_is_terminal();
    #[cfg(unix)]
    let group_baseline = if interactive {
        crate::utils::session::snapshot_process_group()
    } else {
        None
    };
    #[cfg(unix)]
    if !interactive {
        use std::os::unix::process::CommandExt;
        editor.process_group(0);
    }
    let editor_name = parts.first().map(String::as_str).unwrap_or(fallback);
    let mut child = editor.spawn().with_context(|| {
        format!("Failed to run editor '{editor_name}'. Set EDITOR or install it.")
    })?;
    let mode = if interactive {
        WaitMode::Shared
    } else {
        WaitMode::EphemeralGroup
    };
    let status = wait_for_child(&mut child, mode);
    #[cfg(unix)]
    if let Some(baseline) = group_baseline.as_ref() {
        crate::utils::session::kill_new_process_group_members(baseline);
    }
    let status = status.with_context(|| {
        format!("Failed to run editor '{editor_name}'. Set EDITOR or install it.")
    })?;

    if !status.success() {
        anyhow::bail!("Editor exited with error status: {status}!!");
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(&temp_path)
        .context("Failed to reopen edited secrets file")?;
    if !file.metadata()?.is_file() {
        anyhow::bail!("Edited secrets path is not a regular file");
    }
    let updated_content = Zeroizing::new(read_string_limited(
        file,
        MAX_VAULT_SIZE,
        "Edited vault content",
    )?);

    if updated_content.as_str() == initial_content.as_str() {
        eprintln!("No changes made");
        return Ok(());
    }

    let parsed = parse_env_lines(&updated_content)?;
    let new_map: BTreeMap<String, Zeroizing<String>> = parsed.into_iter().collect();
    let new_keys: HashSet<&str> = new_map.keys().map(String::as_str).collect();

    for (key, val) in &new_map {
        validate_text_value(val)?;
        if let Some((_, _)) = file_secrets.iter().find(|(f_key, _)| f_key == key) {
            anyhow::bail!(
                "Collision: '{key}' matches an existing file secret identifier.\n\
                Use 'envseal remove {key}' first if you want to replace it with a text variable."
            );
        }
        if let Some((f_key, env_name)) = file_secrets.iter().find(|(_, env_name)| env_name == key) {
            anyhow::bail!(
                "Collision: '{key}' is already the target env variable (${env_name}) for file secret '{f_key}'.\n\
                 Injecting a text secret under this name would conflict during runtime execution."
            );
        }
    }

    if existing_text_keys.is_empty() && new_map.is_empty() {
        eprintln!("No changes made");
        return Ok(());
    }

    let mut group_entry = vault.entries.remove(&group_name).unwrap_or_default();
    let scope_dek = crypto::derive_scope_dek(&master_keys.master_dek, &group_name, active_tag);

    for key in &existing_text_keys {
        if !new_keys.contains(key.as_str()) {
            if active_tag == BASE_TAG {
                group_entry.base.remove(key);
            } else if let Some(t) = group_entry.tags.get_mut(active_tag) {
                t.entries.remove(key);
            }
        }
    }

    for (key, val) in new_map {
        let entry_key = crypto::derive_entry_key(&scope_dek, &key);
        let (nonce, ciphertext) = crypto::encrypt(&entry_key, val.as_bytes())?;
        let entry = Entry {
            nonce: nonce.to_vec(),
            ciphertext,
            file_env: None,
            file_name: None,
            file_mode: None,
        };
        if active_tag == BASE_TAG {
            group_entry.base.insert(key, entry);
        } else {
            group_entry
                .tags
                .entry(active_tag.to_string())
                .or_default()
                .entries
                .insert(key, entry);
        }
    }

    group_entry.tags.retain(|_, tag| !tag.entries.is_empty());
    let keep_group = !group_entry.base.is_empty()
        || !group_entry.tags.is_empty()
        || (vault.is_local() && group_name == LOCAL_GROUP_NAME);
    if keep_group {
        vault.entries.insert(group_name.clone(), group_entry);
    } else {
        vault.link_index.remove(&group_entry.link);
    }

    vault.validate_bindings()?;
    vault.seal_integrity(&master_keys.signing_key)?;
    vault.save_unlocked()?;
    eprintln!("vault updated successfully.");
    Ok(())
}
