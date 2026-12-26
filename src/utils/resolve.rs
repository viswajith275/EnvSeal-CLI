use crate::utils::vault::DecryptedValue;

use super::token::{TokenManager, MAX_TOKEN_PAYLOAD_SIZE};
use super::unlock;
use super::vault::{Vault, BASE_TAG};
use crate::utils::{read_string_limited, strip_envseal_env};
use anyhow::{anyhow, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;
use zeroize::Zeroizing;

// Base64 expands the payload by 4/3; keep headroom for the prefix, signature, and whitespace.
pub const MAX_TOKEN_INPUT_SIZE: u64 = MAX_TOKEN_PAYLOAD_SIZE * 2;

fn load_token_file(path: &str) -> Result<Zeroizing<String>> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Keep FIFOs/devices from blocking before the regular-file check.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("Failed to open token file '{path}'"))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("Failed to inspect token file '{path}'"))?;
    if !metadata.is_file() {
        anyhow::bail!("Token file '{path}' is not a regular file");
    }
    let content = Zeroizing::new(read_string_limited(
        file,
        MAX_TOKEN_INPUT_SIZE,
        &format!("Token file '{path}'"),
    )?);
    Ok(Zeroizing::new(content.trim().to_string()))
}

fn looks_like_token_path(raw: &str) -> bool {
    // shortcut: ambiguous token-like names (envseal-prefixed or two-dot) are treated as tokens; upgrade to an explicit --token-file flag if such file paths matter.
    raw.contains('/')
        || raw.contains('\\')
        || raw.starts_with('.')
        || (!raw.starts_with("envseal") && raw.matches('.').count() != 2)
}

fn resolve_token_target(trimmed: &str) -> Result<Zeroizing<String>> {
    if trimmed.is_empty() {
        anyhow::bail!("Token input is empty");
    }
    if Path::new(trimmed).exists() {
        return load_token_file(trimmed);
    }
    if looks_like_token_path(trimmed) {
        anyhow::bail!("Token file '{trimmed}' not found");
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

#[derive(Debug, Clone, Default)]
pub struct OverrideVals<'a> {
    pub keys: &'a [String],
    pub with_global: bool,
    pub global_group: Option<&'a str>,
    pub global_tag: Option<&'a str>,
}

impl<'a> OverrideVals<'a> {
    pub fn is_active(&self) -> bool {
        self.with_global || !self.keys.is_empty()
    }
}

// helper which analyse and parse token, stdin and token path
pub fn load_token(cli_token: Option<&str>) -> Result<Option<Zeroizing<String>>> {
    if let Some(target) = cli_token {
        let trimmed = target.trim();
        if trimmed == "-" {
            let buf = Zeroizing::new(read_string_limited(
                io::stdin(),
                MAX_TOKEN_INPUT_SIZE,
                "Token input",
            )?);
            let stdin_token = buf.trim();
            if stdin_token.is_empty() {
                anyhow::bail!("Token input is empty");
            }
            return Ok(Some(Zeroizing::new(stdin_token.to_string())));
        }
        return Ok(Some(resolve_token_target(trimmed)?));
    }

    if let Ok(env_tok) = std::env::var("ENVSEAL_TOKEN") {
        let env_tok = Zeroizing::new(env_tok);
        let trimmed = env_tok.trim();
        if !trimmed.is_empty() {
            return Ok(Some(resolve_token_target(trimmed)?));
        }
    }

    Ok(None)
}

/// Returns the current Git branch when it has a matching tag in the vault
pub fn auto_tag(vault: &Vault, group: Option<&str>, tag: Option<&str>) -> Option<String> {
    if tag.is_some() {
        return tag.map(str::to_string);
    }
    let grp = vault.resolve_group_name(group).ok()?;
    let group_entry = vault.entries.get(&grp)?;
    if group_entry.tags.is_empty() {
        return None;
    }
    let mut git_cmd = std::process::Command::new("git");
    strip_envseal_env(&mut git_cmd);
    let out = git_cmd
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let branch = String::from_utf8_lossy(&out.stdout).trim().to_string();
    group_entry
        .tags
        .get(&branch)
        .is_some_and(|tag| !tag.entries.is_empty())
        .then_some(branch)
}

/// Universally resolves variables, seamlessly switching between Token and Age
pub fn resolve_environment(
    vault: &Vault,
    group: Option<&str>,
    tag: Option<&str>,
    token: Option<&str>,
    allow_env: bool,
    overrides: Option<&OverrideVals>,
    filter_keys: Option<&[&str]>,
) -> Result<BTreeMap<String, DecryptedValue>> {
    let is_override_active = overrides.is_some_and(|o| o.is_active());

    if is_override_active && !vault.is_local() {
        anyhow::bail!(
            "Conflict: Cannot apply global overrides when already targeting a global vault."
        );
    }

    let mut decrypted_envs = if let Some(token_str) = token {
        let payload = TokenManager::verify_and_extract(token_str, &vault.public_key)?;
        let active_tag = tag.unwrap_or(BASE_TAG);
        if !vault.token_scope_matches(group, active_tag, &payload.scope)? {
            anyhow::bail!("Token scope mismatch: token was issued for a different group or tag");
        }
        vault.decrypt_from_token(group, tag, &payload, filter_keys)?
    } else {
        let active_tag = tag.unwrap_or(BASE_TAG);
        let master_keys = unlock::sudo_unlock(vault, None, allow_env)?;
        vault.decrypt_all(
            &master_keys.master_dek,
            group,
            Some(active_tag),
            filter_keys,
        )?
    };

    if let Some(vals) = overrides {
        if vals.is_active() {
            apply_global_overrides(&mut decrypted_envs, vals, allow_env)?;
        }
    }

    Ok(decrypted_envs)
}

fn apply_global_overrides(
    decrypted_envs: &mut BTreeMap<String, DecryptedValue>,
    vals: &OverrideVals,
    allow_env: bool,
) -> Result<()> {
    let global_vault = Vault::load(true, None).map_err(|e| {
        anyhow!("Global vault not found or could not be loaded for overrides (run 'envseal init -G'): {e}")
    })?;

    let target_group = match vals.global_group {
        Some(g) => g.to_string(),
        None => global_vault.resolve_group_name(None)?,
    };

    let target_tag = vals.global_tag.unwrap_or(BASE_TAG);
    let master_keys = unlock::sudo_unlock(&global_vault, Some("global overrides"), allow_env)?;

    let mut requested_keys: Vec<&str> = Vec::new();
    for raw_key in vals.keys {
        let key = raw_key.trim();
        if !key.is_empty() && !requested_keys.contains(&key) {
            requested_keys.push(key);
        }
    }
    let filter_keys = (!vals.with_global).then_some(requested_keys.as_slice());
    let mut available_globals = global_vault.decrypt_all(
        &master_keys.master_dek,
        Some(&target_group),
        Some(target_tag),
        filter_keys,
    )?;
    let mut override_count = 0;

    if vals.with_global {
        // fetch all keys and override local keys
        for (key, val) in available_globals {
            decrypted_envs.insert(key, val);
            override_count += 1;
        }
    } else {
        // fetch the values of specified keys and override/insert them
        let mut missing = Vec::new();
        for key in requested_keys {
            if let Some(val) = available_globals.remove(key) {
                decrypted_envs.insert(key.to_string(), val);
                override_count += 1;
            } else {
                missing.push(key.to_string());
            }
        }
        if !missing.is_empty() {
            anyhow::bail!(
                "Override key(s) not found in global vault (group: '{target_group}', tag: '{target_tag}'): {}",
                missing.join(", ")
            );
        }
    }

    if override_count > 0 {
        eprintln!(
            "[envseal] Applied {override_count} override variable(s) from global vault (group: '{target_group}', tag: '{target_tag}')"
        );
    }

    Ok(())
}
