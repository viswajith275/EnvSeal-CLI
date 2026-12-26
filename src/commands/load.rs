use crate::cli::OverrideArgs;
use crate::utils::is_valid_env_key;
use crate::utils::vault::DecryptedValue;
use crate::utils::{resolve, vault::Vault};
use anyhow::Result;
use std::collections::{BTreeMap, HashSet};
use zeroize::Zeroizing;

#[derive(Debug)]
enum ShellType {
    Posix,
    Fish,
    PowerShell,
    Cmd,
}

impl ShellType {
    fn from_name(name: &str) -> Self {
        let lower = name.to_lowercase();
        if lower.ends_with("fish") {
            ShellType::Fish
        } else if lower.ends_with("pwsh") || lower.ends_with("powershell") {
            ShellType::PowerShell
        } else if lower.ends_with("cmd") || lower.ends_with("cmd.exe") {
            ShellType::Cmd
        } else {
            ShellType::Posix
        }
    }
}

pub fn cmd_load(
    group: Option<&str>,
    tag: Option<&str>,
    keys: Vec<&str>,
    token: Option<&str>,
    global: bool,
    pref: Option<&str>,
    allow_env: bool,
    overrides: &OverrideArgs,
) -> Result<()> {
    let vault = Vault::load(global, pref)?;
    let group_name = vault.resolve_group_name(group)?;
    let auto_tag = resolve::auto_tag(&vault, group, tag);
    let location_label = if vault.is_local() { "local" } else { "global" };
    let message = if let Some(t) = auto_tag.as_deref() {
        match keys.is_empty() {
            true => format!(
                "loading envs from tag '{}' inside group '{}' {} seal!",
                t, group_name, location_label
            ),
            false => format!(
                "loading envs '{:?}' from tag '{}' inside group '{}' {} seal!",
                keys, t, group_name, location_label
            ),
        }
    } else {
        format!(
            "loading envs from group '{}' {} seal!",
            group_name, location_label
        )
    };
    eprintln!("{}", message);

    let token_str = resolve::load_token(token)?;
    let override_val = resolve::OverrideVals {
        keys: &overrides.r#override,
        with_global: overrides.with_global,
        global_group: overrides.global_group.as_deref(),
        global_tag: overrides.global_tag.as_deref(),
    };

    let mut resolved_entries = resolve::resolve_environment(
        &vault,
        group,
        auto_tag.as_deref(),
        token_str.as_ref().map(|t| t.as_str()),
        allow_env,
        Some(&override_val),
        (!keys.is_empty()).then_some(keys.as_slice()),
    )?;

    if !keys.is_empty() {
        let requested_set: HashSet<&str> = keys.iter().copied().collect();
        for key in &keys {
            if !resolved_entries.contains_key(*key) {
                eprintln!(
                    "Warning: '{}' was not found in the vault, or the provided token lacks permission to decrypt it. Skipping...",
                    key
                );
            }
        }
        resolved_entries.retain(|k, _| requested_set.contains(k.as_str()));
    }

    let mut text_envs = BTreeMap::new();
    for (key, dec_val) in resolved_entries {
        match dec_val {
            DecryptedValue::Text(val) => {
                text_envs.insert(key, val);
            }
            DecryptedValue::File { env_name, .. } => {
                // Informational warnings on stderr never pollute stdout eval pipelines
                eprintln!(
                    "Warning: Skipping file secret '{key}' (${env_name}), 'envseal load' only exports text variables, Use 'envseal run' or 'envseal get' instead for file secrets"
                );
            }
        }
    }

    let shell_name = std::env::var("SHELL").unwrap_or_else(|_| {
        if cfg!(windows) {
            "powershell".to_string()
        } else {
            "posix".to_string()
        }
    });
    let shell = ShellType::from_name(&shell_name);

    for (key, value) in text_envs {
        if !is_valid_env_key(&key) {
            eprintln!("Warning: Skipping invalid key '{key}' during load");
            continue;
        }
        match shell {
            ShellType::Posix => {
                let escaped_val = Zeroizing::new(value.replace('\'', "'\\''"));
                println!("export {}='{}'", key, escaped_val.as_str());
            }
            ShellType::Fish => {
                let escaped_val = Zeroizing::new(value.replace('\\', "\\\\").replace('\'', "\\'"));
                println!("set -gx {} '{}'", key, escaped_val.as_str());
            }
            ShellType::PowerShell => {
                let escaped_val = Zeroizing::new(value.replace('\'', "''"));
                println!("$env:{}='{}'", key, escaped_val.as_str());
            }
            ShellType::Cmd => {
                if value
                    .chars()
                    .any(|c| matches!(c, '"' | '%' | '!' | '\r' | '\n' | '\0'))
                {
                    eprintln!(
                        "Warning: Skipping '{key}' for cmd.exe output because its value contains characters that cannot be safely quoted"
                    );
                    continue;
                }
                println!("set \"{}={}\"", key, value.as_str());
            }
        }
    }

    Ok(())
}
