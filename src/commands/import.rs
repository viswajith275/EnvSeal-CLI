use crate::utils::parse_env_lines;
use crate::utils::vault::{Vault, MAX_SECRET_FILE_SIZE};
use crate::utils::{open_regular_read, read_string_limited, unlock};
use anyhow::{Context, Result};
use std::io::stdin;
use zeroize::Zeroizing;

pub fn cmd_import(
    group: Option<&str>,
    tag: Option<&str>,
    file_path: &str,
    global: bool,
    pref: Option<&str>,
    allow_env: bool,
) -> Result<()> {
    let raw = Zeroizing::new(if file_path == "-" {
        read_string_limited(stdin(), MAX_SECRET_FILE_SIZE, "Import input")?
    } else {
        let file = open_regular_read(std::path::Path::new(file_path))
            .with_context(|| format!("Failed to read import file '{}'", file_path))?;
        read_string_limited(
            file,
            MAX_SECRET_FILE_SIZE,
            &format!("Import file '{file_path}'"),
        )
        .with_context(|| format!("Failed to read import file '{}'", file_path))?
    });
    let parsed = parse_env_lines(&raw)?;
    let (mut vault, _lock) = Vault::load_for_update(global, pref)?;
    let master_keys = unlock::sudo_unlock(&vault, Some("import"), allow_env)?;
    let imported = parsed.len();
    vault.set_text_entries_unsealed(&master_keys, group, tag, &parsed)?;

    vault.validate_bindings()?;
    vault.seal_integrity(&master_keys.signing_key)?;
    vault.save_unlocked()?;
    eprintln!("successfully imported {imported} variable(s).");
    Ok(())
}
