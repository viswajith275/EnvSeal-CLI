use std::{
    io::{IsTerminal, Write},
    path::Path,
};

use crate::utils::{
    open_secret_output, resolve,
    vault::{DecryptedValue, Vault},
};
use anyhow::Result;

pub fn cmd_get(
    group: Option<&str>,
    tag: Option<&str>,
    key: &str,
    token: Option<&str>,
    global: bool,
    pref: Option<&str>,
    out_file: Option<&Path>,
    allow_env: bool,
) -> Result<()> {
    let vault = Vault::load(global, pref)?;
    let token_str = resolve::load_token(token)?;
    let auto_tag = resolve::auto_tag(&vault, group, tag);
    let mut decrypted_envs = resolve::resolve_environment(
        &vault,
        group,
        auto_tag.as_deref(),
        token_str.as_ref().map(|t| t.as_str()),
        allow_env,
        None,
        Some(&[key]),
    )?;

    match decrypted_envs.remove(key) {
        Some(DecryptedValue::Text(val)) => {
            if out_file.is_some() {
                anyhow::bail!(
                    "'-o/--out' is only supported for file secrets; '{key}' is a text secret"
                );
            }
            println!("{}: {}", key, val.as_str());
        }
        Some(DecryptedValue::File {
            env_name,
            bytes,
            file_name,
            file_mode,
        }) => {
            if let Some(out_path) = out_file {
                let mut f = open_secret_output(
                    out_path,
                    vault.file_path.as_deref(),
                    file_mode.unwrap_or(0o600),
                    "output file",
                )?;
                f.write_all(&bytes)?;
                eprintln!(
                    "Extracted file secret '{key}' (${env_name}) to '{}'",
                    out_path.display()
                );
            } else if std::io::stdout().is_terminal() {
                let name_info = file_name
                    .as_deref()
                    .map(|n| format!(" [file: {n}]"))
                    .unwrap_or_default();
                eprintln!(
                    "File secret '{key}' mapped to env '${env_name}'{name_info} ({} bytes)",
                    bytes.len()
                );
                eprintln!("Use '-o [PATH]' to write to disk or pipe stdout");
            } else {
                std::io::stdout().write_all(&bytes)?;
            }
        }
        None => {
            if token_str.is_some() {
                anyhow::bail!(
                    "No entry named '{key}' found, or the provided token lacks permission to decrypt it!"
                );
            }
            anyhow::bail!("No entry named '{key}' found!");
        }
    }

    Ok(())
}
