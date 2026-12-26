use crate::utils::{open_secret_output, unlock, vault::Vault};
use anyhow::{Context, Result};
use std::io::Write;
use std::path::PathBuf;

pub fn cmd_token(
    group: Option<&str>,
    tag: Option<&str>,
    name: &str,
    desc: Option<&str>,
    out_file: Option<&PathBuf>,
    allowed_keys: Vec<String>,
    ttl_seconds: Option<u64>,
    global: bool,
    pref: Option<&str>,
    allow_env: bool,
) -> Result<()> {
    let vault = Vault::load(global, pref)?;
    let master_keys = unlock::sudo_unlock(&vault, Some("token"), allow_env)?;

    let filter = (!allowed_keys.is_empty()).then_some(allowed_keys.as_slice());

    let token_string = vault.create_token(
        &master_keys.signing_key,
        &master_keys.master_dek,
        group,
        tag,
        name,
        ttl_seconds,
        desc,
        filter,
    )?;

    if let Some(path) = out_file {
        let mut file =
            open_secret_output(path, vault.file_path.as_deref(), 0o600, "token output file")?;

        file.write_all(token_string.as_bytes())
            .with_context(|| format!("Failed to write token to '{}'", path.display()))?;

        #[cfg(unix)]
        eprintln!(
            "Token successfully written to '{}' (permissions 0600).",
            path.display()
        );

        #[cfg(windows)]
        eprintln!(
            "Token successfully written to '{}'. Ensure folder permissions are restricted.",
            path.display()
        );
    } else {
        eprintln!("Token generated successfully. Pass via ENVSEAL_TOKEN or --token\n");
        println!("{}", token_string.as_str());
    }

    Ok(())
}
