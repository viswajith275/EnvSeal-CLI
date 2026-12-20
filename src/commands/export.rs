use crate::cli::OverrideArgs;
use crate::utils::format_env_value;
use crate::utils::vault::DecryptedValue;
use crate::utils::{resolve, vault::Vault};
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::io::stdout;
use std::io::Write;
use std::path::Path;

pub fn cmd_export(
    group: Option<&str>,
    tag: Option<&str>,
    keys: Vec<&str>,
    token: Option<&str>,
    global: bool,
    pref: Option<&str>,
    output_path: &Path,
    allow_env: bool,
    overrides: &OverrideArgs,
) -> Result<()> {
    let vault = Vault::load(global, pref)?;
    let auto_tag = resolve::auto_tag(&vault, group, tag);

    // outputs as stdout if path == "_"
    let is_stdout = output_path == Path::new("-");

    if !is_stdout {
        let group_name = vault.resolve_group_name(group)?;
        let location = if vault.is_local() { "local" } else { "global" };
        let target = match auto_tag.as_deref() {
            Some(t) => format!("tag '{t}' inside group '{group_name}'"),
            None => format!("group '{group_name}'"),
        };
        if keys.is_empty() {
            eprintln!("exporting variable(s) from {target} {location} seal...");
        } else {
            eprintln!("exporting variable(s) {keys:?} from {target} {location} seal...");
        }
    }

    let token_str = resolve::load_token(token)?;

    let override_val = resolve::OverrideVals {
        keys: &overrides.r#override,
        with_global: overrides.with_global,
        global_group: overrides.global_group.as_deref(),
        global_tag: overrides.global_tag.as_deref(),
    };

    let mut decrypted_envs = resolve::resolve_environment(
        &vault,
        group,
        auto_tag.as_deref(),
        token_str.as_deref(),
        allow_env,
        Some(&override_val),
        (!keys.is_empty()).then_some(keys.as_slice()),
    )?;

    if !keys.is_empty() {
        for &key in &keys {
            if !decrypted_envs.contains_key(key) {
                eprintln!(
                    "Warning: '{key}' was not found in the vault, or the provided token lacks permission to decrypt it. Skipping..."
                );
            }
        }
        let requested: HashSet<&str> = keys.into_iter().collect();
        decrypted_envs.retain(|k, _| requested.contains(k.as_str()));
    }

    let mut buffer = String::new();
    let mut exported_count = 0;
    for (key, value) in &decrypted_envs {
        match value {
            DecryptedValue::Text(val) => {
                buffer.push_str(&format!("{}={}\n", key, format_env_value(val)));
                exported_count += 1;
            }
            DecryptedValue::File { env_name, .. } => {
                eprintln!(
                    "Warning: Skipping file secret '{key}' (${env_name}), Plaintext .env export only supports text variables"
                );
            }
        }
    }

    if is_stdout {
        stdout().write_all(buffer.as_bytes())?;
        return Ok(());
    }

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(output_path)
        .with_context(|| format!("Failed to open export file '{}'", output_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(output_path, fs::Permissions::from_mode(0o600));
    }

    file.write_all(buffer.as_bytes())
        .with_context(|| format!("Failed to write export file '{}'", output_path.display()))?;

    eprintln!(
        "Successfully exported {} variable(s) to '{}'",
        exported_count,
        output_path.display()
    );

    Ok(())
}
