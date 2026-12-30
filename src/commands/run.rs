use crate::cli::OverrideArgs;
use crate::utils::vault::DecryptedValue;
use crate::utils::{
    install_interrupt_handler, log_session_ended, log_session_started, log_temp_secrets_removed,
    resolve, stdio_is_terminal, strip_envseal_env, vault::Vault, wait_for_child, ShredOnDrop,
    WaitMode,
};
use anyhow::{Context, Result};
use std::io::Write;
use std::process::Command;

pub fn cmd_run(
    group: Option<&str>,
    tag: Option<&str>,
    token: Option<&str>,
    command: &[String],
    global: bool,
    pref: Option<&str>,
    allow_env: bool,
    clear: bool,
    overrides: &OverrideArgs,
) -> Result<u8> {
    if command.is_empty() {
        anyhow::bail!("No command specified to run.");
    }

    let token_str = resolve::load_token(token)?;
    let vault = Vault::load(global, pref)?;

    let auto_tag = resolve::auto_tag(&vault, group, tag);

    let override_val = resolve::OverrideVals {
        keys: &overrides.r#override,
        with_global: overrides.with_global,
        global_group: overrides.global_group.as_deref(),
        global_tag: overrides.global_tag.as_deref(),
    };

    let env_vars = resolve::resolve_environment(
        &vault,
        group,
        auto_tag.as_deref(),
        token_str.as_ref().map(|t| t.as_str()),
        allow_env,
        Some(&override_val),
        None,
    )?;

    let mut child = Command::new(&command[0]);

    if clear {
        child.env_clear();
    } else {
        strip_envseal_env(&mut child);
    }

    child.args(&command[1..]);

    install_interrupt_handler();
    let mut active_temp_files = Vec::new();

    for (key, dec_val) in env_vars {
        match dec_val {
            DecryptedValue::Text(val) => {
                child.env(key, val.as_str());
            }
            DecryptedValue::File {
                env_name,
                bytes,
                file_name,
                file_mode,
            } => {
                #[cfg(not(unix))]
                let _ = file_mode;
                let suffix = file_name
                    .as_deref()
                    .and_then(|name| std::path::Path::new(name).extension())
                    .map(|ext| format!(".{}", ext.to_string_lossy()))
                    .unwrap_or_default();

                let mut builder = tempfile::Builder::new();
                builder.prefix(".envseal_");
                if !suffix.is_empty() {
                    builder.suffix(&suffix);
                }

                let mut temp = builder
                    .tempfile()
                    .context("Failed to allocate secure temporary file for secret")?;

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = file_mode.unwrap_or(0o600);
                    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(mode))
                        .context("Failed to set permissions on temporary secret file")?;
                }

                temp.write_all(&bytes)
                    .context("Failed to write decrypted file content to temporary secret file")?;
                temp.flush()?;
                // Close the write handle before exec: Linux rejects executing an open
                // writable file with ETXTBSY.
                let temp = ShredOnDrop(temp.into_temp_path());

                child.env(env_name, AsRef::<std::path::Path>::as_ref(&temp.0));
                active_temp_files.push(temp);
            }
        }
    }

    let interactive = stdio_is_terminal();
    #[cfg(unix)]
    if !interactive {
        use std::os::unix::process::CommandExt;
        child.process_group(0);
    }

    let mut child = child
        .spawn()
        .with_context(|| format!("Failed to execute command '{}'", command[0]))?;
    log_session_started(child.id(), !interactive);
    let mode = if interactive {
        WaitMode::Shared
    } else {
        WaitMode::ManagedGroup
    };
    let status = wait_for_child(&mut child, mode);
    log_session_ended();
    drop(active_temp_files);
    log_temp_secrets_removed();
    let status = status.with_context(|| format!("Failed to execute command '{}'", command[0]))?;

    #[cfg(unix)]
    let exit_code = {
        use std::os::unix::process::ExitStatusExt;
        if let Some(code) = status.code() {
            code as u8
        } else if let Some(sig) = status.signal() {
            (128 + sig) as u8
        } else {
            1
        }
    };
    #[cfg(not(unix))]
    let exit_code = status.code().unwrap_or(1) as u8;

    Ok(exit_code)
}
