use crate::utils::{envelope, open_regular_read, strip_envseal_env, vault::Vault};
use anyhow::Context;
use anyhow::{anyhow, Result};
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};

const MAX_RECIPIENT_INPUT_SIZE: usize = 64 * 1024;

fn is_valid_github_username(username: &str) -> bool {
    (1..=39).contains(&username.len())
        && !username.starts_with('-')
        && !username.ends_with('-')
        && !username.contains("--")
        && username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn recipient_key(raw: &str) -> &str {
    raw.split('#').next().unwrap_or(raw).trim()
}

// caps stdin and file inputs at 64KB, update if needed
fn read_recipient_input(target: &str) -> Result<String> {
    // if start with @ fetch ssh keys from github
    if let Some(username) = target.strip_prefix('@') {
        if !is_valid_github_username(username) {
            anyhow::bail!("Invalid GitHub username '@{username}'");
        }
        // calls curl to fetch GitHub keys
        let mut cmd = Command::new("curl");
        strip_envseal_env(&mut cmd);
        let mut child = cmd
            .args(["-sSfL", &format!("https://github.com/{username}.keys")])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("Failed to run curl for @{username}"))?;
        let mut buffer = String::new();
        if let Some(stdout) = child.stdout.take() {
            stdout
                .take((MAX_RECIPIENT_INPUT_SIZE + 1) as u64)
                .read_to_string(&mut buffer)?;
        }
        if buffer.len() > MAX_RECIPIENT_INPUT_SIZE {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("GitHub key response exceeds maximum supported size of 64 KB");
        }
        let status = child.wait()?;
        if !status.success() {
            anyhow::bail!("Failed to fetch keys for GitHub user '@{username}'");
        }
        return Ok(buffer);
    }
    let mut buffer = String::new();
    if target == "-" {
        io::stdin()
            .take((MAX_RECIPIENT_INPUT_SIZE + 1) as u64)
            .read_to_string(&mut buffer)?;
        if buffer.len() > MAX_RECIPIENT_INPUT_SIZE {
            anyhow::bail!("Recipient input exceeds maximum supported size of 64 KB");
        }
    } else if Path::new(target).exists() {
        open_regular_read(Path::new(target))?
            .take((MAX_RECIPIENT_INPUT_SIZE + 1) as u64)
            .read_to_string(&mut buffer)?;
        if buffer.len() > MAX_RECIPIENT_INPUT_SIZE {
            anyhow::bail!("Recipient key file exceeds maximum supported size of 64 KB");
        }
    } else if !target.chars().any(char::is_whitespace)
        && (target.contains('/')
            || target.contains('\\')
            || target.starts_with('.')
            || target.ends_with(".pub"))
    {
        anyhow::bail!("Recipient key file '{target}' not found");
    } else {
        return Ok(target.to_string());
    }
    Ok(buffer)
}

fn extract_valid_keys(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| {
            l.parse::<age::x25519::Recipient>().is_ok() || l.parse::<age::ssh::Recipient>().is_ok()
        })
        .map(ToString::to_string)
        .collect()
}

pub fn cmd_identity() -> Result<()> {
    let pubkey = envelope::get_or_create_default_recipient()?;
    println!("{pubkey}");
    Ok(())
}

pub fn cmd_add(target: &str, global: bool, pref: Option<&str>, allow_env: bool) -> Result<()> {
    let (mut vault, _lock) = Vault::load_for_update(global, pref)?;
    let raw = read_recipient_input(target)?;
    let incoming = extract_valid_keys(&raw);

    if incoming.is_empty() {
        return Err(anyhow!("No valid Age or SSH public keys found in input!!"));
    }

    let mut to_add = Vec::new();
    for key in incoming {
        if !to_add.contains(&key)
            && !vault
                .recipients
                .iter()
                .any(|existing| recipient_key(existing) == key)
        {
            to_add.push(key);
        }
    }

    if to_add.is_empty() {
        eprintln!("Recipient(s) already present in vault.");
        return Ok(());
    }

    // Unlock and verify existing envelope integrity before mutating recipients
    let keys = vault.unlock(allow_env)?;
    let added = to_add.len();
    vault.recipients.extend(to_add);

    vault.envelope =
        envelope::wrap_vault_payload(&keys.master_dek, &keys.signing_key, &vault.recipients)?;
    vault.seal_integrity(&keys.signing_key)?;
    vault.save_unlocked()?;

    eprintln!("added {added} recipient(s). Vault re-encrypted.");
    Ok(())
}

pub fn cmd_list(global: bool, pref: Option<&str>) -> Result<()> {
    let vault = Vault::load(global, pref)?;
    vault.verify_integrity()?;
    for (i, r) in vault.recipients.iter().enumerate() {
        let (key, name) = r
            .split_once('#')
            .map(|(k, n)| (k.trim(), n.trim()))
            .unwrap_or((r.trim(), ""));

        if name.is_empty() {
            println!("[{i}] {key}");
        } else {
            println!("[{i}] {name:<12} ({key})");
        }
    }
    Ok(())
}

pub fn cmd_remove(target: &str, global: bool, pref: Option<&str>, allow_env: bool) -> Result<()> {
    let (mut vault, _lock) = Vault::load_for_update(global, pref)?;

    // linear scan over recipients
    let idx = if let Ok(i) = target.parse::<usize>() {
        if i < vault.recipients.len() {
            Some(i)
        } else {
            None
        }
    } else {
        vault.recipients.iter().position(|r| {
            let (k, name) = r
                .split_once('#')
                .map(|(k, n)| (k.trim(), n.trim()))
                .unwrap_or((r.trim(), ""));
            r == target || k == target || name.eq_ignore_ascii_case(target)
        })
    };

    let Some(target_idx) = idx else {
        return Err(anyhow!(
            "Recipient '{target}' not found by name, index, or key."
        ));
    };

    if vault.recipients.len() <= 1 {
        return Err(anyhow!(
            "Cannot remove the last recipient. Vault would become unrecoverable."
        ));
    }

    let keys = vault.unlock(allow_env)?;
    let removed = vault.recipients.remove(target_idx);

    vault.envelope =
        envelope::wrap_vault_payload(&keys.master_dek, &keys.signing_key, &vault.recipients)?;
    vault.seal_integrity(&keys.signing_key)?;
    vault.save_unlocked()?;

    eprintln!("Removed recipient '{removed}'. Vault re-encrypted.");
    Ok(())
}
