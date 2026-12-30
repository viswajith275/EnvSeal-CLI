use age::secrecy::ExposeSecret;
use anyhow::{anyhow, Context, Result};
use ed25519_dalek::SigningKey;
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

use super::crypto::KEY_LEN;
use super::{read_file_string_limited, MAX_IDENTITY_FILE_SIZE};

fn home_dir() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    if let Ok(override_home) = std::env::var("ENVSEAL_TEST_HOME") {
        if !override_home.is_empty() {
            return Some(PathBuf::from(override_home));
        }
    }
    directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf())
}

fn envseal_identity_path() -> Option<PathBuf> {
    super::config_dir().ok().map(|dir| dir.join("identity.txt"))
}

/// Returns the default recipient key, creating an identity when needed.
pub fn get_or_create_default_recipient() -> Result<String> {
    // Prefer an existing SSH key.
    if let Some(home) = home_dir() {
        for name in &["id_ed25519.pub", "id_rsa.pub"] {
            let pub_path = home.join(".ssh").join(name);
            if pub_path.exists() {
                return Ok(read_file_string_limited(
                    &pub_path,
                    MAX_IDENTITY_FILE_SIZE,
                    "SSH public key",
                )?
                .trim()
                .to_string());
            }
        }
    }

    // Fall back to envseal's own identity file.
    let id_path = envseal_identity_path()
        .ok_or_else(|| anyhow!("Could not determine OS config directory"))?;

    if id_path.exists() {
        let contents = read_file_string_limited(&id_path, MAX_IDENTITY_FILE_SIZE, "identity file")?;
        for line in contents.lines() {
            let trimmed = line.trim();
            if let Ok(id) = trimmed.parse::<age::x25519::Identity>() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&id_path, fs::Permissions::from_mode(0o600)).with_context(
                        || {
                            format!(
                                "Failed to restrict permissions on identity file '{}'",
                                id_path.display()
                            )
                        },
                    )?;
                }
                return Ok(id.to_public().to_string());
            }
        }
        anyhow::bail!(
            "Identity file '{}' exists but contains no valid age identity; refusing to overwrite it. Repair or remove the file to generate a new identity.",
            id_path.display()
        );
    }

    // Create a new age identity in the config directory.
    if let Some(parent) = id_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let identity = age::x25519::Identity::generate();
    let pubkey = identity.to_public().to_string();
    let secret = identity.to_string();

    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(&id_path)
        .with_context(|| format!("Failed to create identity file '{}'", id_path.display()))?;
    writeln!(file, "# created by envseal")?;
    writeln!(file, "# public key: {pubkey}")?;
    writeln!(file, "{}", secret.expose_secret())?;

    eprintln!("[envseal] Generated new identity at {}", id_path.display());

    Ok(pubkey)
}

fn is_safe_identity_path(path: &std::path::Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() <= MAX_IDENTITY_FILE_SIZE)
}

/// Loads identities file by file so one bad file cannot hide valid keys.
pub fn read_identity_files(files: &[String]) -> Vec<Box<dyn age::Identity>> {
    let mut identities: Vec<Box<dyn age::Identity>> = Vec::new();
    let mut stdin_guard = age::cli_common::StdinGuard::new(false);
    for file in files {
        if !is_safe_identity_path(std::path::Path::new(file)) {
            continue;
        }
        if let Ok(discovered) =
            age::cli_common::read_identities(vec![file.clone()], None, &mut stdin_guard)
        {
            identities.extend(discovered);
        }
    }
    identities
}

pub fn discover_default_identities(allow_env: bool) -> Vec<Box<dyn age::Identity>> {
    let mut identities: Vec<Box<dyn age::Identity>> = Vec::new();
    let mut files = Vec::new();

    if allow_env {
        if let Ok(raw) = std::env::var("ENVSEAL_IDENTITY") {
            if let Ok(id) = raw.trim().parse::<age::x25519::Identity>() {
                identities.push(Box::new(id));
            }
        }
        if let Ok(path) = std::env::var("ENVSEAL_IDENTITY_FILE") {
            let p = PathBuf::from(path);
            if p.exists() && is_safe_identity_path(&p) {
                files.push(p.display().to_string());
            }
        }
    }

    if let Some(home) = home_dir() {
        for candidate in &[home.join(".ssh/id_ed25519"), home.join(".ssh/id_rsa")] {
            if candidate.exists() && is_safe_identity_path(candidate) {
                files.push(candidate.display().to_string());
            }
        }
    }

    if let Some(id_path) = envseal_identity_path() {
        if id_path.exists() && is_safe_identity_path(&id_path) {
            files.push(id_path.display().to_string());
        }
    }

    if !files.is_empty() {
        identities.extend(read_identity_files(&files));
    }

    identities
}

pub fn unwrap_envelope(
    armored: &str,
    extra_identity: Option<Box<dyn age::Identity>>,
    allow_env: bool,
) -> Result<Zeroizing<[u8; 64]>> {
    let mut identities = discover_default_identities(allow_env);

    if let Some(id) = extra_identity {
        identities.push(id);
    }

    if identities.is_empty() {
        return Err(anyhow!(
            "Access Denied: No identity found. Ensure ~/.ssh/id_ed25519 exists or set ENVSEAL_IDENTITY"
        ));
    }

    let decryptor = age::Decryptor::new(age::armor::ArmoredReader::new(armored.as_bytes()))?;

    let id_refs: Vec<&dyn age::Identity> = identities
        .iter()
        .map(|i| &**i as &dyn age::Identity)
        .collect();

    let mut reader = decryptor
        .decrypt(id_refs.into_iter())
        .map_err(|_| anyhow!("Access Denied: Identity not authorized for this environment"))?;

    let mut decrypted = [0u8; 64];
    reader.read_exact(&mut decrypted)?;
    Ok(Zeroizing::new(decrypted))
}

pub fn wrap_vault_payload(
    master_dek: &[u8; KEY_LEN],
    signing_key: &SigningKey,
    recipients: &[String],
) -> Result<String> {
    let mut payload = Zeroizing::new([0u8; 64]);
    payload[..32].copy_from_slice(master_dek);
    payload[32..].copy_from_slice(signing_key.to_bytes().as_slice());
    wrap_envelope(&payload, recipients)
}

pub fn wrap_envelope(payload: &[u8; 64], recipient_strings: &[String]) -> Result<String> {
    let mut recipients: Vec<Box<dyn age::Recipient>> = Vec::new();

    for r in recipient_strings {
        let clean = r.split('#').next().unwrap_or(r).trim();
        if let Ok(pubkey) = clean.parse::<age::x25519::Recipient>() {
            recipients.push(Box::new(pubkey));
        } else if let Ok(pubkey) = clean.parse::<age::ssh::Recipient>() {
            recipients.push(Box::new(pubkey));
        } else {
            return Err(anyhow!("Invalid recipient format: '{r}'"));
        }
    }

    if recipients.is_empty() {
        return Err(anyhow!("Vault must have at least one recipient"));
    }

    let encryptor =
        age::Encryptor::with_recipients(recipients.iter().map(|r| &**r as &dyn age::Recipient))
            .context("Failed to configure age encryptor")?;

    let mut output = Vec::new();
    let armor_writer =
        age::armor::ArmoredWriter::wrap_output(&mut output, age::armor::Format::AsciiArmor)?;
    let mut writer = encryptor.wrap_output(armor_writer)?;
    writer.write_all(payload)?;
    writer.finish()?.finish()?;

    String::from_utf8(output).context("Armor payload is not valid UTF-8")
}
