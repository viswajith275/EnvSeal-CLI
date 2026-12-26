use crate::utils::vault::{Vault, VaultKeys};
use anyhow::{Context, Result};

pub fn sudo_unlock(vault: &Vault, label: Option<&str>, allow_env: bool) -> Result<VaultKeys> {
    vault.unlock(allow_env).with_context(|| match label {
        Some(l) => format!("Failed to unlock vault for '{l}' !!"),
        None => "Failed to unlock vault!!".to_string(),
    })
}
