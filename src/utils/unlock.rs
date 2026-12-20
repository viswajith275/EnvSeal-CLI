use crate::utils::{
    session::{CachedKeys, SessionManager},
    vault::{Vault, VaultKeys},
};
use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

pub fn sudo_unlock(vault: &Vault, label: Option<&str>, allow_env: bool) -> Result<VaultKeys> {
    let scope = vault.master_scope();

    if let Ok(Some(CachedKeys::Master { dek, seed })) = SessionManager::get_active_keys(&scope) {
        vault.verify_integrity()?;
        return Ok(VaultKeys {
            master_dek: Zeroizing::new(dek),
            signing_key: SigningKey::from_bytes(&seed),
        });
    }
    let keys = vault.unlock(allow_env).with_context(|| match label {
        Some(l) => format!("Failed to unlock vault for '{l}' !!"),
        None => "Failed to unlock vault!!".to_string(),
    })?;

    SessionManager::cache_keys_or_warn(
        &scope,
        CachedKeys::Master {
            dek: *keys.master_dek,
            seed: keys.signing_key.to_bytes(),
        },
    );

    Ok(keys)
}
