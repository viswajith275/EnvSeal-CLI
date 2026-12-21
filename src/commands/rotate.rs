use crate::utils::{session::SessionManager, unlock, vault::Vault};
use anyhow::Result;

pub fn cmd_rotate(global: bool, pref: Option<&str>, allow_env: bool) -> Result<()> {
    let (mut vault, _lock) = Vault::load_for_update(global, pref)?;
    let master_keys = unlock::sudo_unlock(&vault, None, allow_env)?;

    eprintln!("re-encrypting vault and rotating DEK...");

    let old_scope = vault.master_scope();
    vault.rotate_dek(&master_keys)?;
    vault.save_unlocked()?;

    SessionManager::clear_session_or_warn(&old_scope);
    SessionManager::clear_session_or_warn(&vault.legacy_master_scope());
    eprintln!("successfully rotated DEK. All previous tokens are now invalid.");
    Ok(())
}
