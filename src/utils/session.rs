use super::crypto;
use anyhow::Result;
use base64::Engine;
use keyring::Entry;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SERVICE_NAME: &str = "envseal";
const SESSION_TIMEOUT_SEC: u64 = 600; // 10 minutes

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop, Clone)]
pub enum CachedKeys {
    Master {
        dek: [u8; crypto::KEY_LEN],
        seed: [u8; crypto::KEY_LEN],
    },
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SessionData {
    keys: CachedKeys,
    expires_at: u64,
}

pub struct SessionManager;

fn is_keyring_unavailable(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<keyring::Error>(),
        Some(keyring::Error::PlatformFailure(_) | keyring::Error::NoStorageAccess(_))
    )
}

impl SessionManager {
    fn get_entry(scope: &str) -> Result<Entry, keyring::Error> {
        Entry::new(SERVICE_NAME, scope)
    }

    /// Caches the keys and sets/resets the 10 minute timer
    pub fn cache_keys(scope: &str, keys: CachedKeys) -> Result<()> {
        let expires_at =
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + SESSION_TIMEOUT_SEC;
        let session = SessionData { keys, expires_at };
        let serialized_bytes = Zeroizing::new(serde_json::to_vec(&session)?);
        let serialized = base64::engine::general_purpose::STANDARD.encode(&*serialized_bytes);
        let entry = Self::get_entry(scope)?;
        entry.set_password(&serialized)?;
        Ok(())
    }

    /// Caches keys, ignoring failures when the OS keyring is unavailable.
    pub fn cache_keys_or_warn(scope: &str, keys: CachedKeys) {
        if let Err(err) = Self::cache_keys(scope, keys) {
            if !is_keyring_unavailable(&err) {
                eprintln!("[envseal] warning: could not cache session keys in OS keyring: {err}");
            }
        }
    }

    /// Removes the cached keys; an unavailable keyring means there is no cache to clear.
    pub fn clear_session(scope: &str) -> Result<()> {
        let entry = match Self::get_entry(scope) {
            Ok(entry) => entry,
            Err(keyring::Error::PlatformFailure(_) | keyring::Error::NoStorageAccess(_)) => {
                return Ok(())
            }
            Err(e) => return Err(e.into()),
        };
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(keyring::Error::PlatformFailure(_) | keyring::Error::NoStorageAccess(_)) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Clears cached keys after a vault change has already been saved, so warn instead of failing.
    pub fn clear_session_or_warn(scope: &str) {
        if let Err(err) = Self::clear_session(scope) {
            eprintln!(
                "[envseal] warning: could not clear cached session keys in OS keyring: {err}"
            );
        }
    }

    /// Retrieves the keys if it hasn't expired
    pub fn get_active_keys(scope: &str) -> Result<Option<CachedKeys>> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        if let Ok(entry) = Self::get_entry(scope) {
            if let Ok(encoded) = entry.get_password() {
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                    let zero_bytes = Zeroizing::new(bytes);
                    if let Ok(mut session) = serde_json::from_slice::<SessionData>(&zero_bytes) {
                        if now <= session.expires_at {
                            let valid_keys = std::mem::replace(
                                &mut session.keys,
                                CachedKeys::Master {
                                    dek: [0u8; 32],
                                    seed: [0u8; 32],
                                },
                            );
                            return Ok(Some(valid_keys));
                        } else {
                            let _ = Self::clear_session(scope);
                            return Ok(None);
                        }
                    }
                }
            }
        }
        Ok(None)
    }
}
