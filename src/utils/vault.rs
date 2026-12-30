use super::token::{TokenKeyMaterial, TokenManager, TokenPayload};
use super::{crypto, envelope, open_regular_read};
use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub const BASE_TAG: &str = "base";
pub const LOCAL_GROUP_NAME: &str = "project";
pub const MAX_SECRET_FILE_SIZE: u64 = 10 * 1024 * 1024; // 10 MB
pub const MAX_VAULT_SIZE: u64 = 64 * 1024 * 1024; // 64 MB
pub const MAX_TOTAL_DECRYPTED_SIZE: u64 = 64 * 1024 * 1024; // 64 MB
pub const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

pub struct VaultKeys {
    pub master_dek: Zeroizing<[u8; crypto::KEY_LEN]>,
    pub signing_key: SigningKey,
}

impl fmt::Debug for VaultKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeys")
            .field("master_dek", &"[REDACTED]")
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Default, Clone, PartialEq, Eq, Debug)]
pub struct Entry {
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub file_env: Option<String>,
    pub file_name: Option<String>,
    pub file_mode: Option<u32>,
}

/// Serializes text entries as "nonce:ciphertext" and file entries as tables.
impl Serialize for Entry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if let Some(env) = &self.file_env {
            use serde::ser::SerializeMap;
            let mut len = 3;
            if self.file_name.is_some() {
                len += 1;
            }
            if self.file_mode.is_some() {
                len += 1;
            }
            let mut map = serializer.serialize_map(Some(len))?;
            map.serialize_entry("nonce", &hex::encode(&self.nonce))?;
            map.serialize_entry("ciphertext", &hex::encode(&self.ciphertext))?;
            map.serialize_entry("file_env", env)?;
            if let Some(name) = &self.file_name {
                map.serialize_entry("file_name", name)?;
            }
            if let Some(mode) = self.file_mode {
                map.serialize_entry("file_mode", &mode)?;
            }
            map.end()
        } else {
            let val = format!(
                "{}:{}",
                hex::encode(&self.nonce),
                hex::encode(&self.ciphertext)
            );
            serializer.serialize_str(&val)
        }
    }
}

/// Deserializes either "nonce:ciphertext" strings or file-entry tables.
impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::{self, Visitor};

        struct EntryVisitor;

        impl<'de> Visitor<'de> for EntryVisitor {
            type Value = Entry;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a string 'nonce:ciphertext' or a table with nonce, ciphertext, and optional file_env")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let (nonce_hex, cipher_hex) = value
                    .split_once(':')
                    .ok_or_else(|| de::Error::custom("expected format 'nonce:ciphertext'"))?;
                Ok(Entry {
                    nonce: hex::decode(nonce_hex).map_err(de::Error::custom)?,
                    ciphertext: hex::decode(cipher_hex).map_err(de::Error::custom)?,
                    file_env: None,
                    file_name: None,
                    file_mode: None,
                })
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: de::MapAccess<'de>,
            {
                let mut nonce = None;
                let mut ciphertext = None;
                let mut file_env = None;
                let mut file_name = None;
                let mut file_mode = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "nonce" => {
                            let val: String = map.next_value()?;
                            nonce = Some(hex::decode(&val).map_err(de::Error::custom)?);
                        }
                        "ciphertext" => {
                            let val: String = map.next_value()?;
                            ciphertext = Some(hex::decode(&val).map_err(de::Error::custom)?);
                        }
                        "file_env" => {
                            file_env = map.next_value()?;
                        }
                        "file_name" => {
                            file_name = map.next_value()?;
                        }
                        "file_mode" => {
                            file_mode = map.next_value()?;
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                Ok(Entry {
                    nonce: nonce.ok_or_else(|| de::Error::missing_field("nonce"))?,
                    ciphertext: ciphertext.ok_or_else(|| de::Error::missing_field("ciphertext"))?,
                    file_env,
                    file_name,
                    file_mode,
                })
            }
        }

        deserializer.deserialize_any(EntryVisitor)
    }
}

#[derive(Serialize, Deserialize, Default, Clone, PartialEq, Eq, Debug)]
pub struct Tag {
    pub entries: BTreeMap<String, Entry>,
}

#[derive(Serialize, Deserialize, Default, Clone, PartialEq, Eq, Debug)]
pub struct Group {
    pub link: PathBuf,
    pub base: BTreeMap<String, Entry>,
    pub tags: BTreeMap<String, Tag>,
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Deserialize, Default, Clone, PartialEq, Eq, Debug)]
pub struct Vault {
    pub recipients: Vec<String>,
    pub envelope: String,
    #[serde(with = "hex_bytes")]
    pub public_key: Vec<u8>,
    #[serde(default, with = "hex_bytes")]
    pub signature: Vec<u8>,
    pub link_index: BTreeMap<PathBuf, String>,
    pub entries: BTreeMap<String, Group>,

    #[serde(skip)]
    pub file_path: Option<PathBuf>,
}

/// Held across a mutating read-modify-write so concurrent writers cannot lose updates.
pub struct VaultLock(File);

impl Drop for VaultLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn open_lock(lock_path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options
        .open(lock_path)
        .with_context(|| format!("Failed to open lock file '{}'", lock_path.display()))
}

#[derive(Serialize)]
struct SignableVault<'a> {
    pub recipients: &'a [String],
    pub envelope: &'a str,
    pub public_key: &'a [u8],
    pub link_index: &'a BTreeMap<PathBuf, String>,
    pub entries: &'a BTreeMap<String, Group>,
    pub signature: &'a [u8],
}

/// Represents the fully decrypted state of a secret.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum DecryptedValue {
    Text(Zeroizing<String>),
    File {
        env_name: String,
        bytes: Zeroizing<Vec<u8>>,
        file_name: Option<String>,
        file_mode: Option<u32>,
    },
}

/// Summary metadata for a listed secret.
pub struct SecretInfo {
    pub name: String,
    pub is_file: bool,
    pub env_name: Option<String>,
}

fn validate_scope_bindings(
    group_name: &str,
    tag_name: &str,
    base: &BTreeMap<String, Entry>,
    tag_entries: Option<&BTreeMap<String, Entry>>,
) -> Result<()> {
    let mut effective: BTreeMap<&String, &Entry> = base.iter().collect();
    if let Some(tag_entries) = tag_entries {
        for (name, entry) in tag_entries {
            if let Some(base_entry) = base.get(name) {
                if base_entry.file_env.is_some() != entry.file_env.is_some() {
                    anyhow::bail!(
                        "Collision: '{name}' changes between text and file secret in group '{group_name}' tag '{tag_name}'"
                    );
                }
            }
            effective.insert(name, entry);
        }
    }

    let mut bindings: BTreeMap<&str, &str> = BTreeMap::new();
    for (name, entry) in effective {
        let env_name = match &entry.file_env {
            Some(env_name) => {
                if !super::is_valid_env_key(env_name) {
                    anyhow::bail!(
                        "Invalid environment variable name '{env_name}' for file secret '{name}' in group '{group_name}' tag '{tag_name}'"
                    );
                }
                env_name.as_str()
            }
            None => name.as_str(),
        };
        if let Some(other) = bindings.insert(env_name, name.as_str()) {
            anyhow::bail!(
                "Collision: environment variable '{env_name}' is bound by both '{other}' and '{name}' in group '{group_name}' tag '{tag_name}'"
            );
        }
    }
    Ok(())
}

pub fn validate_text_value(value: &str) -> Result<()> {
    if value.contains('\0') {
        anyhow::bail!("Text secret values cannot contain NUL bytes");
    }
    Ok(())
}

impl Entry {
    pub fn decrypt(&self, entry_key: &[u8; crypto::KEY_LEN]) -> Result<DecryptedValue> {
        let mut pt_bytes =
            Zeroizing::new(crypto::decrypt(entry_key, &self.nonce, &self.ciphertext)?);

        if let Some(env_name) = &self.file_env {
            let is_zstd = pt_bytes.len() >= 4 && pt_bytes[0..4] == ZSTD_MAGIC;
            let final_bytes = if is_zstd {
                let mut decoder = zstd::stream::read::Decoder::new(pt_bytes.as_slice())?;
                let mut decompressed = Vec::new();
                decoder
                    .by_ref()
                    .take(MAX_SECRET_FILE_SIZE + 1)
                    .read_to_end(&mut decompressed)?;
                if decompressed.len() as u64 > MAX_SECRET_FILE_SIZE {
                    anyhow::bail!(
                        "File secret exceeds the maximum supported size of {} MB",
                        MAX_SECRET_FILE_SIZE / (1024 * 1024)
                    );
                }
                Zeroizing::new(decompressed)
            } else {
                if pt_bytes.len() as u64 > MAX_SECRET_FILE_SIZE {
                    anyhow::bail!(
                        "File secret exceeds the maximum supported size of {} MB",
                        MAX_SECRET_FILE_SIZE / (1024 * 1024)
                    );
                }
                pt_bytes
            };
            Ok(DecryptedValue::File {
                env_name: env_name.clone(),
                bytes: final_bytes,
                file_name: self.file_name.clone(),
                file_mode: self.file_mode.map(|m| (m & 0o700) | 0o600),
            })
        } else {
            let bytes = std::mem::take(&mut *pt_bytes);
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(err) => {
                    drop(Zeroizing::new(err.into_bytes()));
                    anyhow::bail!("Decrypted value is not valid UTF-8");
                }
            };
            Ok(DecryptedValue::Text(Zeroizing::new(text)))
        }
    }
}

fn matches_key_filter(name: &str, filter: Option<&[&str]>) -> bool {
    filter.is_none_or(|keys| keys.is_empty() || keys.contains(&name))
}

fn decrypted_size(value: &DecryptedValue) -> u64 {
    match value {
        DecryptedValue::Text(text) => text.len() as u64,
        DecryptedValue::File { bytes, .. } => bytes.len() as u64,
    }
}

#[derive(Serialize, Deserialize, Default)]
struct TrustStore {
    vaults: BTreeMap<String, String>,
}

fn trust_store_path() -> Result<PathBuf> {
    #[cfg(debug_assertions)]
    if let Ok(override_path) = env::var("ENVSEAL_TEST_TRUST_STORE") {
        return Ok(PathBuf::from(override_path));
    }
    Ok(super::config_dir()?.join("trusted_vaults.toml"))
}

fn vault_trust_key(path: &Path) -> String {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    canonical.to_string_lossy().into_owned()
}

impl Vault {
    fn verify_trusted_key(&self) -> Result<()> {
        let Some(path) = &self.file_path else {
            return Ok(());
        };
        let trust_path = trust_store_path()?;
        let parent = trust_path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let lock_path = Self::lock_path(&trust_path);
        let lock_file = open_lock(&lock_path)?;
        lock_file.lock().with_context(|| {
            format!(
                "Failed to acquire trust store lock '{}'",
                lock_path.display()
            )
        })?;
        let result = (|| {
            let mut store: TrustStore = match fs::read(&trust_path) {
                Ok(bytes) if bytes.is_empty() => TrustStore::default(),
                Ok(bytes) => {
                    let text =
                        String::from_utf8(bytes).context("Trust store is not valid UTF-8")?;
                    toml::from_str(&text).context("Trust store is corrupted")?
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => TrustStore::default(),
                Err(err) => return Err(err.into()),
            };
            let key = vault_trust_key(path);
            let actual = hex::encode(&self.public_key);
            match store.vaults.get(&key) {
                Some(pinned) if pinned.eq_ignore_ascii_case(&actual) => Ok(()),
                Some(_) => anyhow::bail!(
                    "SEAL TAMPERED: vault key for '{}' does not match the pinned trust anchor",
                    path.display()
                ),
                None => {
                    store.vaults.insert(key, actual);
                    let data = toml::to_string_pretty(&store)?;
                    let mut temp_file = NamedTempFile::new_in(parent)?;
                    temp_file.write_all(data.as_bytes())?;
                    temp_file.flush()?;
                    temp_file.as_file().sync_all()?;
                    temp_file.persist(&trust_path)?;
                    Ok(())
                }
            }
        })();
        let _ = lock_file.unlock();
        result
    }

    fn signable_bytes(&self) -> Result<Vec<u8>> {
        let sign = SignableVault {
            recipients: &self.recipients,
            envelope: &self.envelope,
            public_key: &self.public_key,
            link_index: &self.link_index,
            entries: &self.entries,
            signature: &[],
        };
        Ok(serde_json::to_vec(&sign)?)
    }

    pub fn seal_integrity(&mut self, signing_key: &SigningKey) -> Result<()> {
        let bytes = self.signable_bytes()?;
        self.signature = signing_key.sign(&bytes).to_bytes().to_vec();
        Ok(())
    }

    pub fn verify_signature(&self) -> Result<()> {
        let verifying_key = VerifyingKey::from_bytes(self.public_key.as_slice().try_into()?)
            .map_err(|_| anyhow!("Corrupted public key in vault"))?;
        let signature = Signature::from_slice(&self.signature)
            .map_err(|_| anyhow!("Corrupted signature format in vault"))?;
        verifying_key
            .verify(&self.signable_bytes()?, &signature)
            .map_err(|_| anyhow!("SEAL TAMPERED: Ed25519 signature verification failed"))?;
        Ok(())
    }

    pub fn verify_integrity(&self) -> Result<()> {
        self.verify_signature()?;
        self.verify_trusted_key()
    }

    pub fn scope_entries(&self, group_name: &str, tag: &str) -> Option<&BTreeMap<String, Entry>> {
        let group = self.entries.get(group_name)?;
        if tag == BASE_TAG {
            Some(&group.base)
        } else {
            group.tags.get(tag).map(|t| &t.entries)
        }
    }

    /// Returns effective entries for a group/tag with the active tag overriding base,
    /// paired with the tag scope each entry was encrypted under.
    pub fn effective_entries<'a, 'b>(
        &'a self,
        group_name: &str,
        active_tag: &'b str,
    ) -> Result<BTreeMap<&'a str, (&'a Entry, &'b str)>> {
        let group = self
            .entries
            .get(group_name)
            .ok_or_else(|| anyhow!("No group named '{group_name}'"))?;
        let mut target_entries = BTreeMap::new();
        for (name, entry) in &group.base {
            target_entries.insert(name.as_str(), (entry, BASE_TAG));
        }
        if active_tag != BASE_TAG {
            let tag_entries = group
                .tags
                .get(active_tag)
                .ok_or_else(|| anyhow!("Tag '{active_tag}' not found in group '{group_name}'"))?;
            for (name, entry) in &tag_entries.entries {
                target_entries.insert(name.as_str(), (entry, active_tag));
            }
        }
        Ok(target_entries)
    }

    pub fn decrypt_all(
        &self,
        master_dek: &[u8; crypto::KEY_LEN],
        group: Option<&str>,
        tag: Option<&str>,
        filter_keys: Option<&[&str]>,
    ) -> Result<BTreeMap<String, DecryptedValue>> {
        let group_name = self.resolve_group_name(group)?;
        let active_tag = tag.unwrap_or(BASE_TAG);
        let target_entries = self.effective_entries(&group_name, active_tag)?;

        let base_scope_dek = crypto::derive_scope_dek(master_dek, &group_name, BASE_TAG);
        let tag_scope_dek = if active_tag != BASE_TAG {
            Some(crypto::derive_scope_dek(
                master_dek,
                &group_name,
                active_tag,
            ))
        } else {
            None
        };

        let mut results = BTreeMap::new();
        let mut total_size = 0u64;

        for (name, (entry, entry_tag)) in target_entries {
            if !matches_key_filter(name, filter_keys) {
                continue;
            }
            let scope_dek = if entry_tag == BASE_TAG {
                &base_scope_dek
            } else {
                tag_scope_dek.as_ref().unwrap()
            };
            let entry_key = crypto::derive_entry_key(scope_dek, name);
            let value = entry.decrypt(&entry_key)?;
            total_size = total_size.saturating_add(decrypted_size(&value));
            if total_size > MAX_TOTAL_DECRYPTED_SIZE {
                anyhow::bail!(
                    "Decrypted secrets exceed the maximum supported total size of {} MB",
                    MAX_TOTAL_DECRYPTED_SIZE / (1024 * 1024)
                );
            }
            results.insert(name.to_string(), value);
        }

        Ok(results)
    }

    pub fn decrypt_from_token(
        &self,
        group: Option<&str>,
        tag: Option<&str>,
        token_payload: &TokenPayload,
        filter_keys: Option<&[&str]>,
    ) -> Result<BTreeMap<String, DecryptedValue>> {
        self.verify_integrity()?;
        let mut decrypted_map = BTreeMap::new();
        let group_name = self.resolve_group_name(group)?;
        let active_tag = tag.unwrap_or(BASE_TAG);
        let target_entries = self.effective_entries(&group_name, active_tag)?;

        let TokenKeyMaterial::GranularKeys(keys_map) = &token_payload.key_material;
        let mut total_size = 0u64;

        for (var_name, (entry, _)) in target_entries {
            if !matches_key_filter(var_name, filter_keys) {
                continue;
            }
            if let Some(derived_key_bytes) = keys_map.get(var_name) {
                if derived_key_bytes.len() != crypto::KEY_LEN {
                    anyhow::bail!(
                        "Decryption failed for '{var_name}'. Token is revoked or invalid."
                    );
                }
                let mut entry_key = Zeroizing::new([0u8; crypto::KEY_LEN]);
                entry_key.copy_from_slice(derived_key_bytes.as_slice());
                match entry.decrypt(&entry_key) {
                    Ok(dec_val) => {
                        total_size = total_size.saturating_add(decrypted_size(&dec_val));
                        if total_size > MAX_TOTAL_DECRYPTED_SIZE {
                            anyhow::bail!(
                                "Decrypted secrets exceed the maximum supported total size of {} MB",
                                MAX_TOTAL_DECRYPTED_SIZE / (1024 * 1024)
                            );
                        }
                        decrypted_map.insert(var_name.to_string(), dec_val);
                    }
                    Err(_) => {
                        anyhow::bail!(
                            "Decryption failed for '{var_name}'. Token is revoked or invalid."
                        );
                    }
                }
            }
        }
        Ok(decrypted_map)
    }

    pub fn master_scope(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(&self.public_key);
        hasher.update(self.envelope.as_bytes());
        format!("master_{}", hex::encode(hasher.finalize()))
    }

    /// Legacy v6 scope derived only from the vault public key.
    pub fn legacy_master_scope(&self) -> String {
        self.vault_identity_scope()
    }

    pub fn vault_identity_scope(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(&self.public_key);
        format!("master_{}", hex::encode(hasher.finalize()))
    }

    pub fn tag_scope(&self, group: Option<&str>, tag: &str) -> Result<String> {
        let group_name = self.resolve_group_name(group)?;
        Ok(format!(
            "{}_group_{}:{}_tag_{}:{}",
            self.vault_identity_scope(),
            group_name.len(),
            group_name,
            tag.len(),
            tag
        ))
    }

    pub fn token_scope_matches(&self, group: Option<&str>, tag: &str, scope: &str) -> Result<bool> {
        let expected = self.tag_scope(group, tag)?;
        if scope == expected {
            return Ok(true);
        }

        let suffix = expected.split_once("_group_").unwrap().1;
        let Some((master, token_suffix)) = scope.split_once("_group_") else {
            return Ok(false);
        };
        Ok(token_suffix == suffix
            && master.strip_prefix("master_").is_some_and(|hash| {
                hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            }))
    }

    fn find_local_seal(env_name: &str) -> Option<PathBuf> {
        let mut current_dir = env::current_dir().ok()?;
        loop {
            let candidate = current_dir.join(env_name);
            if candidate.exists() {
                return Some(candidate);
            }
            if current_dir.join(".git").exists()
                || current_dir.join(".hg").exists()
                || current_dir.join(".svn").exists()
            {
                break;
            }
            if !current_dir.pop() {
                break;
            }
        }
        None
    }

    pub fn lock_path(path: &Path) -> PathBuf {
        PathBuf::from(format!("{}.lock", path.display()))
    }

    pub fn resolve_path(
        force_local: bool,
        force_global: bool,
        pref: Option<&str>,
    ) -> Result<PathBuf> {
        #[cfg(debug_assertions)]
        {
            if let Ok(override_path) = std::env::var("ENVSEAL_TEST_PATH") {
                return Ok(PathBuf::from(override_path));
            }
        }
        let filename = match pref {
            Some(name) => format!(".{name}.envseal"),
            None => ".envseal".to_string(),
        };
        if force_local {
            return Ok(env::current_dir()?.join(filename));
        }
        if !force_global {
            if let Some(local_path) = Self::find_local_seal(&filename) {
                return Ok(local_path);
            }
            if let Some(name) = pref {
                anyhow::bail!(
                    "No vault found for profile '{name}' (expected '{}')",
                    filename
                );
            }
        }
        Ok(super::config_dir()?.join("seal-encrypted.toml"))
    }

    pub fn is_local(&self) -> bool {
        self.file_path.as_ref().is_some_and(|p| {
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            name == ".envseal" || name.ends_with(".envseal")
        })
    }

    pub fn init(
        recipients: Vec<String>,
        local: bool,
        global: bool,
        pref: Option<&str>,
    ) -> Result<()> {
        let path = Self::resolve_path(local, global, pref)?;
        if path.exists() {
            return Err(anyhow!("Seal already exists at {:?}!", path));
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let signing_seed = Zeroizing::new(crypto::generate_dek());
        let signing_key = SigningKey::from_bytes(&signing_seed);

        let public_key = signing_key.verifying_key().to_bytes().to_vec();
        let master_dek = Zeroizing::new(crypto::generate_dek());

        let envelope = envelope::wrap_vault_payload(&master_dek, &signing_key, &recipients)?;

        let mut entries = BTreeMap::new();
        if local {
            entries.insert(
                LOCAL_GROUP_NAME.to_string(),
                Group {
                    link: PathBuf::new(),
                    base: BTreeMap::new(),
                    tags: BTreeMap::new(),
                },
            );
        }

        let mut vault = Vault {
            recipients,
            envelope,
            public_key,
            signature: vec![],
            link_index: BTreeMap::new(),
            entries,
            file_path: Some(path),
        };
        vault.seal_integrity(&signing_key)?;
        vault.save()?;
        vault.verify_trusted_key()
    }

    pub fn load(force_global: bool, pref: Option<&str>) -> Result<Self> {
        let path = Self::resolve_path(false, force_global, pref)?;
        if !path.exists() {
            anyhow::bail!("No vault found. Run 'envseal init' first.");
        }
        let lock_path = Self::lock_path(&path);
        let lock_file = open_lock(&lock_path)?;
        lock_file
            .lock_shared()
            .with_context(|| format!("Failed to acquire read lock on '{}'", lock_path.display()))?;
        let result = Self::read_vault(&path);
        let _ = lock_file.unlock();
        result
    }

    /// Loads a vault while holding the exclusive lock until the returned guard is dropped.
    pub fn load_for_update(force_global: bool, pref: Option<&str>) -> Result<(Self, VaultLock)> {
        let path = Self::resolve_path(false, force_global, pref)?;
        if !path.exists() {
            anyhow::bail!("No vault found. Run 'envseal init' first.");
        }
        let lock_path = Self::lock_path(&path);
        let lock_file = open_lock(&lock_path)?;
        lock_file.lock().with_context(|| {
            format!("Failed to acquire write lock on '{}'", lock_path.display())
        })?;
        let vault = Self::read_vault(&path)?;
        Ok((vault, VaultLock(lock_file)))
    }

    fn read_vault(path: &Path) -> Result<Self> {
        let file = open_regular_read(path)
            .with_context(|| format!("Failed to open vault at '{}'", path.display()))?;
        let mut data = String::new();
        file.take(MAX_VAULT_SIZE + 1)
            .read_to_string(&mut data)
            .with_context(|| format!("Failed to read vault data from '{}'", path.display()))?;
        if data.len() as u64 > MAX_VAULT_SIZE {
            anyhow::bail!(
                "Vault at '{}' exceeds the maximum supported size of {} MB",
                path.display(),
                MAX_VAULT_SIZE / (1024 * 1024)
            );
        }

        let mut vault: Vault = toml::from_str(&data)
            .with_context(|| format!("Failed to parse vault at '{}'", path.display()))?;
        vault.file_path = Some(path.to_path_buf());
        Ok(vault)
    }

    pub fn load_from_file(path: &PathBuf) -> Result<Self> {
        if !path.exists() {
            anyhow::bail!("Vault file does not exist: {}", path.display());
        }
        let file = open_regular_read(path)
            .with_context(|| format!("Failed to open vault at '{}'", path.display()))?;
        let mut data = String::new();
        file.take(MAX_VAULT_SIZE + 1)
            .read_to_string(&mut data)
            .with_context(|| format!("Failed to read vault data from '{}'", path.display()))?;
        if data.len() as u64 > MAX_VAULT_SIZE {
            anyhow::bail!(
                "Vault at '{}' exceeds the maximum supported size of {} MB",
                path.display(),
                MAX_VAULT_SIZE / (1024 * 1024)
            );
        }
        let mut vault: Vault = toml::from_str(&data)?;
        vault.file_path = Some(path.clone());
        Ok(vault)
    }

    pub fn save(&self) -> Result<()> {
        let path = self.file_path.as_ref().context("Vault path not defined")?;
        let lock_path = Self::lock_path(path);
        let lock_file = open_lock(&lock_path)?;
        lock_file.lock().with_context(|| {
            format!("Failed to acquire write lock on '{}'", lock_path.display())
        })?;
        let result = self.save_unlocked();
        let _ = lock_file.unlock();
        result
    }

    /// Writes the vault atomically without creating a lock sidecar.
    /// Callers must serialize writes to the same path (or use an ephemeral one).
    pub fn save_unlocked(&self) -> Result<()> {
        let path = self.file_path.as_ref().context("Vault path not defined")?;

        // Drop legacy empty lock files without touching unrelated files.
        let legacy_lock = path.with_extension("lock");
        let lock_path = Self::lock_path(path);
        if legacy_lock != lock_path {
            if let Ok(meta) = fs::symlink_metadata(&legacy_lock) {
                if meta.file_type().is_file() && meta.len() == 0 {
                    let _ = fs::remove_file(&legacy_lock);
                }
            }
        }

        let parent_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut temp_file = NamedTempFile::new_in(parent_dir)?;
        let toml_data = toml::to_string_pretty(self)?;
        temp_file.write_all(toml_data.as_bytes())?;
        temp_file.flush()?;
        temp_file.as_file().sync_all()?;
        temp_file.persist(path)?;
        Ok(())
    }

    pub fn resolve_group_name(&self, group: Option<&str>) -> Result<String> {
        if self.is_local() {
            if let Some(name) = group {
                if name != LOCAL_GROUP_NAME {
                    return Err(anyhow!(
                        "Local vaults do not support multiple groups. Omit --group."
                    ));
                }
            }
            return Ok(LOCAL_GROUP_NAME.to_string());
        }
        if let Some(name) = group {
            return Ok(name.to_string());
        }
        let mut current = env::current_dir()?;
        loop {
            if let Some(group_name) = self.link_index.get(&current) {
                return Ok(group_name.clone());
            }
            if !current.pop() {
                break;
            }
        }
        Err(anyhow!(
            "No group linked to current directory. Run 'envseal link <group>' or pass --group."
        ))
    }

    pub fn unlock(&self, allow_env: bool) -> Result<VaultKeys> {
        self.verify_integrity()?;
        self.unlock_verified(allow_env)
    }

    /// Unlocks after the caller has already verified the signature and trust anchor.
    pub fn unlock_verified(&self, allow_env: bool) -> Result<VaultKeys> {
        let payload = envelope::unwrap_envelope(&self.envelope, None, allow_env)?;

        let mut master_dek = Zeroizing::new([0u8; crypto::KEY_LEN]);
        master_dek.copy_from_slice(&payload[..32]);
        let seed = Zeroizing::new(<[u8; 32]>::try_from(&payload[32..64]).unwrap());
        let signing_key = SigningKey::from_bytes(&seed);

        if self.public_key.as_slice() != signing_key.verifying_key().as_bytes() {
            anyhow::bail!("Vault public key does not match unlocked signing key");
        }

        Ok(VaultKeys {
            master_dek,
            signing_key,
        })
    }

    pub fn link_group(&mut self, signing_key: &SigningKey, group: &str) -> Result<()> {
        if self.is_local() {
            return Err(anyhow!("Local vaults cannot configure linking"));
        }
        if !self.entries.contains_key(group) {
            anyhow::bail!(
                "No group named '{group}'. Create it first with 'envseal set -G -g {group} <KEY>'."
            );
        }
        if let Some(existing_group) = self.entries.get(group) {
            if self
                .link_index
                .get(&existing_group.link)
                .is_some_and(|linked| linked == group)
            {
                self.link_index.remove(&existing_group.link);
            }
        }
        let cur_dir = env::current_dir()?;
        if let Some(previous_group) = self.link_index.get(&cur_dir).cloned() {
            if previous_group != group {
                if let Some(previous) = self.entries.get_mut(&previous_group) {
                    if previous.link == cur_dir {
                        previous.link.clear();
                    }
                }
            }
        }
        let group_entry = self.entries.entry(group.to_string()).or_default();
        group_entry.link = cur_dir.clone();
        self.link_index.insert(cur_dir, group.to_string());
        self.seal_integrity(signing_key)?;
        Ok(())
    }

    /// Validates environment-variable bindings in every group and tag scope.
    pub fn validate_bindings(&self) -> Result<()> {
        for (group_name, group) in &self.entries {
            validate_scope_bindings(group_name, BASE_TAG, &group.base, None)?;
            for (tag_name, tag) in &group.tags {
                validate_scope_bindings(group_name, tag_name, &group.base, Some(&tag.entries))?;
            }
        }
        Ok(())
    }

    fn scope_bindings<'a>(
        &'a self,
        group_name: &str,
        active_tag: &str,
    ) -> BTreeMap<&'a str, Option<&'a str>> {
        let mut bindings = BTreeMap::new();
        if let Some(group) = self.entries.get(group_name) {
            for (k, v) in &group.base {
                bindings.insert(k.as_str(), v.file_env.as_deref());
            }
            if active_tag != BASE_TAG {
                if let Some(t) = group.tags.get(active_tag) {
                    for (k, v) in &t.entries {
                        bindings.insert(k.as_str(), v.file_env.as_deref());
                    }
                }
            }
        }
        bindings
    }

    /// Stores a file secret entry and re-signs the vault.
    pub fn set_file_entry_raw(
        &mut self,
        keys: &VaultKeys,
        group: Option<&str>,
        tag: Option<&str>,
        name: &str,
        env_name: &str,
        data: &[u8],
        file_name: Option<String>,
        file_mode: Option<u32>,
    ) -> Result<()> {
        let group_name = self.resolve_group_name(group)?;
        let active_tag = tag.unwrap_or(BASE_TAG);
        let group_entry = self.entries.entry(group_name.clone()).or_default();

        let compressed = Zeroizing::new(zstd::stream::encode_all(data, 3)?);
        // Raw bytes starting with ZSTD_MAGIC would be mistaken for compressed data.
        let starts_with_zstd_magic = data.starts_with(&ZSTD_MAGIC);
        let stored_bytes = if compressed.len() < data.len() || starts_with_zstd_magic {
            compressed
        } else {
            Zeroizing::new(data.to_vec())
        };

        let scope_dek = crypto::derive_scope_dek(&keys.master_dek, &group_name, active_tag);
        let entry_key = crypto::derive_entry_key(&scope_dek, name);
        let (nonce, ciphertext) = crypto::encrypt(&entry_key, stored_bytes.as_slice())?;

        let entry = Entry {
            nonce: nonce.to_vec(),
            ciphertext,
            file_env: Some(env_name.to_string()),
            file_name,
            file_mode,
        };

        if active_tag == BASE_TAG {
            group_entry.base.insert(name.to_string(), entry);
        } else {
            let tag_entry = group_entry.tags.entry(active_tag.to_string()).or_default();
            tag_entry.entries.insert(name.to_string(), entry);
        }

        self.seal_integrity(&keys.signing_key)?;
        Ok(())
    }

    pub fn set_entry(
        &mut self,
        keys: &VaultKeys,
        group: Option<&str>,
        tag: Option<&str>,
        name: &str,
        value: &str,
    ) -> Result<()> {
        self.set_entry_unsealed(keys, group, tag, name, value)?;
        self.seal_integrity(&keys.signing_key)?;
        Ok(())
    }

    /// Inserts a text entry without re-signing; callers must call `seal_integrity` before saving.
    pub fn set_entry_unsealed(
        &mut self,
        keys: &VaultKeys,
        group: Option<&str>,
        tag: Option<&str>,
        name: &str,
        value: &str,
    ) -> Result<()> {
        validate_text_value(value)?;
        let group_name = self.resolve_group_name(group)?;
        let active_tag = tag.unwrap_or(BASE_TAG);
        let bindings = self.scope_bindings(&group_name, active_tag);

        if bindings
            .get(name)
            .is_some_and(|file_env| file_env.is_some())
        {
            anyhow::bail!(
                "'{name}' is currently a file secret, Use 'envseal remove' to delete it before setting it as a text secret"
            );
        }

        for (k, target_env) in bindings {
            if let Some(t_env) = target_env {
                if t_env == name {
                    anyhow::bail!(
                        "Collision: '{name}' is already the target env variable for file secret '{k}'"
                    );
                }
            }
        }

        let scope_dek = crypto::derive_scope_dek(&keys.master_dek, &group_name, active_tag);
        let entry_key = crypto::derive_entry_key(&scope_dek, name);
        let (nonce, ciphertext) = crypto::encrypt(&entry_key, value.as_bytes())?;

        let entry = Entry {
            nonce: nonce.to_vec(),
            ciphertext,
            file_env: None,
            file_name: None,
            file_mode: None,
        };

        let group_entry = self.entries.entry(group_name).or_default();
        if active_tag == BASE_TAG {
            group_entry.base.insert(name.to_string(), entry);
        } else {
            let tag_entry = group_entry.tags.entry(active_tag.to_string()).or_default();
            tag_entry.entries.insert(name.to_string(), entry);
        }

        Ok(())
    }

    pub fn set_text_entries_unsealed(
        &mut self,
        keys: &VaultKeys,
        group: Option<&str>,
        tag: Option<&str>,
        entries: &[(String, Zeroizing<String>)],
    ) -> Result<()> {
        let group_name = self.resolve_group_name(group)?;
        let active_tag = tag.unwrap_or(BASE_TAG);
        let mut file_bindings: BTreeMap<String, String> = BTreeMap::new();
        if let Some(group_entry) = self.entries.get(&group_name) {
            for (name, entry) in &group_entry.base {
                if let Some(env_name) = &entry.file_env {
                    file_bindings.insert(name.clone(), env_name.clone());
                }
            }
            if active_tag != BASE_TAG {
                if let Some(tag_entry) = group_entry.tags.get(active_tag) {
                    for (name, entry) in &tag_entry.entries {
                        match &entry.file_env {
                            Some(env_name) => {
                                file_bindings.insert(name.clone(), env_name.clone());
                            }
                            None => {
                                file_bindings.remove(name);
                            }
                        }
                    }
                }
            }
        }
        let mut env_bindings: BTreeMap<&str, &str> = BTreeMap::new();
        for (name, env_name) in &file_bindings {
            env_bindings.insert(env_name.as_str(), name.as_str());
        }

        let scope_dek = crypto::derive_scope_dek(&keys.master_dek, &group_name, active_tag);
        let group_entry = self.entries.entry(group_name).or_default();
        let target_entries = if active_tag == BASE_TAG {
            &mut group_entry.base
        } else {
            &mut group_entry
                .tags
                .entry(active_tag.to_string())
                .or_default()
                .entries
        };

        for (name, value) in entries {
            validate_text_value(value)?;
            if file_bindings.contains_key(name) {
                anyhow::bail!(
                    "'{name}' is currently a file secret, Use 'envseal remove' to delete it before setting it as a text secret"
                );
            }
            if let Some(file_key) = env_bindings.get(name.as_str()) {
                anyhow::bail!(
                    "Collision: '{name}' is already the target env variable for file secret '{file_key}'"
                );
            }
            let entry_key = crypto::derive_entry_key(&scope_dek, name);
            let (nonce, ciphertext) = crypto::encrypt(&entry_key, value.as_bytes())?;
            target_entries.insert(
                name.clone(),
                Entry {
                    nonce: nonce.to_vec(),
                    ciphertext,
                    file_env: None,
                    file_name: None,
                    file_mode: None,
                },
            );
        }
        Ok(())
    }

    pub fn set_file_entry(
        &mut self,
        keys: &VaultKeys,
        group: Option<&str>,
        tag: Option<&str>,
        name: &str,
        env_name: &str,
        path: &Path,
    ) -> Result<()> {
        if name.is_empty()
            || name.len() > 128
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            anyhow::bail!("Invalid file identifier: '{name}'");
        }

        if !super::is_valid_env_key(env_name) {
            anyhow::bail!("Invalid environment variable name: '{env_name}'");
        }

        let group_name = self.resolve_group_name(group)?;
        let active_tag = tag.unwrap_or(BASE_TAG);
        let bindings = self.scope_bindings(&group_name, active_tag);

        if bindings
            .get(name)
            .is_some_and(|file_env| file_env.is_none())
        {
            anyhow::bail!(
                "'{name}' is currently a text secret, Use 'envseal remove' to delete it before setting it as a file secret."
            );
        }

        for (k, target_env) in bindings {
            if k != name {
                if k == env_name {
                    anyhow::bail!(
                        "Collision: target env var '{env_name}' matches existing secret '{k}'"
                    );
                }
                if let Some(t_env) = target_env {
                    if t_env == env_name {
                        anyhow::bail!("Collision: target env var '{env_name}' is already used by file secret '{k}'");
                    }
                }
            }
        }

        let file = open_regular_read(path)
            .with_context(|| format!("Failed to open file secret '{}'", path.display()))?;
        #[cfg(unix)]
        let file_mode = {
            use std::os::unix::fs::PermissionsExt;
            file.metadata().ok().map(|m| {
                if m.permissions().mode() & 0o111 != 0 {
                    0o700
                } else {
                    0o600
                }
            })
        };
        #[cfg(not(unix))]
        let file_mode = None;

        let mut original = Zeroizing::new(Vec::new());
        file.take(MAX_SECRET_FILE_SIZE + 1)
            .read_to_end(&mut original)
            .with_context(|| format!("Failed to read file secret '{}'", path.display()))?;

        if original.len() as u64 > MAX_SECRET_FILE_SIZE {
            anyhow::bail!(
                "File exceeds the maximum supported size of {} MB",
                MAX_SECRET_FILE_SIZE / (1024 * 1024)
            );
        }

        let file_name = path.file_name().map(|n| n.to_string_lossy().to_string());

        self.set_file_entry_raw(
            keys,
            group,
            tag,
            name,
            env_name,
            original.as_slice(),
            file_name,
            file_mode,
        )
    }

    pub fn get_entry(
        &self,
        master_dek: &[u8; crypto::KEY_LEN],
        group: Option<&str>,
        tag: Option<&str>,
        name: &str,
    ) -> Result<Zeroizing<String>> {
        let group_name = self.resolve_group_name(group)?;
        let active_tag = tag.unwrap_or(BASE_TAG);
        let target_entries = self.effective_entries(&group_name, active_tag)?;
        let (entry, entry_tag) = target_entries
            .get(name)
            .copied()
            .ok_or_else(|| anyhow!("No entry '{name}' found in tag '{active_tag}' or base"))?;

        if entry.file_env.is_some() {
            anyhow::bail!("'{name}' is a file secret");
        }

        let scope_dek = crypto::derive_scope_dek(master_dek, &group_name, entry_tag);
        let entry_key = crypto::derive_entry_key(&scope_dek, name);
        match entry.decrypt(&entry_key)? {
            DecryptedValue::Text(text) => Ok(text),
            DecryptedValue::File { .. } => anyhow::bail!("'{name}' is a file secret"),
        }
    }

    pub fn remove_entry(
        &mut self,
        signing_key: &SigningKey,
        group: Option<&str>,
        tag: Option<&str>,
        name: Option<&str>,
    ) -> Result<()> {
        let group_name = self.resolve_group_name(group)?;
        let active_tag = tag.unwrap_or(BASE_TAG);
        let name_str = name.unwrap_or("");

        if tag.is_none() && name_str.is_empty() {
            if self.is_local() {
                anyhow::bail!("Cannot remove root group in local vault, Specify a key to delete!!");
            }
            let removed_group = self
                .entries
                .remove(&group_name)
                .ok_or_else(|| anyhow!("No group named '{group_name}'"))?;
            if self
                .link_index
                .get(&removed_group.link)
                .is_some_and(|linked| linked == &group_name)
            {
                self.link_index.remove(&removed_group.link);
            }
            self.seal_integrity(signing_key)?;
            return Ok(());
        }

        let group_entry = self
            .entries
            .get_mut(&group_name)
            .ok_or_else(|| anyhow!("No group named '{group_name}'"))?;

        if active_tag == BASE_TAG {
            if name_str.is_empty() {
                return Err(anyhow!("Cannot remove default '{BASE_TAG}' tag"));
            }
            group_entry
                .base
                .remove(name_str)
                .ok_or_else(|| anyhow!("No entry '{name_str}'"))?;
        } else if name_str.is_empty() {
            if group_entry.tags.remove(active_tag).is_none() {
                anyhow::bail!("Tag '{active_tag}' not found in group '{group_name}'");
            }
        } else {
            let tag_empty = {
                let tag_entry = group_entry
                    .tags
                    .get_mut(active_tag)
                    .context("Tag not found")?;
                tag_entry
                    .entries
                    .remove(name_str)
                    .ok_or_else(|| anyhow!("No entry '{name_str}'"))?;
                tag_entry.entries.is_empty()
            };
            if tag_empty {
                group_entry.tags.remove(active_tag);
            }
        }

        self.seal_integrity(signing_key)?;
        Ok(())
    }

    pub fn generate_token_keys(
        &self,
        master_dek: &[u8; crypto::KEY_LEN],
        group: Option<&str>,
        tag: Option<&str>,
        filter_keys: Option<&[String]>,
    ) -> Result<std::collections::HashMap<String, Zeroizing<Vec<u8>>>> {
        let group_name = self.resolve_group_name(group)?;
        let active_tag = tag.unwrap_or(BASE_TAG);
        let target_entries = self.effective_entries(&group_name, active_tag)?;
        if let Some(keys) = filter_keys {
            for key in keys {
                if !key.is_empty() && !target_entries.contains_key(key.as_str()) {
                    anyhow::bail!("No entry named '{key}' found in tag '{active_tag}' or base");
                }
            }
        }
        let mut token_keys = std::collections::HashMap::new();
        let base_scope_dek = crypto::derive_scope_dek(master_dek, &group_name, BASE_TAG);
        let tag_scope_dek = (active_tag != BASE_TAG)
            .then(|| crypto::derive_scope_dek(master_dek, &group_name, active_tag));

        for (var_name, (_, entry_tag)) in target_entries {
            if filter_keys.is_some_and(|fk| !fk.is_empty() && !fk.iter().any(|key| key == var_name))
            {
                continue;
            }
            let scope_dek = if entry_tag == BASE_TAG {
                &base_scope_dek
            } else {
                tag_scope_dek.as_ref().unwrap()
            };
            let entry_key = crypto::derive_entry_key(scope_dek, var_name);
            token_keys.insert(var_name.to_string(), Zeroizing::new(entry_key.to_vec()));
        }
        Ok(token_keys)
    }

    pub fn create_token(
        &self,
        signing_key: &SigningKey,
        master_dek: &[u8; crypto::KEY_LEN],
        group: Option<&str>,
        tag: Option<&str>,
        sub: &str,
        ttl_seconds: Option<u64>,
        description: Option<&str>,
        filter_keys: Option<&[String]>,
    ) -> Result<Zeroizing<String>> {
        let active_tag = tag.unwrap_or(BASE_TAG);
        let scope_str = self.tag_scope(group, active_tag)?;
        let keys = self.generate_token_keys(master_dek, group, tag, filter_keys)?;
        TokenManager::create(signing_key, &scope_str, keys, sub, ttl_seconds, description)
    }

    pub fn rotate_dek(&mut self, keys: &VaultKeys) -> Result<()> {
        let new_master_dek = crypto::generate_dek();
        self.envelope =
            envelope::wrap_vault_payload(&new_master_dek, &keys.signing_key, &self.recipients)?;

        for (g_name, g_entry) in self.entries.iter_mut() {
            // Re-encrypt base entries under the new master key.
            let base_scope_dek = crypto::derive_scope_dek(&new_master_dek, g_name, BASE_TAG);
            let old_base_scope_dek = crypto::derive_scope_dek(&keys.master_dek, g_name, BASE_TAG);
            for (k, entry) in g_entry.base.iter_mut() {
                let old_entry_key = crypto::derive_entry_key(&old_base_scope_dek, k);
                let pt_bytes = Zeroizing::new(crypto::decrypt(
                    &old_entry_key,
                    &entry.nonce,
                    &entry.ciphertext,
                )?);

                let new_entry_key = crypto::derive_entry_key(&base_scope_dek, k);
                let (n, c) = crypto::encrypt(&new_entry_key, &pt_bytes)?;
                entry.nonce = n.to_vec();
                entry.ciphertext = c;
            }

            // Re-encrypt tag entries under the new master key.
            for (t_name, t_entry) in g_entry.tags.iter_mut() {
                let tag_scope_dek = crypto::derive_scope_dek(&new_master_dek, g_name, t_name);
                let old_tag_scope_dek = crypto::derive_scope_dek(&keys.master_dek, g_name, t_name);
                for (k, entry) in t_entry.entries.iter_mut() {
                    let old_entry_key = crypto::derive_entry_key(&old_tag_scope_dek, k);
                    let pt_bytes = Zeroizing::new(crypto::decrypt(
                        &old_entry_key,
                        &entry.nonce,
                        &entry.ciphertext,
                    )?);

                    let new_entry_key = crypto::derive_entry_key(&tag_scope_dek, k);
                    let (n, c) = crypto::encrypt(&new_entry_key, &pt_bytes)?;
                    entry.nonce = n.to_vec();
                    entry.ciphertext = c;
                }
            }
        }
        self.seal_integrity(&keys.signing_key)?;
        Ok(())
    }

    pub fn list_groups(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    pub fn list_tags(&self, group: Option<&str>) -> Result<Vec<String>> {
        let group_name = self.resolve_group_name(group)?;
        let group_entry = self
            .entries
            .get(&group_name)
            .ok_or_else(|| anyhow!("No group named '{group_name}'"))?;
        let mut tags = Vec::new();
        if !group_entry.base.is_empty() {
            tags.push(BASE_TAG.to_string());
        }
        tags.extend(
            group_entry
                .tags
                .iter()
                .filter(|(_, tag)| !tag.entries.is_empty())
                .map(|(name, _)| name.clone()),
        );
        Ok(tags)
    }

    /// Lists secrets with file metadata (is_file, env_name).
    pub fn list_secrets(&self, group: Option<&str>, tag: Option<&str>) -> Result<Vec<SecretInfo>> {
        let group_name = self.resolve_group_name(group)?;
        let active_tag = tag.unwrap_or(BASE_TAG);
        let target_entries = self.effective_entries(&group_name, active_tag)?;
        let mut secrets = Vec::with_capacity(target_entries.len());
        for (name, (entry, _)) in target_entries {
            secrets.push(SecretInfo {
                name: name.to_string(),
                is_file: entry.file_env.is_some(),
                env_name: entry.file_env.clone(),
            });
        }
        Ok(secrets)
    }
}
