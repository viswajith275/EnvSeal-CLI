use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const MAX_TOKEN_PAYLOAD_SIZE: u64 = 4 * 1024 * 1024; // 4 MB

#[derive(Serialize, Deserialize, Debug)]
pub enum TokenKeyMaterial {
    /// Token holds ONLY the pre-derived keys for specific variables
    GranularKeys(HashMap<String, Zeroizing<Vec<u8>>>),
}

#[derive(Serialize, Deserialize, Debug)]
pub struct TokenPayload {
    /// Scope (e.g, "group_project_tag_prod")
    pub scope: String,
    /// key material
    pub key_material: TokenKeyMaterial,
    /// Identity of the token creator / reason for creation
    pub sub: String,
    /// Issued at timestamp
    pub iat: u64,
    /// Expiration time of token (Dont trust this can be manipulated)
    pub exp: Option<u64>,
    /// Custom description
    pub description: Option<String>,
}

pub struct TokenManager;

impl TokenManager {
    /// Creates a self-contained Bearer Token containing the issuer public key
    pub fn create(
        signing_key: &SigningKey,
        scope: &str,
        keys: HashMap<String, Zeroizing<Vec<u8>>>,
        sub: &str,
        ttl_seconds: Option<u64>,
        description: Option<&str>,
    ) -> Result<Zeroizing<String>> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let expiry_time = match ttl_seconds {
            Some(t) => Some(
                now.checked_add(t)
                    .ok_or_else(|| anyhow!("Token expiry duration is too large"))?,
            ),
            None => None,
        };
        let payload = TokenPayload {
            scope: scope.to_string(),
            key_material: TokenKeyMaterial::GranularKeys(keys),
            sub: sub.to_string(),
            iat: now,
            exp: expiry_time,
            description: description.map(|s| s.to_string()),
        };

        let json_bytes = Zeroizing::new(serde_json::to_vec(&payload)?);
        let compressed_payload = Zeroizing::new(zstd::encode_all(json_bytes.as_slice(), 3)?);
        let payload_b64 = Zeroizing::new(URL_SAFE_NO_PAD.encode(&*compressed_payload));
        let pk_b64 = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());

        // self-contained 3-part token (verifing key, payload, signature)
        let signed_data = Zeroizing::new(format!("{pk_b64}.{}", payload_b64.as_str()));
        let signature = signing_key.sign(signed_data.as_bytes());
        let signature_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());

        Ok(Zeroizing::new(format!(
            "envseal_{}.{signature_b64}",
            signed_data.as_str()
        )))
    }

    pub fn verify_and_extract(token_str: &str, public_key: &[u8]) -> Result<TokenPayload> {
        let clean = token_str.strip_prefix("envseal_").unwrap_or(token_str);

        let (signed_data, signature_b64) = clean
            .rsplit_once('.')
            .ok_or_else(|| anyhow!("Invalid token format!!"))?;

        let (pk_b64, payload_b64) = signed_data
            .split_once('.')
            .ok_or_else(|| anyhow!("Invalid token format!!"))?;

        let decode = |s: &str| {
            URL_SAFE_NO_PAD
                .decode(s)
                .map_err(|_| anyhow!("Invalid token format!!"))
        };

        let pk_bytes = decode(pk_b64)?;
        if pk_bytes.as_slice() != public_key {
            return Err(anyhow!(
                "ACCESS DENIED: Token does not belong to this vault!"
            ));
        }

        let pk_array: [u8; 32] = pk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("Invalid token format!!"))?;
        let verifying_key =
            VerifyingKey::from_bytes(&pk_array).map_err(|_| anyhow!("Invalid token format!!"))?;
        let sign_bytes = decode(signature_b64)?;
        let signature_array: [u8; 64] = sign_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("Invalid token format!!"))?;
        let signature = Signature::from_bytes(&signature_array);

        verifying_key
            .verify(signed_data.as_bytes(), &signature)
            .map_err(|_| anyhow!("ACCESS DENIED: Token signature verification failed!!"))?;

        let compressed_payload = Zeroizing::new(decode(payload_b64)?);

        let mut decoder = zstd::stream::read::Decoder::new(compressed_payload.as_slice())
            .map_err(|_| anyhow!("Failed to decompress token payload!"))?;
        let mut json_bytes = Zeroizing::new(Vec::new());
        decoder
            .by_ref()
            .take(MAX_TOKEN_PAYLOAD_SIZE + 1)
            .read_to_end(&mut json_bytes)
            .map_err(|_| anyhow!("Failed to decompress token payload!"))?;
        if json_bytes.len() as u64 > MAX_TOKEN_PAYLOAD_SIZE {
            anyhow::bail!(
                "Token payload exceeds the maximum supported size of {} MB",
                MAX_TOKEN_PAYLOAD_SIZE / (1024 * 1024)
            );
        }

        let payload: TokenPayload =
            serde_json::from_slice(&json_bytes).map_err(|_| anyhow!("Invalid token payload!!"))?;

        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        if let Some(exp) = payload.exp {
            if now >= exp {
                return Err(anyhow!(
                    "Token expired, Create a new one to continue using!!"
                ));
            }
        }

        Ok(payload)
    }
}
