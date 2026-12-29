use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::Rng;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid node id format: {0}")]
    InvalidNodeId(String),
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid signature")]
    InvalidSignature,
}

/// 9-digit numeric identifier derived deterministically from an Ed25519 public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeId(String);

impl NodeId {
    /// Derives a 9-digit NodeId (range 100_000_000..=999_999_999) from an Ed25519 verifying key.
    pub fn from_verifying_key(key: &VerifyingKey) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"HIVECONNECT-NODE-ID-V1");
        hasher.update(key.as_bytes());
        let digest = hasher.finalize();
        let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
        let nine_digits = 100_000_000 + (val % 900_000_000);
        Self(format!("{nine_digits:09}"))
    }

    /// Parses a user-entered NodeId (with or without spaces/dashes, e.g. "849 204 715").
    pub fn parse(raw: &str) -> Result<Self, IdentityError> {
        let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() < 9 || digits.len() > 12 {
            return Err(IdentityError::InvalidNodeId(raw.to_string()));
        }
        Ok(Self(digits))
    }

    /// Returns the compact digit string (e.g., "849204715").
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Formats as grouped 3-digit blocks ("849 204 715").
    pub fn formatted(&self) -> String {
        self.0
            .as_bytes()
            .chunks(3)
            .map(|c| std::str::from_utf8(c).unwrap_or_default())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.formatted())
    }
}

/// Device or server Ed25519 cryptographic identity.
#[derive(Clone)]
pub struct NodeIdentity {
    signing_key: SigningKey,
    node_id: NodeId,
}

impl NodeIdentity {
    /// Generates a fresh Ed25519 keypair and derives its NodeId.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let node_id = NodeId::from_verifying_key(&signing_key.verifying_key());
        Self {
            signing_key,
            node_id,
        }
    }

    /// Restores an identity from raw 32-byte secret key material.
    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(bytes);
        let node_id = NodeId::from_verifying_key(&signing_key.verifying_key());
        Self {
            signing_key,
            node_id,
        }
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn node_id(&self) -> &NodeId {
        &self.node_id
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Returns pinned public key string formatted as `ed25519:<hex>`.
    pub fn pinned_public_key(&self) -> String {
        format!("ed25519:{}", hex::encode(self.verifying_key().as_bytes()))
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.verifying_key().as_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.signing_key.sign(message).to_bytes().to_vec()
    }

    pub fn verify_pinned(
        pinned: &str,
        message: &[u8],
        signature_bytes: &[u8],
    ) -> Result<(), IdentityError> {
        let hex_part = pinned.strip_prefix("ed25519:").unwrap_or(pinned);
        let raw_pk = hex::decode(hex_part).map_err(|_| IdentityError::InvalidPublicKey)?;
        let pk_arr: [u8; 32] = raw_pk
            .try_into()
            .map_err(|_| IdentityError::InvalidPublicKey)?;
        let verifying_key =
            VerifyingKey::from_bytes(&pk_arr).map_err(|_| IdentityError::InvalidPublicKey)?;

        let sig_arr: [u8; 64] = signature_bytes
            .try_into()
            .map_err(|_| IdentityError::InvalidSignature)?;
        let signature = Signature::from_bytes(&sig_arr);
        verifying_key
            .verify(message, &signature)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

/// Generates a 6-character unambiguous one-time session password.
pub fn generate_otp() -> String {
    const CHARSET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    (0..6)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// Hashes an unattended password with a random 16-byte salt (hex encoded `salt:digest`).
pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill(&mut salt);
    let digest = compute_salted_hash(&salt, password);
    format!("{}:{}", hex::encode(salt), hex::encode(digest))
}

/// Constant-time verification of a password against a stored `salt:digest` hash.
pub fn verify_password(password: &str, stored: &str) -> bool {
    let Some((salt_hex, digest_hex)) = stored.split_once(':') else {
        return false;
    };
    let Ok(salt) = hex::decode(salt_hex) else {
        return false;
    };
    let Ok(expected) = hex::decode(digest_hex) else {
        return false;
    };
    let actual = compute_salted_hash(&salt, password);
    if actual.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in actual.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn compute_salted_hash(salt: &[u8], password: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"HIVECONNECT-PW-V1");
    hasher.update(salt);
    hasher.update(password.as_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_id_is_deterministic_and_nine_digits() {
        let id = NodeIdentity::generate();
        let restored = NodeIdentity::from_secret_bytes(&id.secret_bytes());
        assert_eq!(id.node_id(), restored.node_id());
        assert_eq!(id.node_id().as_str().len(), 9);
        assert_eq!(id.node_id().formatted().len(), 11);
    }

    #[test]
    fn signature_pinning_verifies_and_rejects_tamper() {
        let id = NodeIdentity::generate();
        let msg = b"challenge-nonce-123";
        let sig = id.sign(msg);
        assert!(NodeIdentity::verify_pinned(&id.pinned_public_key(), msg, &sig).is_ok());
        assert!(NodeIdentity::verify_pinned(&id.pinned_public_key(), b"tampered", &sig).is_err());
    }

    #[test]
    fn password_hashing_and_otp() {
        let otp = generate_otp();
        assert_eq!(otp.len(), 6);
        let hashed = hash_password("super-secret-unattended");
        assert!(verify_password("super-secret-unattended", &hashed));
        assert!(!verify_password("wrong", &hashed));
    }
}
