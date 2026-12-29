use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("encryption failed")]
    EncryptFailed,
    #[error("decryption failed or authentication tag invalid")]
    DecryptFailed,
    #[error("ciphertext too short")]
    MalformedCiphertext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E2eeRole {
    Initiator,
    Responder,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyExchangeBundle {
    pub x25519_public: [u8; 32],
    pub ed25519_public_hex: String,
    pub signature: Vec<u8>,
}

/// End-to-End Encrypted session using X25519 key agreement and ChaCha20-Poly1305 AEAD.
pub struct E2eeSession {
    send_cipher: ChaCha20Poly1305,
    recv_cipher: ChaCha20Poly1305,
    send_seq: u64,
    recv_highest_seq: u64,
    recv_initialized: bool,
}

impl E2eeSession {
    /// Generates an ephemeral-capable X25519 keypair for session negotiation.
    pub fn generate_ephemeral() -> (StaticSecret, [u8; 32]) {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        (secret, public.to_bytes())
    }

    /// Derives directional ChaCha20-Poly1305 ciphers from X25519 shared secret + transcript.
    pub fn establish(
        local_secret: StaticSecret,
        peer_public_bytes: [u8; 32],
        role: E2eeRole,
        transcript_salt: &[u8],
    ) -> Self {
        let peer_public = PublicKey::from(peer_public_bytes);
        let shared = local_secret.diffie_hellman(&peer_public);

        let key_i_to_r = derive_directional_key(shared.as_bytes(), transcript_salt, b"I2R");
        let key_r_to_i = derive_directional_key(shared.as_bytes(), transcript_salt, b"R2I");

        let (send_key, recv_key) = match role {
            E2eeRole::Initiator => (key_i_to_r, key_r_to_i),
            E2eeRole::Responder => (key_r_to_i, key_i_to_r),
        };

        Self {
            send_cipher: ChaCha20Poly1305::new(Key::from_slice(&send_key)),
            recv_cipher: ChaCha20Poly1305::new(Key::from_slice(&recv_key)),
            send_seq: 1,
            recv_highest_seq: 0,
            recv_initialized: false,
        }
    }

    /// Encrypts a plaintext payload and prepends its 8-byte sequence number.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let seq = self.send_seq;
        self.send_seq = self.send_seq.checked_add(1).ok_or(CryptoError::EncryptFailed)?;

        let nonce = seq_to_nonce(seq);
        let ciphertext = self
            .send_cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|_| CryptoError::EncryptFailed)?;

        let mut out = Vec::with_capacity(8 + ciphertext.len());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts a `[seq:8][ciphertext]` packet and guards against replay.
    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if packet.len() < 8 + 16 {
            return Err(CryptoError::MalformedCiphertext);
        }
        let seq = u64::from_be_bytes(packet[..8].try_into().unwrap());
        if self.recv_initialized && seq <= self.recv_highest_seq {
            // Strict monotonic check for ordered/reliable or sequential datagrams in MVP
            // For out-of-order UDP, a sliding replay window can be used; allow forward jumps.
            return Err(CryptoError::DecryptFailed);
        }

        let nonce = seq_to_nonce(seq);
        let plaintext = self
            .recv_cipher
            .decrypt(Nonce::from_slice(&nonce), &packet[8..])
            .map_err(|_| CryptoError::DecryptFailed)?;

        self.recv_highest_seq = seq;
        self.recv_initialized = true;
        Ok(plaintext)
    }
}

fn seq_to_nonce(seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn derive_directional_key(shared_secret: &[u8; 32], salt: &[u8], label: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"HIVECONNECT-E2EE-CHACHA20-V1");
    hasher.update(shared_secret);
    hasher.update(salt);
    hasher.update(label);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bidirectional_e2ee_roundtrip_and_replay_protection() {
        let (init_sec, init_pub) = E2eeSession::generate_ephemeral();
        let (resp_sec, resp_pub) = E2eeSession::generate_ephemeral();

        let mut initiator =
            E2eeSession::establish(init_sec, resp_pub, E2eeRole::Initiator, b"session-1");
        let mut responder =
            E2eeSession::establish(resp_sec, init_pub, E2eeRole::Responder, b"session-1");

        let enc1 = initiator.encrypt(b"hello screen frame").unwrap();
        let dec1 = responder.decrypt(&enc1).unwrap();
        assert_eq!(dec1, b"hello screen frame");

        // Replay of enc1 must fail
        assert!(responder.decrypt(&enc1).is_err());

        let enc2 = responder.encrypt(b"ack input").unwrap();
        let dec2 = initiator.decrypt(&enc2).unwrap();
        assert_eq!(dec2, b"ack input");
    }
}
