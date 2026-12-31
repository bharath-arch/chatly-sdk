//! Minimal iOS and Android bindings to `vodozemac`, covering only what Chatly uses, and an
//! encrypted store for keys in `store.rs`.
//!
//! The same as `chatly-crypto-wasm`, for apps that cannot run WebAssembly. No
//! cryptography is implemented here. Every type is a thin handle around the
//! `vodozemac` type of the same purpose. Use it through `chatly-sdk-react-native`,
//! not directly.

mod store;

use std::sync::{Arc, Mutex, MutexGuard};

use vodozemac::{
    Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature,
    megolm::{
        GroupSession, GroupSessionPickle, InboundGroupSession, InboundGroupSessionPickle,
        MegolmMessage, SessionConfig as MegolmConfig, SessionKey,
    },
    olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig as OlmConfig, SessionPickle},
};
use zeroize::Zeroize;

uniffi::setup_scaffolding!();

/// Never describes a secret.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum CryptoError {
    #[error("{0}")]
    Failed(String),
}

type Result<T> = std::result::Result<T, CryptoError>;

fn error(error: impl std::fmt::Display) -> CryptoError {
    CryptoError::Failed(error.to_string())
}

/// Used where the underlying error could describe part of a secret.
fn invalid(what: &str) -> CryptoError {
    CryptoError::Failed(format!("invalid {what}"))
}

// Both must stay the same as in chatly-crypto-wasm, or phones and browsers cannot
// read each other's messages.
fn olm_config() -> OlmConfig {
    OlmConfig::version_1()
}

fn megolm_config() -> MegolmConfig {
    MegolmConfig::version_1()
}

fn curve25519(key: &str) -> Result<Curve25519PublicKey> {
    Curve25519PublicKey::from_base64(key).map_err(error)
}

/// After a panic a ratchet may be half changed, so it must not be used again. The
/// panic here becomes an error in JavaScript.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("an earlier call failed")
}

fn save(pickle: &impl serde::Serialize, what: &str) -> Result<Vec<u8>> {
    serde_json::to_vec(pickle).map_err(|_| invalid(what))
}

fn restore<T: serde::de::DeserializeOwned>(mut state: Vec<u8>, what: &str) -> Result<T> {
    let pickle = serde_json::from_slice(&state);
    state.zeroize();
    pickle.map_err(|_| invalid(what))
}

/// Verify an Ed25519 signature. Errors if it is not valid.
#[uniffi::export]
pub fn verify_signature(public_key: String, message: Vec<u8>, signature: String) -> Result<()> {
    let key = Ed25519PublicKey::from_base64(&public_key).map_err(error)?;
    let signature = Ed25519Signature::from_base64(&signature).map_err(error)?;
    key.verify(&message, &signature).map_err(error)
}

/// An encrypted Olm message.
#[derive(uniffi::Record)]
pub struct NativeOlmMessage {
    pub message_type: u32,
    pub ciphertext: Vec<u8>,
}

/// The result of accepting a pre-key message.
#[derive(uniffi::Record)]
pub struct NativeInboundSession {
    pub session: Arc<NativeSession>,
    pub plaintext: Vec<u8>,
}

/// A decrypted Megolm message.
#[derive(uniffi::Record)]
pub struct NativeGroupPlaintext {
    pub plaintext: Vec<u8>,
    pub message_index: u32,
}

/// A user's long-term identity plus their one-time keys.
#[derive(uniffi::Object)]
pub struct NativeAccount(Mutex<Account>);

#[uniffi::export]
impl NativeAccount {
    #[uniffi::constructor]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Mutex::new(Account::new()))
    }

    #[uniffi::constructor]
    pub fn from_secret_state(state: Vec<u8>) -> Result<Self> {
        let pickle: AccountPickle = restore(state, "account state")?;
        Ok(Self(Mutex::new(pickle.into())))
    }

    pub fn identity_key(&self) -> String {
        lock(&self.0).curve25519_key().to_base64()
    }

    pub fn signing_key(&self) -> String {
        lock(&self.0).ed25519_key().to_base64()
    }

    pub fn sign(&self, message: Vec<u8>) -> String {
        lock(&self.0).sign(&message).to_base64()
    }

    pub fn max_one_time_keys(&self) -> u32 {
        lock(&self.0).max_number_of_one_time_keys() as u32
    }

    pub fn generate_one_time_keys(&self, count: u32) {
        lock(&self.0).generate_one_time_keys(count as usize);
    }

    /// One-time keys that have not been marked as published.
    pub fn unpublished_one_time_keys(&self) -> Vec<String> {
        lock(&self.0)
            .one_time_keys()
            .values()
            .map(|key| key.to_base64())
            .collect()
    }

    /// Replace the fallback key. The previous one is kept until the next call, so
    /// that messages already on their way can still be read.
    pub fn generate_fallback_key(&self) -> Option<String> {
        let mut account = lock(&self.0);
        account.generate_fallback_key();
        account
            .fallback_key()
            .values()
            .next()
            .map(|key| key.to_base64())
    }

    pub fn mark_keys_as_published(&self) {
        lock(&self.0).mark_keys_as_published();
    }

    pub fn create_outbound_session(
        &self,
        identity_key: String,
        one_time_key: String,
    ) -> Result<NativeSession> {
        lock(&self.0)
            .create_outbound_session(
                olm_config(),
                curve25519(&identity_key)?,
                curve25519(&one_time_key)?,
            )
            .map(NativeSession::wrap)
            .map_err(error)
    }

    pub fn create_inbound_session(
        &self,
        identity_key: String,
        message_type: u32,
        ciphertext: Vec<u8>,
    ) -> Result<NativeInboundSession> {
        let message = OlmMessage::from_parts(message_type as usize, &ciphertext).map_err(error)?;
        let OlmMessage::PreKey(message) = message else {
            return Err(invalid(
                "message: only a pre-key message can start a session",
            ));
        };
        let created = lock(&self.0)
            .create_inbound_session(olm_config(), curve25519(&identity_key)?, &message)
            .map_err(error)?;
        Ok(NativeInboundSession {
            session: Arc::new(NativeSession::wrap(created.session)),
            plaintext: created.plaintext,
        })
    }

    pub fn export_secret_state(&self) -> Result<Vec<u8>> {
        save(&lock(&self.0).pickle(), "account state")
    }
}

/// A 1:1 Olm session (Double Ratchet).
#[derive(uniffi::Object)]
pub struct NativeSession(Mutex<Session>);

impl NativeSession {
    fn wrap(session: Session) -> Self {
        Self(Mutex::new(session))
    }
}

#[uniffi::export]
impl NativeSession {
    #[uniffi::constructor]
    pub fn from_secret_state(state: Vec<u8>) -> Result<Self> {
        let pickle: SessionPickle = restore(state, "session state")?;
        Ok(Self::wrap(pickle.into()))
    }

    pub fn id(&self) -> String {
        lock(&self.0).session_id()
    }

    pub fn encrypt(&self, mut plaintext: Vec<u8>) -> Result<NativeOlmMessage> {
        let encrypted = lock(&self.0).encrypt(&plaintext);
        plaintext.zeroize();
        let (message_type, ciphertext) = encrypted.map_err(error)?.to_parts();
        Ok(NativeOlmMessage {
            message_type: message_type as u32,
            ciphertext,
        })
    }

    pub fn decrypt(&self, message_type: u32, ciphertext: Vec<u8>) -> Result<Vec<u8>> {
        let message = OlmMessage::from_parts(message_type as usize, &ciphertext).map_err(error)?;
        lock(&self.0).decrypt(&message).map_err(error)
    }

    pub fn export_secret_state(&self) -> Result<Vec<u8>> {
        save(&lock(&self.0).pickle(), "session state")
    }
}

/// The sending side of a Megolm group session.
#[derive(uniffi::Object)]
pub struct NativeOutboundGroupSession(Mutex<GroupSession>);

#[uniffi::export]
impl NativeOutboundGroupSession {
    #[uniffi::constructor]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Mutex::new(GroupSession::new(megolm_config())))
    }

    #[uniffi::constructor]
    pub fn from_secret_state(state: Vec<u8>) -> Result<Self> {
        let pickle: GroupSessionPickle = restore(state, "group session state")?;
        Ok(Self(Mutex::new(pickle.into())))
    }

    pub fn id(&self) -> String {
        lock(&self.0).session_id()
    }

    pub fn message_index(&self) -> u32 {
        lock(&self.0).message_index()
    }

    /// Secret: whoever holds this can read every message from here on.
    pub fn session_key(&self) -> String {
        lock(&self.0).session_key().to_base64()
    }

    pub fn encrypt(&self, mut plaintext: Vec<u8>) -> Vec<u8> {
        let ciphertext = lock(&self.0).encrypt(&plaintext).to_bytes();
        plaintext.zeroize();
        ciphertext
    }

    pub fn export_secret_state(&self) -> Result<Vec<u8>> {
        save(&lock(&self.0).pickle(), "group session state")
    }
}

/// The receiving side of a Megolm group session.
#[derive(uniffi::Object)]
pub struct NativeInboundGroupSession(Mutex<InboundGroupSession>);

#[uniffi::export]
impl NativeInboundGroupSession {
    #[uniffi::constructor]
    pub fn new(mut session_key: String) -> Result<Self> {
        let key = SessionKey::from_base64(&session_key);
        session_key.zeroize();
        let key = key.map_err(|_| invalid("group session key"))?;
        Ok(Self(Mutex::new(InboundGroupSession::new(
            &key,
            megolm_config(),
        ))))
    }

    #[uniffi::constructor]
    pub fn from_secret_state(state: Vec<u8>) -> Result<Self> {
        let pickle: InboundGroupSessionPickle = restore(state, "group session state")?;
        Ok(Self(Mutex::new(pickle.into())))
    }

    pub fn id(&self) -> String {
        lock(&self.0).session_id()
    }

    pub fn first_known_index(&self) -> u32 {
        lock(&self.0).first_known_index()
    }

    pub fn decrypt(&self, ciphertext: Vec<u8>) -> Result<NativeGroupPlaintext> {
        let message = MegolmMessage::from_bytes(&ciphertext).map_err(error)?;
        let decrypted = lock(&self.0).decrypt(&message).map_err(error)?;
        Ok(NativeGroupPlaintext {
            plaintext: decrypted.plaintext,
            message_index: decrypted.message_index,
        })
    }

    pub fn export_secret_state(&self) -> Result<Vec<u8>> {
        save(&lock(&self.0).pickle(), "group session state")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first_message() -> (
        NativeAccount,
        NativeAccount,
        NativeSession,
        NativeInboundSession,
    ) {
        let (alice, bob) = (NativeAccount::new(), NativeAccount::new());
        bob.generate_one_time_keys(1);
        let key = bob.unpublished_one_time_keys().remove(0);
        bob.mark_keys_as_published();
        let session = alice
            .create_outbound_session(bob.identity_key(), key)
            .unwrap();
        let hello = session.encrypt(b"hello".to_vec()).unwrap();
        let received = bob
            .create_inbound_session(alice.identity_key(), hello.message_type, hello.ciphertext)
            .unwrap();
        (alice, bob, session, received)
    }

    #[test]
    fn two_people_talk_also_after_a_restart() {
        let (_alice, _bob, session, received) = first_message();
        assert_eq!(received.plaintext, b"hello");
        assert_eq!(received.session.id(), session.id());
        let restored =
            NativeSession::from_secret_state(received.session.export_secret_state().unwrap())
                .unwrap();
        let reply = restored.encrypt(b"hi".to_vec()).unwrap();
        let read = session.decrypt(reply.message_type, reply.ciphertext.clone());
        assert_eq!(read.unwrap(), b"hi");
        // The same message again
        assert!(
            session
                .decrypt(reply.message_type, reply.ciphertext)
                .is_err()
        );
    }

    #[test]
    fn a_one_time_key_works_once() {
        let (alice, bob) = (NativeAccount::new(), NativeAccount::new());
        bob.generate_one_time_keys(1);
        let key = bob.unpublished_one_time_keys().remove(0);
        let session = alice
            .create_outbound_session(bob.identity_key(), key)
            .unwrap();
        let hello = session.encrypt(b"hello".to_vec()).unwrap();
        let accept = || {
            bob.create_inbound_session(
                alice.identity_key(),
                hello.message_type,
                hello.ciphertext.clone(),
            )
        };
        assert!(accept().is_ok());
        assert!(accept().is_err());
    }

    #[test]
    fn groups_read_from_the_shared_index_on() {
        let sender = NativeOutboundGroupSession::new();
        let before = sender.encrypt(b"before".to_vec());
        let receiver = NativeInboundGroupSession::new(sender.session_key()).unwrap();
        let after = sender.encrypt(b"after".to_vec());
        assert_eq!(
            (receiver.first_known_index(), sender.message_index()),
            (1, 2)
        );
        assert_eq!(receiver.decrypt(after).unwrap().plaintext, b"after");
        assert!(receiver.decrypt(before).is_err());
    }

    #[test]
    fn changed_input_is_refused() {
        let (alice, _bob, session, _received) = first_message();
        let signature = alice.sign(b"message".to_vec());
        let verify = |message: &[u8]| {
            verify_signature(alice.signing_key(), message.to_vec(), signature.clone())
        };
        assert!(verify(b"message").is_ok());
        assert!(verify(b"massage").is_err());

        let mut message = session.encrypt(b"hello".to_vec()).unwrap();
        *message.ciphertext.last_mut().unwrap() ^= 1;
        assert!(
            session
                .decrypt(message.message_type, message.ciphertext)
                .is_err()
        );
        assert!(session.decrypt(7, vec![1, 2, 3]).is_err());
    }

    #[test]
    fn errors_say_nothing_about_a_secret() {
        let secret = br#"{"secret-marker": 1}"#.to_vec();
        let messages = [
            NativeAccount::from_secret_state(secret.clone()).err(),
            NativeSession::from_secret_state(secret.clone()).err(),
            NativeOutboundGroupSession::from_secret_state(secret.clone()).err(),
            NativeInboundGroupSession::from_secret_state(secret).err(),
            NativeInboundGroupSession::new("secret-marker".into()).err(),
        ];
        for message in messages {
            let message = message.unwrap().to_string();
            assert!(
                message.starts_with("invalid ") && !message.contains("marker"),
                "{message}"
            );
        }
    }
}
