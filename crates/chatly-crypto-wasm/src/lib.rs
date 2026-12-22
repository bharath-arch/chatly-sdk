//! Minimal WebAssembly bindings to `vodozemac`, covering only what Chatly uses.
//!
//! No cryptography is implemented here. Every type is a thin handle around the
//! `vodozemac` type of the same purpose. Use it through
//! `src/crypto/vodozemac/index.ts`, not directly.

use vodozemac::{
    Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature,
    megolm::{
        GroupSession, GroupSessionPickle, InboundGroupSession, InboundGroupSessionPickle,
        MegolmMessage, SessionConfig as MegolmConfig, SessionKey,
    },
    olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig as OlmConfig, SessionPickle},
};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

// Version 1 is the stable, interoperable protocol version. Version 2 is still
// behind vodozemac's "experimental-session-config" feature.
fn olm_config() -> OlmConfig {
    OlmConfig::version_1()
}

fn megolm_config() -> MegolmConfig {
    MegolmConfig::version_1()
}

fn error(error: impl std::fmt::Display) -> JsError {
    JsError::new(&error.to_string())
}

/// Used where the underlying error could describe part of a secret.
fn invalid(what: &str) -> JsError {
    JsError::new(&format!("invalid {what}"))
}

fn curve25519(key: &str) -> Result<Curve25519PublicKey, JsError> {
    Curve25519PublicKey::from_base64(key).map_err(error)
}

/// Verify an Ed25519 signature. Errors if it is not valid.
#[wasm_bindgen(js_name = verifySignature)]
pub fn verify_signature(public_key: &str, message: &[u8], signature: &str) -> Result<(), JsError> {
    let key = Ed25519PublicKey::from_base64(public_key).map_err(error)?;
    let signature = Ed25519Signature::from_base64(signature).map_err(error)?;
    key.verify(message, &signature).map_err(error)
}

/// A user's long-term identity plus their one-time keys.
#[wasm_bindgen]
pub struct WasmAccount(Account);

#[wasm_bindgen]
impl WasmAccount {
    #[wasm_bindgen(constructor)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Account::new())
    }

    #[wasm_bindgen(getter, js_name = identityKey)]
    pub fn identity_key(&self) -> String {
        self.0.curve25519_key().to_base64()
    }

    #[wasm_bindgen(getter, js_name = signingKey)]
    pub fn signing_key(&self) -> String {
        self.0.ed25519_key().to_base64()
    }

    pub fn sign(&self, message: &[u8]) -> String {
        self.0.sign(message).to_base64()
    }

    #[wasm_bindgen(getter, js_name = maxOneTimeKeys)]
    pub fn max_one_time_keys(&self) -> usize {
        self.0.max_number_of_one_time_keys()
    }

    #[wasm_bindgen(js_name = generateOneTimeKeys)]
    pub fn generate_one_time_keys(&mut self, count: usize) {
        self.0.generate_one_time_keys(count);
    }

    /// One-time keys that have not been marked as published.
    #[wasm_bindgen(js_name = unpublishedOneTimeKeys)]
    pub fn unpublished_one_time_keys(&self) -> Vec<String> {
        self.0
            .one_time_keys()
            .values()
            .map(|key| key.to_base64())
            .collect()
    }

    /// Replace the fallback key. The previous one is kept until the next call, so
    /// that messages already on their way can still be read.
    #[wasm_bindgen(js_name = generateFallbackKey)]
    pub fn generate_fallback_key(&mut self) -> Option<String> {
        self.0.generate_fallback_key();
        self.0
            .fallback_key()
            .values()
            .next()
            .map(|key| key.to_base64())
    }

    #[wasm_bindgen(js_name = markKeysAsPublished)]
    pub fn mark_keys_as_published(&mut self) {
        self.0.mark_keys_as_published();
    }

    #[wasm_bindgen(js_name = createOutboundSession)]
    pub fn create_outbound_session(
        &self,
        identity_key: &str,
        one_time_key: &str,
    ) -> Result<WasmSession, JsError> {
        self.0
            .create_outbound_session(
                olm_config(),
                curve25519(identity_key)?,
                curve25519(one_time_key)?,
            )
            .map(WasmSession)
            .map_err(error)
    }

    #[wasm_bindgen(js_name = createInboundSession)]
    pub fn create_inbound_session(
        &mut self,
        identity_key: &str,
        message_type: usize,
        ciphertext: &[u8],
    ) -> Result<WasmInboundSession, JsError> {
        let message = OlmMessage::from_parts(message_type, ciphertext).map_err(error)?;
        let OlmMessage::PreKey(message) = message else {
            return Err(invalid(
                "message: only a pre-key message can start a session",
            ));
        };
        let created = self
            .0
            .create_inbound_session(olm_config(), curve25519(identity_key)?, &message)
            .map_err(error)?;
        Ok(WasmInboundSession {
            session: Some(WasmSession(created.session)),
            plaintext: Zeroizing::new(created.plaintext),
        })
    }

    #[wasm_bindgen(js_name = exportSecretState)]
    pub fn export_secret_state(&self) -> Result<Vec<u8>, JsError> {
        serde_json::to_vec(&self.0.pickle()).map_err(|_| invalid("account state"))
    }

    #[wasm_bindgen(js_name = fromSecretState)]
    pub fn from_secret_state(mut state: Vec<u8>) -> Result<Self, JsError> {
        let pickle = serde_json::from_slice::<AccountPickle>(&state);
        state.zeroize();
        Ok(Self(pickle.map_err(|_| invalid("account state"))?.into()))
    }
}

/// The result of accepting a pre-key message.
#[wasm_bindgen]
pub struct WasmInboundSession {
    session: Option<WasmSession>,
    plaintext: Zeroizing<Vec<u8>>,
}

#[wasm_bindgen]
impl WasmInboundSession {
    #[wasm_bindgen(getter)]
    pub fn plaintext(&self) -> Vec<u8> {
        self.plaintext.to_vec()
    }

    /// Moves the session out. Returns `undefined` the second time.
    #[wasm_bindgen(js_name = takeSession)]
    pub fn take_session(&mut self) -> Option<WasmSession> {
        self.session.take()
    }
}

/// An encrypted Olm message.
#[wasm_bindgen]
pub struct WasmOlmMessage {
    message_type: usize,
    ciphertext: Vec<u8>,
}

#[wasm_bindgen]
impl WasmOlmMessage {
    #[wasm_bindgen(getter, js_name = messageType)]
    pub fn message_type(&self) -> usize {
        self.message_type
    }

    #[wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> Vec<u8> {
        self.ciphertext.clone()
    }
}

/// A 1:1 Olm session (Double Ratchet).
#[wasm_bindgen]
pub struct WasmSession(Session);

#[wasm_bindgen]
impl WasmSession {
    #[wasm_bindgen(getter)]
    pub fn id(&self) -> String {
        self.0.session_id()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<WasmOlmMessage, JsError> {
        let (message_type, ciphertext) = self.0.encrypt(plaintext).map_err(error)?.to_parts();
        Ok(WasmOlmMessage {
            message_type,
            ciphertext,
        })
    }

    pub fn decrypt(&mut self, message_type: usize, ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
        let message = OlmMessage::from_parts(message_type, ciphertext).map_err(error)?;
        self.0.decrypt(&message).map_err(error)
    }

    #[wasm_bindgen(js_name = exportSecretState)]
    pub fn export_secret_state(&self) -> Result<Vec<u8>, JsError> {
        serde_json::to_vec(&self.0.pickle()).map_err(|_| invalid("session state"))
    }

    #[wasm_bindgen(js_name = fromSecretState)]
    pub fn from_secret_state(mut state: Vec<u8>) -> Result<Self, JsError> {
        let pickle = serde_json::from_slice::<SessionPickle>(&state);
        state.zeroize();
        Ok(Self(pickle.map_err(|_| invalid("session state"))?.into()))
    }
}

/// The sending side of a Megolm group session.
#[wasm_bindgen]
pub struct WasmOutboundGroupSession(GroupSession);

#[wasm_bindgen]
impl WasmOutboundGroupSession {
    #[wasm_bindgen(constructor)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(GroupSession::new(megolm_config()))
    }

    #[wasm_bindgen(getter)]
    pub fn id(&self) -> String {
        self.0.session_id()
    }

    #[wasm_bindgen(getter, js_name = messageIndex)]
    pub fn message_index(&self) -> u32 {
        self.0.message_index()
    }

    /// Secret: whoever holds this can read every message from here on.
    #[wasm_bindgen(js_name = sessionKey)]
    pub fn session_key(&self) -> String {
        self.0.session_key().to_base64()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        self.0.encrypt(plaintext).to_bytes()
    }

    #[wasm_bindgen(js_name = exportSecretState)]
    pub fn export_secret_state(&self) -> Result<Vec<u8>, JsError> {
        serde_json::to_vec(&self.0.pickle()).map_err(|_| invalid("group session state"))
    }

    #[wasm_bindgen(js_name = fromSecretState)]
    pub fn from_secret_state(mut state: Vec<u8>) -> Result<Self, JsError> {
        let pickle = serde_json::from_slice::<GroupSessionPickle>(&state);
        state.zeroize();
        Ok(Self(
            pickle.map_err(|_| invalid("group session state"))?.into(),
        ))
    }
}

/// A decrypted Megolm message.
#[wasm_bindgen]
pub struct WasmGroupPlaintext {
    plaintext: Zeroizing<Vec<u8>>,
    message_index: u32,
}

#[wasm_bindgen]
impl WasmGroupPlaintext {
    #[wasm_bindgen(getter)]
    pub fn plaintext(&self) -> Vec<u8> {
        self.plaintext.to_vec()
    }

    #[wasm_bindgen(getter, js_name = messageIndex)]
    pub fn message_index(&self) -> u32 {
        self.message_index
    }
}

/// The receiving side of a Megolm group session.
#[wasm_bindgen]
pub struct WasmInboundGroupSession(InboundGroupSession);

#[wasm_bindgen]
impl WasmInboundGroupSession {
    #[wasm_bindgen(constructor)]
    pub fn new(mut session_key: String) -> Result<Self, JsError> {
        let key = SessionKey::from_base64(&session_key);
        session_key.zeroize();
        let key = key.map_err(|_| invalid("group session key"))?;
        Ok(Self(InboundGroupSession::new(&key, megolm_config())))
    }

    #[wasm_bindgen(getter)]
    pub fn id(&self) -> String {
        self.0.session_id()
    }

    #[wasm_bindgen(getter, js_name = firstKnownIndex)]
    pub fn first_known_index(&self) -> u32 {
        self.0.first_known_index()
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<WasmGroupPlaintext, JsError> {
        let message = MegolmMessage::from_bytes(ciphertext).map_err(error)?;
        let decrypted = self.0.decrypt(&message).map_err(error)?;
        Ok(WasmGroupPlaintext {
            plaintext: Zeroizing::new(decrypted.plaintext),
            message_index: decrypted.message_index,
        })
    }

    #[wasm_bindgen(js_name = exportSecretState)]
    pub fn export_secret_state(&self) -> Result<Vec<u8>, JsError> {
        serde_json::to_vec(&self.0.pickle()).map_err(|_| invalid("group session state"))
    }

    #[wasm_bindgen(js_name = fromSecretState)]
    pub fn from_secret_state(mut state: Vec<u8>) -> Result<Self, JsError> {
        let pickle = serde_json::from_slice::<InboundGroupSessionPickle>(&state);
        state.zeroize();
        Ok(Self(
            pickle.map_err(|_| invalid("group session state"))?.into(),
        ))
    }
}
