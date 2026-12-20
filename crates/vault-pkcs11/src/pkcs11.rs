//! Safe PKCS#11 backend wrapping `cryptoki` for `AES-GCM` and `AES-KEY-WRAP-PAD`.

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as CryptokiError, RvError};
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use tracing::warn;
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::{
    build_key_wrap_pad_payload, decode_gcm_envelope, decode_kwp_envelope, encode_gcm_envelope,
    encode_kwp_envelope, validate_key_id, verify_key_wrap_pad_payload, KeyBackend, MechanismKind,
    AES_GCM_IV_LEN, AES_GCM_TAG_LEN, ROOT_KEY_LEN,
};

/// Configuration for connecting to a PKCS#11 token and wrapping key set.
pub struct Pkcs11Config {
    pub library_path: PathBuf,
    pub slot_id: Option<u64>,
    pub token_label: Option<String>,
    pub pin: Zeroizing<String>,
    pub key_label: String,
    pub previous_key_labels: Vec<String>,
    pub mechanism: MechanismKind,
}

impl fmt::Debug for Pkcs11Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11Config")
            .field("library_path", &self.library_path)
            .field("slot_id", &self.slot_id)
            .field("token_label", &self.token_label)
            .field("pin", &"[REDACTED]")
            .field("key_label", &self.key_label)
            .field("previous_key_labels", &self.previous_key_labels)
            .field("mechanism", &self.mechanism)
            .finish()
    }
}

/// Validates [`Pkcs11Config`] invariants before loading the vendor PKCS#11 module.
pub fn validate_pkcs11_config(cfg: &Pkcs11Config) -> Result<(), String> {
    if cfg.library_path.as_os_str().is_empty() {
        return Err("--library path must not be empty".into());
    }
    match (cfg.slot_id, cfg.token_label.as_deref()) {
        (Some(_), Some(_)) => {
            return Err("specify exactly one of --slot-id or --token-label".into());
        }
        (None, None) => {
            return Err("one of --slot-id or --token-label is required".into());
        }
        (None, Some(label)) if label.trim().is_empty() => {
            return Err("--token-label must not be empty".into());
        }
        _ => {}
    }
    validate_key_id(&cfg.key_label, "--key-label")?;
    for prev in &cfg.previous_key_labels {
        validate_key_id(prev, "--previous-key-label")?;
    }
    Ok(())
}

/// Trims at most one trailing `\r\n` or `\n` from a PIN file without stripping internal spaces.
pub fn trim_single_trailing_newline(mut raw: Zeroizing<String>) -> Zeroizing<String> {
    if raw.ends_with('\n') {
        raw.pop();
        if raw.ends_with('\r') {
            raw.pop();
        }
    }
    raw
}

struct SessionState {
    session: Session,
    active_handle: ObjectHandle,
    previous_handles: HashMap<String, ObjectHandle>,
}

struct SessionSlot<S = SessionState> {
    session: Option<S>,
    auth_failed: bool,
}

impl<S> Default for SessionSlot<S> {
    fn default() -> Self {
        Self {
            session: None,
            auth_failed: false,
        }
    }
}

enum OpenSessionError {
    AuthFailed(&'static str),
    Other(String),
}

impl OpenSessionError {
    fn message(&self) -> &str {
        match self {
            Self::AuthFailed(msg) => msg,
            Self::Other(msg) => msg.as_str(),
        }
    }
}

fn ensure_session_or_latch<S, F>(slot: &mut SessionSlot<S>, open: F) -> Result<&S, &'static str>
where
    F: FnOnce() -> Result<S, OpenSessionError>,
{
    if slot.auth_failed {
        return Err("pkcs11 authentication failed earlier; refusing retry until restart");
    }
    if slot.session.is_none() {
        match open() {
            Ok(s) => slot.session = Some(s),
            Err(OpenSessionError::AuthFailed(msg)) => {
                slot.auth_failed = true;
                warn!(error = msg, "PKCS#11 authentication failed; latching closed to prevent PIN lockout");
                return Err(msg);
            }
            Err(OpenSessionError::Other(msg)) => {
                warn!(error = %msg, "PKCS#11 session reopen failed");
                return Err("pkcs11 session reopen failed");
            }
        }
    }
    slot.session.as_ref().ok_or("pkcs11 session unavailable")
}

/// Serialized PKCS#11 session wrapper implementing [`KeyBackend`].
pub struct Pkcs11Backend {
    ctx: Pkcs11,
    slot: Slot,
    protected_auth_path: bool,
    login_required: bool,
    pin: Zeroizing<String>,
    key_label: String,
    previous_key_labels: Vec<String>,
    mechanism: MechanismKind,
    state: Mutex<SessionSlot>,
}

impl Pkcs11Backend {
    /// Loads the PKCS#11 shared library, locates the target slot, logs in, and resolves all
    /// configured AES wrapping key labels immediately so misconfigurations fail fast.
    pub fn open(cfg: Pkcs11Config) -> Result<Self, String> {
        validate_pkcs11_config(&cfg)?;

        let ctx = Pkcs11::new(&cfg.library_path)
            .map_err(|e| format!("failed to load PKCS#11 library: {}", error_kind(&e)))?;
        ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(|e| format!("failed to initialize PKCS#11 library: {}", error_kind(&e)))?;

        let slot = find_slot(&ctx, cfg.slot_id, cfg.token_label.as_deref())?;
        let token_info = ctx
            .get_token_info(slot)
            .map_err(|e| format!("failed to read token info: {}", error_kind(&e)))?;
        let protected_auth_path = token_info.protected_authentication_path();
        let login_required = token_info.login_required();

        if login_required && !protected_auth_path && cfg.pin.is_empty() {
            return Err("token PIN is required via --pin-file or TIROCRYPT_PKCS11_PIN".into());
        }

        let backend = Self {
            ctx,
            slot,
            protected_auth_path,
            login_required,
            pin: cfg.pin,
            key_label: cfg.key_label,
            previous_key_labels: cfg.previous_key_labels,
            mechanism: cfg.mechanism,
            state: Mutex::new(SessionSlot::default()),
        };

        let mut guard = backend
            .state
            .lock()
            .map_err(|_| "pkcs11 state mutex poisoned".to_string())?;
        match backend.open_session_state() {
            Ok(s) => guard.session = Some(s),
            Err(err) => {
                if matches!(err, OpenSessionError::AuthFailed(_)) {
                    guard.auth_failed = true;
                }
                return Err(err.message().to_string());
            }
        }
        drop(guard);

        Ok(backend)
    }

    fn map_login_error(err: &CryptokiError) -> OpenSessionError {
        let kind = error_kind(err);
        if matches!(
            err,
            CryptokiError::Pkcs11(
                RvError::PinIncorrect | RvError::PinLocked | RvError::PinExpired,
                _
            )
        ) {
            let msg = match err {
                CryptokiError::Pkcs11(RvError::PinIncorrect, _) => {
                    "pkcs11 login rejected: CKR_PIN_INCORRECT"
                }
                CryptokiError::Pkcs11(RvError::PinLocked, _) => {
                    "pkcs11 login rejected: CKR_PIN_LOCKED"
                }
                CryptokiError::Pkcs11(RvError::PinExpired, _) => {
                    "pkcs11 login rejected: CKR_PIN_EXPIRED"
                }
                _ => "pkcs11 login rejected",
            };
            OpenSessionError::AuthFailed(msg)
        } else {
            OpenSessionError::Other(format!("failed to log into PKCS#11 token: {kind}"))
        }
    }

    fn open_session_state(&self) -> Result<SessionState, OpenSessionError> {
        let session = self
            .ctx
            .open_ro_session(self.slot)
            .map_err(|e| OpenSessionError::Other(format!("failed to open PKCS#11 session: {}", error_kind(&e))))?;

        if !self.pin.is_empty() {
            let mut pin_copy = Zeroizing::new(self.pin.as_str().to_string());
            let auth_pin = AuthPin::new(std::mem::take(&mut *pin_copy).into_boxed_str());
            session
                .login(UserType::User, Some(&auth_pin))
                .map_err(|e| Self::map_login_error(&e))?;
        } else if self.protected_auth_path && self.login_required {
            session
                .login(UserType::User, None)
                .map_err(|e| Self::map_login_error(&e))?;
        }

        let active_handle = find_unique_aes_key(&session, &self.key_label)
            .map_err(|msg| OpenSessionError::Other(format!("active key lookup failed: {msg}")))?;
        let mut previous_handles = HashMap::new();
        for prev in &self.previous_key_labels {
            if prev == &self.key_label || previous_handles.contains_key(prev) {
                continue;
            }
            let handle = find_unique_aes_key(&session, prev).map_err(|msg| {
                OpenSessionError::Other(format!("previous key lookup failed: {msg}"))
            })?;
            previous_handles.insert(prev.clone(), handle);
        }

        Ok(SessionState {
            session,
            active_handle,
            previous_handles,
        })
    }

    fn with_session<T, F>(&self, op_name: &'static str, mut f: F) -> Result<T, &'static str>
    where
        F: FnMut(&SessionState) -> Result<T, Pkcs11OpError>,
    {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "pkcs11 session unavailable")?;

        for attempt in 0..2 {
            let state = ensure_session_or_latch(&mut guard, || self.open_session_state())?;
            match f(state) {
                Ok(val) => return Ok(val),
                Err(err) if err.retry_session && attempt == 0 => {
                    warn!(op = op_name, "PKCS#11 session invalidated; reconnecting once");
                    guard.session = None;
                }
                Err(err) => return Err(err.message),
            }
        }
        Err("pkcs11 operation failed")
    }
}

struct Pkcs11OpError {
    message: &'static str,
    retry_session: bool,
}

impl Pkcs11OpError {
    fn from_cryptoki(err: &CryptokiError, message: &'static str) -> Self {
        let retry_session = matches!(
            err,
            CryptokiError::Pkcs11(RvError::SessionClosed | RvError::SessionHandleInvalid, _)
        );
        warn!(rv = error_kind(err), op_error = message, "PKCS#11 call failed");
        Self {
            message,
            retry_session,
        }
    }

    fn static_err(message: &'static str) -> Self {
        Self {
            message,
            retry_session: false,
        }
    }
}

fn error_kind(err: &CryptokiError) -> &'static str {
    match err {
        CryptokiError::Pkcs11(rv, _) => match rv {
            RvError::PinIncorrect => "CKR_PIN_INCORRECT",
            RvError::PinLocked => "CKR_PIN_LOCKED",
            RvError::PinExpired => "CKR_PIN_EXPIRED",
            RvError::UserNotLoggedIn => "CKR_USER_NOT_LOGGED_IN",
            RvError::SessionClosed => "CKR_SESSION_CLOSED",
            RvError::SessionHandleInvalid => "CKR_SESSION_HANDLE_INVALID",
            RvError::MechanismInvalid => "CKR_MECHANISM_INVALID",
            RvError::KeyHandleInvalid => "CKR_KEY_HANDLE_INVALID",
            RvError::EncryptedDataInvalid => "CKR_ENCRYPTED_DATA_INVALID",
            RvError::EncryptedDataLenRange => "CKR_ENCRYPTED_DATA_LEN_RANGE",
            RvError::GeneralError => "CKR_GENERAL_ERROR",
            RvError::DeviceError => "CKR_DEVICE_ERROR",
            RvError::TokenNotPresent => "CKR_TOKEN_NOT_PRESENT",
            RvError::ActionProhibited => "CKR_ACTION_PROHIBITED",
            RvError::AttributeValueInvalid => "CKR_ATTRIBUTE_VALUE_INVALID",
            _ => "CKR_ERROR",
        },
        _ => "CRYPTOKI_ERROR",
    }
}

fn find_slot(ctx: &Pkcs11, slot_id: Option<u64>, token_label: Option<&str>) -> Result<Slot, String> {
    let slots = ctx
        .get_slots_with_token()
        .map_err(|e| format!("failed to list PKCS#11 slots: {}", error_kind(&e)))?;

    if let Some(id) = slot_id {
        let target = Slot::try_from(id).map_err(|_| "invalid --slot-id value".to_string())?;
        if slots.contains(&target) {
            return Ok(target);
        }
        return Err("requested --slot-id does not have a token present".into());
    }

    let expected = token_label.ok_or_else(|| "missing --token-label".to_string())?;
    let mut matched = Vec::new();
    for slot in slots {
        let info = ctx
            .get_token_info(slot)
            .map_err(|e| format!("failed to inspect PKCS#11 token: {}", error_kind(&e)))?;
        if info.label().trim() == expected.trim() {
            matched.push(slot);
        }
    }
    match matched.len() {
        1 => Ok(matched[0]),
        0 => Err("no PKCS#11 token matched --token-label".into()),
        _ => Err("multiple PKCS#11 tokens matched --token-label".into()),
    }
}

fn find_unique_aes_key(session: &Session, label: &str) -> Result<ObjectHandle, &'static str> {
    let template = [
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::AES),
        Attribute::Label(label.as_bytes().to_vec()),
    ];
    let objects = session
        .find_objects(&template)
        .map_err(|_| "object search failed")?;
    match objects.len() {
        1 => Ok(objects[0]),
        0 => Err("wrapping key not found"),
        _ => Err("multiple wrapping keys matched label"),
    }
}

fn wrap_aes_gcm(
    session: &Session,
    key: ObjectHandle,
    plaintext: &[u8; ROOT_KEY_LEN],
    aad: &[u8],
) -> Result<Vec<u8>, Pkcs11OpError> {
    let mut iv = [0u8; AES_GCM_IV_LEN];
    session
        .generate_random_slice(&mut iv)
        .map_err(|e| Pkcs11OpError::from_cryptoki(&e, "pkcs11 random generation failed"))?;
    if iv.iter().all(|&b| b == 0) {
        return Err(Pkcs11OpError::static_err(
            "pkcs11 RNG returned all-zero IV",
        ));
    }
    let tag_bits = (AES_GCM_TAG_LEN as u64 * 8).into();
    let params = GcmParams::new(&mut iv, aad, tag_bits)
        .map_err(|e| Pkcs11OpError::from_cryptoki(&e, "pkcs11 gcm params invalid"))?;
    let ct_with_tag = session
        .encrypt(&Mechanism::AesGcm(params), key, plaintext)
        .map_err(|e| Pkcs11OpError::from_cryptoki(&e, "pkcs11 encrypt failed"))?;
    encode_gcm_envelope(&iv, &ct_with_tag).map_err(Pkcs11OpError::static_err)
}

fn unwrap_aes_gcm(
    session: &Session,
    key: ObjectHandle,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<[u8; ROOT_KEY_LEN]>, Pkcs11OpError> {
    let (iv_slice, ct_with_tag) =
        decode_gcm_envelope(ciphertext).map_err(Pkcs11OpError::static_err)?;
    let mut iv = [0u8; AES_GCM_IV_LEN];
    iv.copy_from_slice(iv_slice);
    let tag_bits = (AES_GCM_TAG_LEN as u64 * 8).into();
    let params = GcmParams::new(&mut iv, aad, tag_bits)
        .map_err(|e| Pkcs11OpError::from_cryptoki(&e, "pkcs11 gcm params invalid"))?;
    let plaintext = Zeroizing::new(
        session
            .decrypt(&Mechanism::AesGcm(params), key, ct_with_tag)
            .map_err(|e| Pkcs11OpError::from_cryptoki(&e, "pkcs11 decrypt failed"))?,
    );
    if plaintext.len() != ROOT_KEY_LEN {
        return Err(Pkcs11OpError::static_err(
            "pkcs11 decrypt returned invalid key length",
        ));
    }
    let mut out = Zeroizing::new([0u8; ROOT_KEY_LEN]);
    out.copy_from_slice(&plaintext);
    Ok(out)
}

fn wrap_aes_key_wrap_pad(
    session: &Session,
    wrapping_key: ObjectHandle,
    plaintext: &[u8; ROOT_KEY_LEN],
    aad: &[u8],
) -> Result<Vec<u8>, Pkcs11OpError> {
    let payload = build_key_wrap_pad_payload(aad, plaintext).map_err(Pkcs11OpError::static_err)?;
    let mut attrs = vec![
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::GENERIC_SECRET),
        Attribute::Token(false),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(true),
        Attribute::Value(payload.as_slice().to_vec()),
    ];
    let create_res = session.create_object(&attrs);
    for attr in &mut attrs {
        if let Attribute::Value(ref mut v) = attr {
            v.zeroize();
        }
    }
    let temp_obj =
        create_res.map_err(|e| Pkcs11OpError::from_cryptoki(&e, "pkcs11 create object failed"))?;

    let wrap_res = session.wrap_key(&Mechanism::AesKeyWrapPad, wrapping_key, temp_obj);
    let _ = session.destroy_object(temp_obj);

    let wrapped =
        wrap_res.map_err(|e| Pkcs11OpError::from_cryptoki(&e, "pkcs11 wrap_key failed"))?;
    encode_kwp_envelope(&wrapped).map_err(Pkcs11OpError::static_err)
}

fn unwrap_aes_key_wrap_pad(
    session: &Session,
    unwrapping_key: ObjectHandle,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<[u8; ROOT_KEY_LEN]>, Pkcs11OpError> {
    let wrapped = decode_kwp_envelope(ciphertext).map_err(Pkcs11OpError::static_err)?;
    let template = [
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::GENERIC_SECRET),
        Attribute::Token(false),
        Attribute::Private(true),
        Attribute::Sensitive(false),
        Attribute::Extractable(true),
    ];
    let temp_obj = session
        .unwrap_key(&Mechanism::AesKeyWrapPad, unwrapping_key, wrapped, &template)
        .map_err(|e| Pkcs11OpError::from_cryptoki(&e, "pkcs11 unwrap_key failed"))?;

    let attrs_res = session.get_attributes(temp_obj, &[AttributeType::Value]);
    let _ = session.destroy_object(temp_obj);

    let mut attrs = attrs_res
        .map_err(|e| Pkcs11OpError::from_cryptoki(&e, "pkcs11 read unwrapped value failed"))?;
    let mut raw = Zeroizing::new(Vec::new());
    for attr in &mut attrs {
        if let Attribute::Value(ref mut v) = attr {
            if raw.is_empty() {
                raw.extend_from_slice(v);
            }
            v.zeroize();
        }
    }
    verify_key_wrap_pad_payload(&raw, aad).map_err(Pkcs11OpError::static_err)
}

impl KeyBackend for Pkcs11Backend {
    fn active_key_id(&self) -> &str {
        &self.key_label
    }

    fn mechanism(&self) -> MechanismKind {
        self.mechanism
    }

    fn is_allowed_unwrap_key(&self, key_id: &str) -> bool {
        self.key_label == key_id || self.previous_key_labels.iter().any(|k| k == key_id)
    }

    fn wrap(
        &self,
        key_id: &str,
        plaintext: &[u8; ROOT_KEY_LEN],
        aad: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        if key_id != self.key_label {
            return Err("wrap key_id does not match active key label");
        }
        let mech = self.mechanism;
        self.with_session("wrap", |state| match mech {
            MechanismKind::AesGcm => wrap_aes_gcm(&state.session, state.active_handle, plaintext, aad),
            MechanismKind::AesKeyWrapPad => {
                wrap_aes_key_wrap_pad(&state.session, state.active_handle, plaintext, aad)
            }
        })
    }

    fn unwrap(
        &self,
        key_id: &str,
        mechanism: MechanismKind,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; ROOT_KEY_LEN]>, &'static str> {
        if mechanism != self.mechanism {
            return Err("mechanism mismatch");
        }
        if !self.is_allowed_unwrap_key(key_id) {
            return Err("unwrap key_id is not in configured allowlist");
        }
        let is_active = key_id == self.key_label;
        self.with_session("unwrap", |state| {
            let handle = if is_active {
                state.active_handle
            } else {
                *state
                    .previous_handles
                    .get(key_id)
                    .ok_or_else(|| Pkcs11OpError::static_err("unwrap key handle unavailable"))?
            };
            match mechanism {
                MechanismKind::AesGcm => unwrap_aes_gcm(&state.session, handle, ciphertext, aad),
                MechanismKind::AesKeyWrapPad => {
                    unwrap_aes_key_wrap_pad(&state.session, handle, ciphertext, aad)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_cfg() -> Pkcs11Config {
        Pkcs11Config {
            library_path: PathBuf::from("/usr/lib/softhsm/libsofthsm2.so"),
            slot_id: Some(0),
            token_label: None,
            pin: Zeroizing::new("super-secret-pin".into()),
            key_label: "tirocrypt-root-wrap".into(),
            previous_key_labels: vec!["tirocrypt-root-prev".into()],
            mechanism: MechanismKind::AesGcm,
        }
    }

    #[test]
    fn config_debug_redacts_pin() {
        let cfg = base_cfg();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-pin"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn config_validation_enforces_slot_xor_token_and_key_labels() {
        assert!(validate_pkcs11_config(&base_cfg()).is_ok());

        let mut both = base_cfg();
        both.token_label = Some("tirocrypt".into());
        assert!(validate_pkcs11_config(&both).is_err());

        let mut neither = base_cfg();
        neither.slot_id = None;
        assert!(validate_pkcs11_config(&neither).is_err());

        let mut empty_label = base_cfg();
        empty_label.slot_id = None;
        empty_label.token_label = Some("   ".into());
        assert!(validate_pkcs11_config(&empty_label).is_err());

        let mut bad_key = base_cfg();
        bad_key.key_label = "bad\nkey".into();
        assert!(validate_pkcs11_config(&bad_key).is_err());

        let mut bad_prev = base_cfg();
        bad_prev.previous_key_labels = vec!["".into()];
        assert!(validate_pkcs11_config(&bad_prev).is_err());

        let mut token_ok = base_cfg();
        token_ok.slot_id = None;
        token_ok.token_label = Some("tirocrypt".into());
        assert!(validate_pkcs11_config(&token_ok).is_ok());
    }

    #[test]
    fn pin_trim_removes_single_trailing_newline_only() {
        assert_eq!(
            trim_single_trailing_newline(Zeroizing::new("1234\n".into())).as_str(),
            "1234"
        );
        assert_eq!(
            trim_single_trailing_newline(Zeroizing::new("1234\r\n".into())).as_str(),
            "1234"
        );
        assert_eq!(
            trim_single_trailing_newline(Zeroizing::new("12 34\n\n".into())).as_str(),
            "12 34\n"
        );
        assert_eq!(
            trim_single_trailing_newline(Zeroizing::new(" 1234 ".into())).as_str(),
            " 1234 "
        );
    }

    #[test]
    fn session_reopen_latches_auth_failure_without_retrying_login() {
        let mut slot: SessionSlot<u32> = SessionSlot::default();
        let mut calls = 0usize;

        // Transient error does not latch auth_failed.
        let err1 = ensure_session_or_latch(&mut slot, || {
            calls += 1;
            Err(OpenSessionError::Other("transient device error".into()))
        })
        .unwrap_err();
        assert_eq!(err1, "pkcs11 session reopen failed");
        assert!(!slot.auth_failed);
        assert_eq!(calls, 1);

        // Auth failure latches auth_failed and blocks subsequent login attempts.
        let err2 = ensure_session_or_latch(&mut slot, || {
            calls += 1;
            Err(OpenSessionError::AuthFailed(
                "pkcs11 login rejected: CKR_PIN_INCORRECT",
            ))
        })
        .unwrap_err();
        assert!(err2.contains("CKR_PIN_INCORRECT"));
        assert!(slot.auth_failed);
        assert_eq!(calls, 2);

        let err3 = ensure_session_or_latch(&mut slot, || {
            calls += 1;
            Ok(99)
        })
        .unwrap_err();
        assert!(err3.contains("refusing retry"));
        assert_eq!(calls, 2, "must not call open/login again once latched");

        // Fresh slot without latch opens cleanly.
        let mut fresh: SessionSlot<u32> = SessionSlot::default();
        assert_eq!(*ensure_session_or_latch(&mut fresh, || Ok(42)).unwrap(), 42);
    }
}
