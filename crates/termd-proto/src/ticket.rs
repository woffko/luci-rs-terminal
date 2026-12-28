//! Broker-signed single-use HMAC-SHA256 tickets and revocation notices.
//!
//! Preserves the `luci-rs` gateway/broker privilege boundary: the unprivileged
//! gateway cannot forge tickets or escalate terminal profiles because the HMAC
//! secret key is readable only by `luci-rs-broker` and `luci-rs-termd`.

use crate::profile::Profile;
use crate::ProtoError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Current ticket schema version.
pub const TICKET_VERSION: u8 = 1;
/// Minimum acceptable HMAC key length in bytes (256 bits).
pub const MIN_KEY_BYTES: usize = 32;
/// Maximum acceptable HMAC key length in bytes.
pub const MAX_KEY_BYTES: usize = 1024;
/// Default maximum allowed ticket TTL (seconds).
pub const DEFAULT_MAX_TTL_SECS: u64 = 60;
/// Default clock skew tolerance (seconds).
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 5;
/// Maximum entries kept in the single-use `jti` replay cache.
pub const DEFAULT_MAX_REPLAY_ENTRIES: usize = 4096;

const TICKET_DOMAIN: &[u8] = b"luci-rs-plugin-ws-ticket-v1\n";
const REVOKE_DOMAIN: &[u8] = b"luci-rs-plugin-ws-revoke-v1\n";

/// Shared secret HMAC key with redacted `Debug` output.
#[derive(Clone)]
pub struct TicketKey {
    bytes: Vec<u8>,
}

impl TicketKey {
    /// Creates a key from raw bytes, enforcing minimum 256-bit entropy length.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ProtoError> {
        if bytes.len() < MIN_KEY_BYTES {
            return Err(ProtoError::InvalidKey(format!(
                "key must be at least {MIN_KEY_BYTES} bytes (got {})",
                bytes.len()
            )));
        }
        if bytes.len() > MAX_KEY_BYTES {
            return Err(ProtoError::InvalidKey(format!(
                "key exceeds {MAX_KEY_BYTES} bytes"
            )));
        }
        Ok(Self { bytes })
    }

    /// Loads a key from disk, trimming trailing ASCII whitespace if hex/text
    /// or accepting raw binary bytes (`>= 32` bytes).
    pub fn from_file(path: &Path) -> Result<Self, ProtoError> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| ProtoError::InvalidKey(format!("stat {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(ProtoError::InvalidKey(format!(
                "{} must be a regular file (not a symlink)",
                path.display()
            )));
        }
        if meta.len() > MAX_KEY_BYTES as u64 {
            return Err(ProtoError::InvalidKey(format!(
                "{} is larger than {MAX_KEY_BYTES} bytes",
                path.display()
            )));
        }
        let mut raw = fs::read(path)
            .map_err(|e| ProtoError::InvalidKey(format!("read {}: {e}", path.display())))?;
        while raw.last().is_some_and(|b| matches!(b, b'\n' | b'\r')) {
            raw.pop();
        }
        Self::from_bytes(raw)
    }

    fn compute_mac(&self, domain: &[u8], payload_b64: &str) -> Result<[u8; 32], ProtoError> {
        let mut mac = HmacSha256::new_from_slice(&self.bytes)
            .map_err(|e| ProtoError::InvalidKey(e.to_string()))?;
        mac.update(domain);
        mac.update(payload_b64.as_bytes());
        let tag = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&tag);
        Ok(out)
    }
}

impl fmt::Debug for TicketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketKey")
            .field("len", &self.bytes.len())
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// Signed payload authorizing one terminal WebSocket session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketPayload {
    pub v: u8,
    pub jti: String,
    pub plugin_id: String,
    pub session_id: String,
    pub username: String,
    pub client_ip: String,
    pub allowed_profiles: Vec<Profile>,
    pub requested_profile: Profile,
    #[serde(default)]
    pub step_up: bool,
    pub iat: u64,
    pub exp: u64,
}

/// Signed payload instructing `luci-rs-termd` to terminate all active terminal
/// sessions associated with `session_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokePayload {
    pub v: u8,
    pub jti: String,
    pub plugin_id: String,
    pub session_id: String,
    pub iat: u64,
    pub exp: u64,
}

/// Signs a [`TicketPayload`] into `<payload_b64url>.<mac_b64url>`.
pub fn sign_ticket(key: &TicketKey, payload: &TicketPayload) -> Result<String, ProtoError> {
    sign_struct(key, TICKET_DOMAIN, payload)
}

/// Signs a [`RevokePayload`] into `<payload_b64url>.<mac_b64url>`.
pub fn sign_revoke(key: &TicketKey, payload: &RevokePayload) -> Result<String, ProtoError> {
    sign_struct(key, REVOKE_DOMAIN, payload)
}

fn sign_struct<T: Serialize>(
    key: &TicketKey,
    domain: &[u8],
    payload: &T,
) -> Result<String, ProtoError> {
    let json = serde_json::to_vec(payload)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(json);
    let mac = key.compute_mac(domain, &payload_b64)?;
    let mac_b64 = URL_SAFE_NO_PAD.encode(mac);
    Ok(format!("{payload_b64}.{mac_b64}"))
}

/// Verifies broker-signed tickets and revocation notices with constant-time MAC
/// verification and a bounded single-use `jti` replay cache.
#[derive(Debug)]
pub struct TicketVerifier {
    key: TicketKey,
    expected_plugin_id: String,
    max_ttl_secs: u64,
    clock_skew_secs: u64,
    max_replay_entries: usize,
    used_jti: HashMap<String, u64>,
}

impl TicketVerifier {
    /// Creates a new verifier for `expected_plugin_id`.
    #[must_use]
    pub fn new(key: TicketKey, expected_plugin_id: impl Into<String>) -> Self {
        Self {
            key,
            expected_plugin_id: expected_plugin_id.into(),
            max_ttl_secs: DEFAULT_MAX_TTL_SECS,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            max_replay_entries: DEFAULT_MAX_REPLAY_ENTRIES,
            used_jti: HashMap::new(),
        }
    }

    /// Replaces the key; the record of used tickets stays.
    pub fn set_key(&mut self, key: TicketKey) {
        self.key = key;
    }

    /// Overrides the maximum accepted ticket TTL (seconds).
    #[must_use]
    pub fn with_max_ttl(mut self, max_ttl_secs: u64) -> Self {
        self.max_ttl_secs = max_ttl_secs;
        self
    }

    /// Overrides the clock skew tolerance (seconds).
    #[must_use]
    pub fn with_clock_skew(mut self, clock_skew_secs: u64) -> Self {
        self.clock_skew_secs = clock_skew_secs;
        self
    }

    /// Verifies signature, expiry, replay resistance, ACL authorization, and
    /// mandatory step-up authentication, consuming the ticket's `jti` atomically.
    pub fn verify_and_consume(
        &mut self,
        token: &str,
        now_unix: u64,
    ) -> Result<TicketPayload, ProtoError> {
        let payload: TicketPayload = self.verify_raw(TICKET_DOMAIN, token)?;
        self.validate_common(
            payload.v,
            &payload.plugin_id,
            &payload.jti,
            &payload.session_id,
            payload.iat,
            payload.exp,
            now_unix,
        )?;
        validate_username(&payload.username)?;
        validate_safe_client_ip(&payload.client_ip)?;

        if !payload
            .allowed_profiles
            .contains(&payload.requested_profile)
        {
            return Err(ProtoError::ProfileNotAuthorized(payload.requested_profile));
        }
        if payload.requested_profile.requires_step_up() && !payload.step_up {
            return Err(ProtoError::StepUpRequired(payload.requested_profile));
        }

        self.record_jti(&payload.jti, payload.exp, now_unix)?;
        Ok(payload)
    }

    /// Verifies and consumes a broker-signed session revocation notice.
    pub fn verify_revoke(
        &mut self,
        token: &str,
        now_unix: u64,
    ) -> Result<RevokePayload, ProtoError> {
        let payload: RevokePayload = self.verify_raw(REVOKE_DOMAIN, token)?;
        self.validate_common(
            payload.v,
            &payload.plugin_id,
            &payload.jti,
            &payload.session_id,
            payload.iat,
            payload.exp,
            now_unix,
        )?;
        Ok(payload)
    }

    fn verify_raw<T: for<'de> Deserialize<'de>>(
        &self,
        domain: &[u8],
        token: &str,
    ) -> Result<T, ProtoError> {
        let Some((payload_b64, mac_b64)) = token.split_once('.') else {
            return Err(ProtoError::InvalidTicketFormat);
        };
        if payload_b64.is_empty() || mac_b64.is_empty() || mac_b64.contains('.') {
            return Err(ProtoError::InvalidTicketFormat);
        }

        let provided_mac = URL_SAFE_NO_PAD
            .decode(mac_b64)
            .map_err(|_| ProtoError::InvalidTicketFormat)?;
        if provided_mac.len() != 32 {
            return Err(ProtoError::InvalidTicketSignature);
        }

        let expected_mac = self.key.compute_mac(domain, payload_b64)?;
        if !bool::from(expected_mac.ct_eq(&provided_mac)) {
            return Err(ProtoError::InvalidTicketSignature);
        }

        let json_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| ProtoError::InvalidTicketFormat)?;
        Ok(serde_json::from_slice(&json_bytes)?)
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_common(
        &self,
        version: u8,
        plugin_id: &str,
        jti: &str,
        session_id: &str,
        iat: u64,
        exp: u64,
        now_unix: u64,
    ) -> Result<(), ProtoError> {
        if version != TICKET_VERSION {
            return Err(ProtoError::UnsupportedTicketVersion(version));
        }
        if plugin_id != self.expected_plugin_id {
            return Err(ProtoError::PluginMismatch);
        }
        validate_safe_id(jti, "jti")?;
        validate_safe_id(session_id, "session_id")?;

        if exp <= iat {
            return Err(ProtoError::TicketExpired);
        }
        if exp - iat > self.max_ttl_secs {
            return Err(ProtoError::TicketTtlTooLong);
        }
        if now_unix.saturating_add(self.clock_skew_secs) < iat {
            return Err(ProtoError::TicketExpired);
        }
        if now_unix > exp.saturating_add(self.clock_skew_secs) {
            return Err(ProtoError::TicketExpired);
        }
        Ok(())
    }

    fn record_jti(&mut self, jti: &str, exp: u64, now_unix: u64) -> Result<(), ProtoError> {
        let cutoff = now_unix.saturating_sub(self.clock_skew_secs);
        self.used_jti.retain(|_, expiry| *expiry >= cutoff);

        if self.used_jti.contains_key(jti) {
            return Err(ProtoError::TicketReplayed);
        }
        if self.used_jti.len() >= self.max_replay_entries {
            return Err(ProtoError::ReplayCacheFull);
        }
        self.used_jti.insert(jti.to_owned(), exp);
        Ok(())
    }
}

fn validate_safe_id(val: &str, field: &'static str) -> Result<(), ProtoError> {
    if val.is_empty()
        || val.len() > 128
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ProtoError::InvalidTicketField(field));
    }
    Ok(())
}

/// The rule of luci-rs for the name somebody signs in with.
fn validate_username(val: &str) -> Result<(), ProtoError> {
    if val.is_empty() || val.len() > 64 || val.chars().any(char::is_control) {
        return Err(ProtoError::InvalidTicketField("username"));
    }
    Ok(())
}

fn validate_safe_client_ip(val: &str) -> Result<(), ProtoError> {
    if val.is_empty()
        || val.len() > 64
        || !val
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'%' | b'-'))
    {
        return Err(ProtoError::InvalidTicketField("client_ip"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_PLUGIN_ID;

    fn test_key() -> TicketKey {
        TicketKey::from_bytes(vec![0x42; 32]).expect("key")
    }

    fn sample_ticket(profile: Profile, step_up: bool) -> TicketPayload {
        TicketPayload {
            v: TICKET_VERSION,
            jti: "jti-0001".into(),
            plugin_id: DEFAULT_PLUGIN_ID.into(),
            session_id: "sess-abc".into(),
            username: "root".into(),
            client_ip: "192.0.2.50".into(),
            allowed_profiles: vec![Profile::Diagnostics, Profile::Root, Profile::Vm],
            requested_profile: profile,
            step_up,
            iat: 1_700_000_000,
            exp: 1_700_000_030,
        }
    }

    #[test]
    fn verifies_valid_ticket_and_blocks_replay() {
        let key = test_key();
        let payload = sample_ticket(Profile::Diagnostics, false);
        let tok = sign_ticket(&key, &payload).expect("sign");

        let mut verifier = TicketVerifier::new(key, DEFAULT_PLUGIN_ID);
        let verified = verifier
            .verify_and_consume(&tok, 1_700_000_010)
            .expect("verify");
        assert_eq!(verified, payload);

        let replay = verifier.verify_and_consume(&tok, 1_700_000_011);
        assert!(matches!(replay, Err(ProtoError::TicketReplayed)));
    }

    #[test]
    fn rejects_tampering_expiry_missing_step_up_and_domain_confusion() {
        let key = test_key();
        let mut verifier = TicketVerifier::new(key.clone(), DEFAULT_PLUGIN_ID);

        // Tampered payload
        let tok = sign_ticket(&key, &sample_ticket(Profile::Diagnostics, false)).expect("sign");
        let (p, m) = tok.split_once('.').expect("dot");
        let mut tampered_p = p.as_bytes().to_vec();
        tampered_p[0] = if tampered_p[0] == b'A' { b'B' } else { b'A' };
        let tampered = format!("{}.{m}", String::from_utf8(tampered_p).expect("utf8"));
        assert!(matches!(
            verifier.verify_and_consume(&tampered, 1_700_000_010),
            Err(ProtoError::InvalidTicketSignature)
        ));

        // Expired
        assert!(matches!(
            verifier.verify_and_consume(&tok, 1_700_000_100),
            Err(ProtoError::TicketExpired)
        ));

        // Root without step-up must fail
        let root_no_step_up =
            sign_ticket(&key, &sample_ticket(Profile::Root, false)).expect("sign");
        assert!(matches!(
            verifier.verify_and_consume(&root_no_step_up, 1_700_000_010),
            Err(ProtoError::StepUpRequired(Profile::Root))
        ));

        // VM without step-up must fail
        let vm_no_step_up = sign_ticket(&key, &sample_ticket(Profile::Vm, false)).expect("sign");
        assert!(matches!(
            verifier.verify_and_consume(&vm_no_step_up, 1_700_000_010),
            Err(ProtoError::StepUpRequired(Profile::Vm))
        ));

        // Root with step-up succeeds
        let mut root_ok_payload = sample_ticket(Profile::Root, true);
        root_ok_payload.jti = "jti-root-1".into();
        let root_ok = sign_ticket(&key, &root_ok_payload).expect("sign");
        assert!(verifier.verify_and_consume(&root_ok, 1_700_000_010).is_ok());

        // Revoke token cannot be used as open ticket (domain separation)
        let revoke = RevokePayload {
            v: TICKET_VERSION,
            jti: "jti-rev-1".into(),
            plugin_id: DEFAULT_PLUGIN_ID.into(),
            session_id: "sess-abc".into(),
            iat: 1_700_000_000,
            exp: 1_700_000_030,
        };
        let revoke_tok = sign_revoke(&key, &revoke).expect("sign revoke");
        assert!(matches!(
            verifier.verify_and_consume(&revoke_tok, 1_700_000_010),
            Err(ProtoError::InvalidTicketSignature)
        ));
        assert_eq!(
            verifier
                .verify_revoke(&revoke_tok, 1_700_000_010)
                .expect("verify revoke"),
            revoke
        );
    }

    #[test]
    fn rejects_unauthorized_profile_and_wrong_key() {
        let key = test_key();
        let other_key = TicketKey::from_bytes(vec![0x99; 32]).expect("key");
        let mut verifier = TicketVerifier::new(key.clone(), DEFAULT_PLUGIN_ID);

        let mut payload = sample_ticket(Profile::Root, true);
        payload.allowed_profiles = vec![Profile::Diagnostics];
        let tok = sign_ticket(&key, &payload).expect("sign");
        assert!(matches!(
            verifier.verify_and_consume(&tok, 1_700_000_010),
            Err(ProtoError::ProfileNotAuthorized(Profile::Root))
        ));

        let foreign = sign_ticket(&other_key, &sample_ticket(Profile::Diagnostics, false))
            .expect("sign foreign");
        assert!(matches!(
            verifier.verify_and_consume(&foreign, 1_700_000_010),
            Err(ProtoError::InvalidTicketSignature)
        ));
    }

    #[test]
    fn key_debug_is_redacted() {
        let key = test_key();
        let dbg = format!("{key:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("66"));
    }

    #[test]
    fn revoke_succeeds_even_when_replay_cache_is_full() {
        let key = test_key();
        let mut verifier = TicketVerifier::new(key.clone(), DEFAULT_PLUGIN_ID);
        let now = 1_700_000_010;

        for i in 0..DEFAULT_MAX_REPLAY_ENTRIES {
            let mut p = sample_ticket(Profile::Diagnostics, false);
            p.jti = format!("jti-fill-{i:04}");
            let tok = sign_ticket(&key, &p).expect("sign");
            verifier.verify_and_consume(&tok, now).expect("fill cache");
        }

        // Next ticket fails because the replay cache is full.
        let mut overflow = sample_ticket(Profile::Diagnostics, false);
        overflow.jti = "jti-overflow".into();
        let overflow_tok = sign_ticket(&key, &overflow).expect("sign overflow");
        assert!(matches!(
            verifier.verify_and_consume(&overflow_tok, now),
            Err(ProtoError::ReplayCacheFull)
        ));

        // Revocations must NOT be blocked by a full ticket replay cache.
        let revoke = RevokePayload {
            v: TICKET_VERSION,
            jti: "jti-rev-full".into(),
            plugin_id: DEFAULT_PLUGIN_ID.into(),
            session_id: "sess-victim".into(),
            iat: 1_700_000_000,
            exp: 1_700_000_030,
        };
        let revoke_tok = sign_revoke(&key, &revoke).expect("sign revoke");
        assert_eq!(
            verifier
                .verify_revoke(&revoke_tok, now)
                .expect("revoke must bypass full ticket cache"),
            revoke
        );
    }

    #[test]
    fn validates_usernames_matching_luci_rs_rules() {
        let key = test_key();
        let mut verifier = TicketVerifier::new(key.clone(), DEFAULT_PLUGIN_ID);
        let now = 1_700_000_010;

        for (idx, valid_name) in ["ops@lan".to_owned(), "a".repeat(64)]
            .into_iter()
            .enumerate()
        {
            let mut p = sample_ticket(Profile::Diagnostics, false);
            p.jti = format!("jti-user-ok-{idx}");
            p.username = valid_name.clone();
            let tok = sign_ticket(&key, &p).expect("sign");
            let verified = verifier
                .verify_and_consume(&tok, now)
                .unwrap_or_else(|e| panic!("expected '{valid_name}' to succeed, got {e}"));
            assert_eq!(verified.username, valid_name);
        }

        for (idx, bad_name) in [String::new(), "a".repeat(65), "ops\nlan".to_owned()]
            .into_iter()
            .enumerate()
        {
            let mut p = sample_ticket(Profile::Diagnostics, false);
            p.jti = format!("jti-user-bad-{idx}");
            p.username = bad_name.clone();
            let tok = sign_ticket(&key, &p).expect("sign");
            assert!(
                matches!(
                    verifier.verify_and_consume(&tok, now),
                    Err(ProtoError::InvalidTicketField("username"))
                ),
                "expected {bad_name:?} to be rejected"
            );
        }
    }
}
