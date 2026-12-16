//! Destination profiles and the non-mutating connection preflight contract.
//!
//! A destination profile lives only in the uploader's 0600 profile directory. Its name, scheme
//! and destination are nonsecret and are the only fields that cross a process boundary; the
//! credential material stays in the uploader process. jobd checks the pinned release policy
//! before contacting the uploader, then sends the approved destination, the profile name and a
//! fresh single-use nonce. The uploader answers with a verdict, bounded evidence and its digest.
//!
//! A preflight authorizes nothing. It is recorded as evidence, embedded in the release request
//! digest, and only admitted to the approver queue while it is passing and fresh.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PROFILE_FORMAT: &str = "portstamp-destination-profile/1";
pub const PREFLIGHT_FORMAT: &str = "portstamp-release-preflight/1";
/// How long a passing preflight stays usable for a request in the approver queue.
pub const PREFLIGHT_TTL_SECS: u64 = 15 * 60;
pub const MAX_PROFILE_NAME_BYTES: usize = 64;
pub const MAX_PROFILES: usize = 64;
pub const MAX_DETAIL_BYTES: usize = 512;
pub const MAX_EVIDENCE_BYTES: usize = 2048;
/// A 128-bit nonce rendered as 32 lowercase hex characters.
pub const NONCE_HEX: usize = 32;

pub const OCI_PREFIX: &str = "oci://";
pub const OCI_HTTP_PREFIX: &str = "oci+http://";
pub const S3_PREFIX: &str = "s3://";
pub const NFS_PREFIX: &str = "nfs:///";

/// The scheme a destination names, before any credential is touched. Unknown schemes are refused
/// here by name.
pub fn scheme_of(destination: &str) -> Result<&'static str> {
    if destination.starts_with(OCI_PREFIX) || destination.starts_with(OCI_HTTP_PREFIX) {
        return Ok("oci");
    }
    if destination.starts_with(S3_PREFIX) {
        return Ok("s3");
    }
    if destination.starts_with(NFS_PREFIX) {
        return Ok("nfs");
    }
    let scheme: String = destination
        .split_once("://")
        .map_or(destination, |(scheme, _)| scheme)
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
        })
        .take(32)
        .collect();
    anyhow::bail!("release destination scheme {scheme:?} is not a supported transport")
}

/// Validates a destination's scheme-specific syntax before it can cross a nonsecret boundary
/// (profile load, advertisement, or preflight request). This is the same syntax the delivery
/// transports parse; it rejects embedded credentials/userinfo, query and fragment components,
/// relative or empty S3 prefixes and non-NFS local path forms.
pub fn validate_destination_syntax(text: &str) -> Result<&'static str> {
    let scheme = scheme_of(text)?;
    ensure!(
        crate::release::bounded(text, crate::release::MAX_DESTINATION_BYTES),
        "destination is not bounded"
    );
    match scheme {
        "oci" => validate_oci_syntax(text)?,
        "s3" => validate_s3_syntax(text)?,
        "nfs" => validate_nfs_syntax(text)?,
        _ => anyhow::bail!("unsupported destination scheme"),
    }
    Ok(scheme)
}

fn validate_oci_syntax(text: &str) -> Result<()> {
    let (rest, tls) = if let Some(rest) = text.strip_prefix(OCI_PREFIX) {
        (rest, true)
    } else if let Some(rest) = text.strip_prefix(OCI_HTTP_PREFIX) {
        (rest, false)
    } else {
        anyhow::bail!("release destination is not an oci:// registry destination")
    };
    let (authority, repository) = rest
        .split_once('/')
        .context("release destination must name a registry and repository")?;
    ensure!(
        !authority.is_empty() && !repository.is_empty(),
        "release destination must name a registry and repository"
    );
    ensure!(
        !authority.contains('@')
            && !authority.contains('?')
            && !authority.contains('#')
            && !repository.contains('?')
            && !repository.contains('#'),
        "release destination contains unsupported URL components"
    );
    if !tls {
        let host = if let Some(rest) = authority.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            match authority.rsplit_once(':') {
                Some((host, port))
                    if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    host
                }
                _ => authority,
            }
        };
        ensure!(
            matches!(host, "127.0.0.1" | "::1" | "localhost"),
            "plaintext OCI destinations are limited to a loopback test registry"
        );
    }
    ensure!(
        repository.len() <= crate::uploader::MAX_REPOSITORY_BYTES,
        "repository name exceeds {} bytes",
        crate::uploader::MAX_REPOSITORY_BYTES
    );
    for component in repository.split('/') {
        ensure!(
            !component.is_empty(),
            "repository name has an empty component"
        );
        ensure!(
            component.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            }),
            "repository name must be lowercase alphanumerics with . _ or -"
        );
        ensure!(
            component
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphanumeric()),
            "repository components must start with an alphanumeric"
        );
    }
    Ok(())
}

fn validate_s3_syntax(text: &str) -> Result<()> {
    let rest = text
        .strip_prefix(S3_PREFIX)
        .context("release destination is not an s3:// destination")?;
    let (bucket, prefix) = rest
        .split_once('/')
        .context("an s3:// destination must name a bucket and a key prefix")?;
    ensure!(
        (3..=63).contains(&bucket.len()),
        "an S3 bucket name must be 3 to 63 bytes"
    );
    let bytes = bucket.as_bytes();
    ensure!(
        bytes
            .first()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
            && bytes
                .last()
                .is_some_and(|byte| byte.is_ascii_alphanumeric()),
        "an S3 bucket name must start and end with a letter or digit"
    );
    ensure!(
        bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-'),
        "an S3 bucket name must be lowercase letters, digits and hyphens"
    );
    let prefix = prefix.trim_end_matches('/');
    ensure!(
        !prefix.is_empty(),
        "an s3:// destination must name a key prefix, not the bucket root"
    );
    ensure!(prefix.len() <= 512, "the S3 key prefix exceeds 512 bytes");
    ensure!(
        !prefix.bytes().any(|byte| byte.is_ascii_control()),
        "the S3 key prefix contains control characters"
    );
    for component in prefix.split('/') {
        ensure!(
            !component.is_empty(),
            "the S3 key prefix has an empty component"
        );
        ensure!(
            component != "." && component != "..",
            "the S3 key prefix has a relative component"
        );
        ensure!(
            component.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'~')
            }),
            "the S3 key prefix must be alphanumerics with . _ - or ~"
        );
    }
    Ok(())
}

fn validate_nfs_syntax(text: &str) -> Result<()> {
    let rest = text
        .strip_prefix("nfs://")
        .context("release destination is not an nfs:// destination")?;
    ensure!(
        rest.starts_with('/'),
        "an nfs:// destination must name the local mount path as nfs:///absolute/path"
    );
    ensure!(
        !rest.bytes().any(|byte| {
            byte.is_ascii_control()
                || byte.is_ascii_whitespace()
                || matches!(byte, b'?' | b'#' | b'@' | b'\\')
        }),
        "the nfs:// destination contains unsupported characters"
    );
    let path = rest.trim_end_matches('/');
    ensure!(
        !path.is_empty(),
        "an nfs:// destination must name a directory below the filesystem root"
    );
    ensure!(
        path.len() <= 512,
        "the nfs:// destination path exceeds 512 bytes"
    );
    for component in path.split('/').skip(1) {
        ensure!(
            !component.is_empty(),
            "the nfs:// destination path has an empty component"
        );
        ensure!(
            component != "." && component != "..",
            "the nfs:// destination path has a relative component"
        );
        ensure!(
            component.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'~')
            }),
            "the nfs:// destination path must be alphanumerics with . _ - or ~"
        );
    }
    Ok(())
}

pub fn valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_PROFILE_NAME_BYTES
        && name
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

pub fn valid_nonce(nonce: &str) -> bool {
    crate::release::is_lower_hex(nonce, NONCE_HEX)
}

/// The nonsecret advertisement of one uploader profile.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProfileSummary {
    pub name: String,
    pub scheme: String,
    pub destination: String,
}

impl ProfileSummary {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_profile_name(&self.name),
            "profile name is not a lowercase identifier of at most {MAX_PROFILE_NAME_BYTES} bytes"
        );
        ensure!(
            self.scheme == validate_destination_syntax(&self.destination)?,
            "profile scheme does not match its destination"
        );
        ensure!(
            crate::release::bounded(&self.destination, crate::release::MAX_DESTINATION_BYTES),
            "profile destination is not bounded"
        );
        Ok(())
    }
}

/// The uploader's private profile file. Secret fields are never formatted: no `Debug` derive and
/// no serialization to any wire type. `Clone` exists only so the uploader can copy the in-memory
/// store, never to publish it.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationProfile {
    pub format: String,
    pub destination: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub access_key_id: String,
    #[serde(default)]
    pub secret_access_key: String,
    /// For NFS: the expected export as `server:/path`.
    #[serde(default)]
    pub export: String,
}

impl DestinationProfile {
    pub fn load(text: &str, name: &str) -> Result<Self> {
        ensure!(
            valid_profile_name(name),
            "profile file name is not a lowercase identifier of at most {MAX_PROFILE_NAME_BYTES} bytes"
        );
        let profile: Self =
            serde_json::from_str(text).context("reading a destination profile file")?;
        ensure!(
            profile.format == PROFILE_FORMAT,
            "unsupported destination profile format"
        );
        ensure!(
            crate::release::bounded(&profile.destination, crate::release::MAX_DESTINATION_BYTES),
            "profile destination is not bounded"
        );
        // Validate the actual scheme syntax before this profile can ever be advertised: a
        // destination carrying userinfo or a query is a configuration error, not a summary.
        let scheme = validate_destination_syntax(&profile.destination)?;
        for field in [
            &profile.username,
            &profile.secret,
            &profile.access_key_id,
            &profile.secret_access_key,
            &profile.export,
        ] {
            ensure!(
                field.is_empty()
                    || crate::release::bounded(field, crate::uploader::MAX_TOKEN_BYTES),
                "profile fields are trimmed text of bounded length or absent"
            );
        }
        match scheme {
            "oci" => {
                ensure!(
                    !profile.username.is_empty() && !profile.secret.is_empty(),
                    "an oci profile requires a username and a password or access token"
                );
                ensure!(
                    !profile.username.contains(':'),
                    "an oci profile username cannot contain a colon"
                );
                ensure!(
                    profile.access_key_id.is_empty()
                        && profile.secret_access_key.is_empty()
                        && profile.export.is_empty(),
                    "an oci profile carries only username and secret"
                );
            }
            "s3" => {
                ensure!(
                    !profile.access_key_id.is_empty() && !profile.secret_access_key.is_empty(),
                    "an s3 profile requires an access key id and a secret access key"
                );
                ensure!(
                    profile.username.is_empty()
                        && profile.secret.is_empty()
                        && profile.export.is_empty(),
                    "an s3 profile carries only its access key id and secret access key"
                );
            }
            "nfs" => {
                ensure!(
                    !profile.export.is_empty() && profile.export.contains(':'),
                    "an nfs profile requires the expected export as server:/path"
                );
                ensure!(
                    profile.username.is_empty()
                        && profile.secret.is_empty()
                        && profile.access_key_id.is_empty()
                        && profile.secret_access_key.is_empty(),
                    "an nfs profile carries no credential"
                );
            }
            _ => anyhow::bail!("unsupported profile scheme"),
        }
        Ok(profile)
    }

    pub fn summary(&self, name: &str) -> Result<ProfileSummary> {
        let summary = ProfileSummary {
            name: name.to_owned(),
            scheme: scheme_of(&self.destination)?.to_owned(),
            destination: self.destination.clone(),
        };
        summary.validate()?;
        Ok(summary)
    }

    /// The credential string the existing transports parse, built in memory for one check or
    /// delivery. NFS returns an empty string, which its transport ignores.
    pub fn credential(&self) -> String {
        match scheme_of(&self.destination) {
            Ok("oci") => format!("{}:{}", self.username, self.secret),
            Ok("s3") => format!("{}:{}", self.access_key_id, self.secret_access_key),
            _ => String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PreflightVerdict {
    Pass,
    Refused,
}

impl PreflightVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Refused => "refused",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "pass" => Ok(Self::Pass),
            "refused" => Ok(Self::Refused),
            _ => anyhow::bail!("unknown preflight verdict"),
        }
    }
}

/// The jobd-to-uploader preflight request: no credential, only the approved target, the profile
/// name and a fresh single-use nonce.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightRequest {
    pub nonce: String,
    pub profile: String,
    pub destination: String,
}

impl PreflightRequest {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_nonce(&self.nonce),
            "preflight nonce is not 32 lowercase hex characters"
        );
        ensure!(
            valid_profile_name(&self.profile),
            "preflight names an invalid profile"
        );
        ensure!(
            crate::release::bounded(&self.destination, crate::release::MAX_DESTINATION_BYTES),
            "preflight destination is not bounded"
        );
        scheme_of(&self.destination)?;
        Ok(())
    }
}

/// The uploader's evidence returned to jobd. `evidence_sha256` is the SHA-256 of the exact
/// `evidence` JSON text; jobd re-computes it on receipt.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightOutcome {
    pub nonce: String,
    pub profile: String,
    pub scheme: String,
    pub destination: String,
    pub verdict: PreflightVerdict,
    pub detail: String,
    pub evidence: String,
    pub evidence_sha256: String,
    pub observed_unix: u64,
    pub expires_unix: u64,
    pub uploader_uid: u32,
}

impl PreflightOutcome {
    pub fn validate(&self, request: &PreflightRequest) -> Result<()> {
        ensure!(
            self.nonce == request.nonce,
            "preflight reply names another nonce"
        );
        ensure!(
            self.profile == request.profile,
            "preflight reply names another profile"
        );
        ensure!(
            self.destination == request.destination,
            "preflight reply names another destination"
        );
        ensure!(
            self.scheme == scheme_of(&self.destination)?,
            "preflight reply scheme does not match its destination"
        );
        ensure!(
            self.detail.len() <= MAX_DETAIL_BYTES
                && self.detail == self.detail.trim()
                && !self.detail.chars().any(char::is_control),
            "preflight detail is not bounded"
        );
        ensure!(
            self.evidence.len() <= MAX_EVIDENCE_BYTES,
            "preflight evidence is not bounded"
        );
        ensure!(
            hex::encode(Sha256::digest(self.evidence.as_bytes())) == self.evidence_sha256,
            "preflight evidence digest does not match its bytes"
        );
        ensure!(
            self.observed_unix > 0
                && self.expires_unix == self.observed_unix.saturating_add(PREFLIGHT_TTL_SECS),
            "preflight window is not the configured lifetime"
        );
        Ok(())
    }
}

/// The block embedded in a release request and covered by its digest. Only a passing preflight
/// is ever embedded, and it authorizes nothing by itself.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightBlock {
    pub format: String,
    pub nonce: String,
    pub profile: String,
    pub scheme: String,
    pub destination: String,
    pub verdict: PreflightVerdict,
    pub evidence_sha256: String,
    pub observed_unix: u64,
    pub expires_unix: u64,
}

impl PreflightBlock {
    pub fn from_outcome(outcome: &PreflightOutcome) -> Self {
        Self {
            format: PREFLIGHT_FORMAT.into(),
            nonce: outcome.nonce.clone(),
            profile: outcome.profile.clone(),
            scheme: outcome.scheme.clone(),
            destination: outcome.destination.clone(),
            verdict: outcome.verdict,
            evidence_sha256: outcome.evidence_sha256.clone(),
            observed_unix: outcome.observed_unix,
            expires_unix: outcome.expires_unix,
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.format == PREFLIGHT_FORMAT,
            "unsupported preflight block format"
        );
        ensure!(valid_nonce(&self.nonce), "preflight block nonce is invalid");
        ensure!(
            valid_profile_name(&self.profile),
            "preflight block names an invalid profile"
        );
        ensure!(
            self.scheme == scheme_of(&self.destination)?,
            "preflight block scheme does not match its destination"
        );
        ensure!(
            self.verdict == PreflightVerdict::Pass,
            "a release request cannot embed a refused preflight"
        );
        ensure!(
            crate::release::is_lower_hex(&self.evidence_sha256, 64),
            "preflight block evidence digest is invalid"
        );
        ensure!(
            self.observed_unix > 0
                && self.expires_unix == self.observed_unix.saturating_add(PREFLIGHT_TTL_SECS),
            "preflight block window is not the configured lifetime"
        );
        Ok(())
    }

    pub fn fresh(&self, now: u64) -> bool {
        self.expires_unix > now && self.observed_unix <= now
    }
}

/// One recorded preflight attempt. Insert-only; a failed attempt is kept for audit and is never
/// queued. `request_id` is set once when a request claims the nonce.
#[derive(Clone, Debug)]
pub struct PreflightRow {
    pub nonce: String,
    pub job: i64,
    pub profile: String,
    pub scheme: String,
    pub destination: String,
    pub verdict: PreflightVerdict,
    pub detail: String,
    pub evidence: String,
    pub evidence_sha256: String,
    pub uploader_uid: u32,
    pub observed_unix: u64,
    pub expires_unix: u64,
    pub request_id: Option<String>,
}

impl PreflightRow {
    /// A refused attempt recorded by jobd when the uploader could not be contacted or did not
    /// answer with an outcome. `uploader_uid` 0 marks that no uploader verdict exists.
    pub fn jobd_refusal(
        job: i64,
        nonce: &str,
        profile: &str,
        scheme: &str,
        destination: &str,
        detail: &str,
        observed_unix: u64,
    ) -> Self {
        let evidence = serde_json::json!({
            "scheme": scheme,
            "result": "refused",
            "source": "jobd",
        })
        .to_string();
        let evidence_sha256 = hex::encode(Sha256::digest(evidence.as_bytes()));
        Self {
            nonce: nonce.to_owned(),
            job,
            profile: profile.to_owned(),
            scheme: scheme.to_owned(),
            destination: destination.to_owned(),
            verdict: PreflightVerdict::Refused,
            detail: bounded_detail(detail),
            evidence,
            evidence_sha256,
            uploader_uid: 0,
            observed_unix,
            expires_unix: observed_unix.saturating_add(PREFLIGHT_TTL_SECS),
            request_id: None,
        }
    }

    pub fn from_outcome(job: i64, outcome: &PreflightOutcome) -> Self {
        Self {
            nonce: outcome.nonce.clone(),
            job,
            profile: outcome.profile.clone(),
            scheme: outcome.scheme.clone(),
            destination: outcome.destination.clone(),
            verdict: outcome.verdict,
            detail: outcome.detail.clone(),
            evidence: outcome.evidence.clone(),
            evidence_sha256: outcome.evidence_sha256.clone(),
            uploader_uid: outcome.uploader_uid,
            observed_unix: outcome.observed_unix,
            expires_unix: outcome.expires_unix,
            request_id: None,
        }
    }
}

/// Bounds and sanitises a preflight detail for the ledger and the console. URLs are omitted the
/// same way delivery details redact them.
pub fn bounded_detail(detail: &str) -> String {
    let text: String = crate::uploader::redact_urls(detail)
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_DETAIL_BYTES)
        .collect();
    let text = text.trim().to_owned();
    if text.is_empty() {
        "the preflight failed without a detail".into()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schemes_are_decided_before_any_credential() {
        assert_eq!(scheme_of("oci://registry.example/a:1").unwrap(), "oci");
        assert_eq!(scheme_of("oci+http://127.0.0.1:1/a:1").unwrap(), "oci");
        assert_eq!(scheme_of("s3://bucket/prefix").unwrap(), "s3");
        assert_eq!(scheme_of("nfs:///mnt/export").unwrap(), "nfs");
        let error = scheme_of("ftp://host/path").unwrap_err();
        assert!(format!("{error:#}").contains("ftp"), "{error:#}");
    }

    #[test]
    fn profile_names_and_nonces_are_bounded() {
        assert!(valid_profile_name("lab-oci"));
        assert!(!valid_profile_name("Lab"));
        assert!(!valid_profile_name("../x"));
        assert!(valid_nonce(&"a".repeat(32)));
        assert!(!valid_nonce(&"a".repeat(64)));
    }

    #[test]
    fn a_profile_file_is_bound_to_one_scheme_and_destination() {
        let text = r#"{"format":"portstamp-destination-profile/1","destination":"oci://registry.example/team/app","username":"u","secret":"s"}"#;
        let profile = DestinationProfile::load(text, "lab-oci").expect("profile");
        assert_eq!(profile.credential(), "u:s");
        assert_eq!(profile.summary("lab-oci").unwrap().scheme, "oci");
        let wrong = text.replace("team/app", "team/other");
        // Shape-valid but a different destination is still a valid file; the binding is checked
        // against the requested destination by the uploader and jobd.
        assert!(DestinationProfile::load(&wrong, "lab-oci").is_ok());
        let missing = r#"{"format":"portstamp-destination-profile/1","destination":"oci://registry.example/team/app","username":"u"}"#;
        assert!(DestinationProfile::load(missing, "lab-oci").is_err());
        let nfs = r#"{"format":"portstamp-destination-profile/1","destination":"nfs:///mnt/export","export":"server:/srv/export"}"#;
        assert!(DestinationProfile::load(nfs, "lab-nfs").is_ok());
        let s3 = r#"{"format":"portstamp-destination-profile/1","destination":"s3://bucket/prefix","access_key_id":"AK","secret_access_key":"SK"}"#;
        assert_eq!(
            DestinationProfile::load(s3, "lab-s3").unwrap().credential(),
            "AK:SK"
        );
    }

    #[test]
    fn an_outcome_must_bind_its_request_and_its_evidence_digest() {
        let request = PreflightRequest {
            nonce: "a".repeat(32),
            profile: "lab".into(),
            destination: "s3://bucket/prefix".into(),
        };
        let evidence = r#"{"scheme":"s3","status":200}"#.to_string();
        let outcome = PreflightOutcome {
            nonce: request.nonce.clone(),
            profile: request.profile.clone(),
            scheme: "s3".into(),
            destination: request.destination.clone(),
            verdict: PreflightVerdict::Pass,
            detail: String::new(),
            evidence_sha256: hex::encode(Sha256::digest(evidence.as_bytes())),
            evidence,
            observed_unix: 100,
            expires_unix: 100 + PREFLIGHT_TTL_SECS,
            uploader_uid: 7,
        };
        outcome.validate(&request).expect("valid outcome");
        let mut tampered = outcome.clone();
        tampered.evidence.push(' ');
        assert!(tampered.validate(&request).is_err());
        let mut other = outcome.clone();
        other.nonce = "b".repeat(32);
        assert!(other.validate(&request).is_err());
    }

    #[test]
    fn a_request_block_refuses_a_refused_or_stale_window() {
        let mut block = PreflightBlock {
            format: PREFLIGHT_FORMAT.into(),
            nonce: "a".repeat(32),
            profile: "lab".into(),
            scheme: "nfs".into(),
            destination: "nfs:///mnt/export".into(),
            verdict: PreflightVerdict::Pass,
            evidence_sha256: "e".repeat(64),
            observed_unix: 100,
            expires_unix: 100 + PREFLIGHT_TTL_SECS,
        };
        block.validate().expect("valid block");
        assert!(block.fresh(200));
        assert!(!block.fresh(100 + PREFLIGHT_TTL_SECS));
        block.verdict = PreflightVerdict::Refused;
        assert!(block.validate().is_err());
    }
}
