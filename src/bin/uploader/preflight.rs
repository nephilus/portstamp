//! The uploader's side of the non-mutating connection preflight.
//!
//! The request carries no credential: only the approved destination, the profile name and a fresh
//! nonce. The uploader resolves its own 0600 profile, checks the destination matches it, and runs
//! the read-only check for the scheme. Unknown schemes are refused before any credential is
//! touched. Nothing here writes, creates, uploads or commits at the destination.

use anyhow::{Context, Result, bail, ensure};
use portstamp::preflight::{
    PREFLIGHT_TTL_SECS, PreflightOutcome, PreflightRequest, PreflightVerdict, bounded_detail,
    scheme_of, valid_nonce, valid_profile_name,
};
use serde_json::json;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::options::Config;

/// Upper bound for one read-only preflight network check. Kept below the 120 s jobd RPC
/// deadline even when the uploader's per-request delivery timeout is larger.
const MAX_PREFLIGHT_TIMEOUT_SECS: u64 = 60;

pub fn run(config: &Config, request: &PreflightRequest) -> PreflightOutcome {
    let observed = now();
    let expires = observed.saturating_add(PREFLIGHT_TTL_SECS);
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let base = |verdict: PreflightVerdict,
                detail: String,
                evidence: serde_json::Value,
                scheme: &str|
     -> PreflightOutcome {
        let evidence = serde_json::to_string(&evidence).unwrap_or_else(|_| "{}".into());
        let evidence_sha256 =
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(evidence.as_bytes()));
        PreflightOutcome {
            nonce: request.nonce.clone(),
            profile: request.profile.clone(),
            scheme: scheme.to_owned(),
            destination: request.destination.clone(),
            verdict,
            detail: bounded_detail(&detail),
            evidence,
            evidence_sha256,
            observed_unix: observed,
            expires_unix: expires,
            uploader_uid: uid,
        }
    };

    let checked: Result<serde_json::Value> = (|| {
        ensure!(
            valid_nonce(&request.nonce),
            "preflight nonce is not 32 lowercase hex characters"
        );
        ensure!(
            valid_profile_name(&request.profile),
            "preflight names an invalid profile"
        );
        ensure!(
            portstamp::release::bounded(
                &request.destination,
                portstamp::release::MAX_DESTINATION_BYTES
            ),
            "preflight destination is not bounded"
        );
        // The scheme is decided before any profile credential is read.
        let scheme = scheme_of(&request.destination)?;
        let profile = config
            .profiles
            .get(&request.profile)
            .with_context(|| format!("unknown destination profile {}", request.profile))?;
        ensure!(
            profile.destination == request.destination,
            "profile {} names another destination",
            request.profile
        );
        // The console/jobd RPC deadline is 120 s; cap the preflight network check below it so
        // the uploader answers and jobd can record a refusal instead of timing out first.
        let timeout =
            Duration::from_secs(config.request_timeout_secs.min(MAX_PREFLIGHT_TIMEOUT_SECS));
        match scheme {
            "oci" => crate::registry::preflight(
                &request.destination,
                &profile.credential(),
                &config.token_issuers,
                timeout,
            ),
            "s3" => crate::s3::preflight(&request.destination, &profile.credential(), config),
            "nfs" => {
                crate::nfs::preflight(&request.destination, &profile.export, &config.mountinfo)
            }
            _ => bail!("unsupported destination scheme"),
        }
    })();

    let scheme = scheme_of(&request.destination).unwrap_or("unknown");
    match checked {
        Ok(evidence) => base(PreflightVerdict::Pass, String::new(), evidence, scheme),
        Err(error) => base(
            PreflightVerdict::Refused,
            format!("{error:#}"),
            json!({"scheme": scheme, "result": "refused"}),
            scheme,
        ),
    }
}

/// A refused outcome for a request that never reached a scheme check, with the same field
/// binding and evidence digest shape as a checked refusal.
pub fn refused(request: &PreflightRequest, detail: &str) -> PreflightOutcome {
    let observed = now();
    let scheme = scheme_of(&request.destination).unwrap_or("unknown");
    let evidence = serde_json::to_string(&json!({"scheme": scheme, "result": "refused"}))
        .unwrap_or_else(|_| "{}".into());
    let evidence_sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(evidence.as_bytes()));
    PreflightOutcome {
        nonce: request.nonce.clone(),
        profile: request.profile.clone(),
        scheme: scheme.to_owned(),
        destination: request.destination.clone(),
        verdict: PreflightVerdict::Refused,
        detail: bounded_detail(detail),
        evidence,
        evidence_sha256,
        observed_unix: observed,
        expires_unix: observed.saturating_add(PREFLIGHT_TTL_SECS),
        // SAFETY: geteuid has no preconditions and cannot fail.
        uploader_uid: unsafe { libc::geteuid() },
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
