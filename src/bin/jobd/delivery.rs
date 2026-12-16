//! One delivery attempt: recheck the authorization, render the receipt, and hand the capability
//! plus exactly bound read-only descriptors to the separate uploader service.
//!
//! Delivery is deliberately not performed inside jobd: jobd is `PrivateNetwork=yes` and has no
//! destination credentials. The uploader has the network and the registry credential, and no
//! custody path access. jobd records the durable intent before contacting it, so a crash or a
//! refused handoff leaves a visible failed attempt rather than an invisible push.

use anyhow::{Context, Result, ensure};
use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use portstamp::release::{self as contract, DeliveryState, ReleaseOutcome, ReleaseState};
use portstamp::uploader::{DeliveryFile, DeliveryHeader, MAX_TITLE_BYTES};
use sha2::{Digest, Sha256};

use crate::custody::Custody;
use crate::ledger::Ledger;
use crate::options::Config;
use crate::protocol::Processing;
use crate::release_trust::ReleaseTrust;

pub(crate) struct DeliveryWorker {
    control: Arc<DeliveryControl>,
    handle: Option<JoinHandle<()>>,
}

struct DeliveryControl {
    done: AtomicBool,
}

impl DeliveryWorker {
    pub(crate) fn spawn(
        config: Config,
        custody: Custody,
        mut ledger: Ledger,
        request_id: String,
        capability_id: String,
        profile: String,
        audit: std::sync::Arc<crate::audit::Monitor>,
    ) -> Self {
        let control = Arc::new(DeliveryControl {
            done: AtomicBool::new(false),
        });
        let worker_control = Arc::clone(&control);
        let name = format!("delivery-{}", &request_id[..request_id.len().min(8)]);
        let handle = std::thread::Builder::new()
            .name(name)
            .spawn(move || {
                if let Err(error) = run(
                    &config,
                    &custody,
                    &mut ledger,
                    &request_id,
                    &capability_id,
                    &profile,
                    &audit,
                ) {
                    // The attempt may have failed before it could record its own outcome. A
                    // second failure record is idempotent, and a delivered result is never
                    // overwritten.
                    let detail = crate::uploader::bounded_detail(&format!(
                        "delivery failed: {error:#}"
                    ));
                    let at = contract::now().unwrap_or(0);
                    if let Err(recorded) = ledger.record_delivery(
                        &capability_id,
                        DeliveryState::Failed,
                        None,
                        &detail,
                        at,
                    ) {
                        eprintln!(
                            "portstamp-jobd: the delivery failure could not be recorded: {recorded:#}"
                        );
                    }
                    eprintln!(
                        "portstamp-jobd: delivery {request_id} ended with an error: {error:#}"
                    );
                }
                worker_control.done.store(true, Ordering::SeqCst);
            })
            .expect("spawning delivery worker");
        Self {
            control,
            handle: Some(handle),
        }
    }

    pub(crate) fn done(&self) -> bool {
        self.control.done.load(Ordering::SeqCst)
    }

    pub(crate) fn join(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn run(
    config: &Config,
    custody: &Custody,
    ledger: &mut Ledger,
    request_id: &str,
    capability_id: &str,
    profile: &str,
    audit: &crate::audit::Monitor,
) -> Result<()> {
    ensure!(
        portstamp::preflight::valid_profile_name(profile),
        "the delivery profile name is not valid"
    );
    attempt(
        config,
        custody,
        ledger,
        request_id,
        capability_id,
        profile,
        audit,
    )
}

/// Preflight, the live handoff, and the one durable result. A result reaches the ledger only
/// from the handoff connection jobd opened for this attempt, and the uploader is acknowledged
/// only after the commit.
fn attempt(
    config: &Config,
    custody: &Custody,
    ledger: &mut Ledger,
    request_id: &str,
    capability_id: &str,
    profile: &str,
    audit: &crate::audit::Monitor,
) -> Result<()> {
    let mut session = match prepare(
        config,
        custody,
        ledger,
        request_id,
        capability_id,
        profile,
        audit,
    ) {
        Ok(session) => session,
        Err(error) => {
            record_failure(
                ledger,
                capability_id,
                &format!("delivery refused: {error:#}"),
            );
            return Err(error);
        }
    };
    match session.result() {
        Ok(crate::uploader::DeliveryResult::Delivered { digest }) => {
            let committed_delivered = record_delivered(ledger, capability_id, &digest)?;
            session
                .acknowledge()
                .context("acknowledging the recorded delivery")?;
            if committed_delivered {
                // A delivered job's expanded output tree is a derived artifact. Delete it only
                // after a committed Delivered result; a late success recorded as Failed keeps
                // the output untouched even though the uploader was acknowledged.
                match ledger.release(request_id) {
                    Ok(Some(record)) => {
                        if let Err(error) = crate::root::cleanup_delivered(
                            custody,
                            ledger,
                            record.request.job,
                            request_id,
                        ) {
                            eprintln!(
                                "portstamp-jobd: expanded tree cleanup for delivered job {} is pending: {error:#}",
                                record.request.job
                            );
                        }
                    }
                    Ok(None) => {}
                    Err(error) => eprintln!(
                        "portstamp-jobd: could not look up delivery {request_id} for cleanup: {error:#}"
                    ),
                }
            }
            Ok(())
        }
        Ok(crate::uploader::DeliveryResult::Failed { detail }) => {
            let at = contract::now()?;
            ledger.record_delivery(capability_id, DeliveryState::Failed, None, &detail, at)?;
            eprintln!("portstamp-jobd: delivery {capability_id} failed: {detail}");
            session
                .acknowledge()
                .context("acknowledging the recorded delivery failure")?;
            Ok(())
        }
        Err(error) => {
            record_failure(
                ledger,
                capability_id,
                &format!("delivery failed: {error:#}"),
            );
            Err(error)
        }
    }
}

/// Records a success only after rechecking the capability window, exactly as the terminal RPC
/// did: a push that finished after expiry is stale evidence, not a delivered release. Returns
/// whether the durable result is a committed Delivered (true) or a recorded Failed (false); the
/// caller acknowledges either durable terminal result but cleans derived output only on true.
fn record_delivered(ledger: &mut Ledger, capability_id: &str, digest: &str) -> Result<bool> {
    let delivery = ledger
        .delivery_for_capability(capability_id)?
        .context("the delivery disappeared before its result was recorded")?;
    ensure!(
        delivery.state == DeliveryState::Delivering,
        "the delivery is no longer in progress"
    );
    let at = contract::now()?;
    if at >= delivery.expires_unix {
        let detail = "release capability expired before delivery completed";
        ledger.record_delivery(capability_id, DeliveryState::Failed, None, detail, at)?;
        eprintln!("portstamp-jobd: delivery {capability_id} failed: {detail}");
        return Ok(false);
    }
    ledger.record_delivery(
        capability_id,
        DeliveryState::Delivered,
        Some(digest),
        "registry confirmed the released manifest digest",
        at,
    )?;
    eprintln!("portstamp-jobd: delivery {capability_id} recorded {digest}");
    Ok(true)
}

/// Best-effort failure record for errors that arrive outside a terminal result. The worker log
/// names the original error; this only makes the attempt visible to the operator.
fn record_failure(ledger: &mut Ledger, capability_id: &str, detail: &str) {
    let at = contract::now().unwrap_or(0);
    let detail = crate::uploader::bounded_detail(detail);
    if let Err(error) =
        ledger.record_delivery(capability_id, DeliveryState::Failed, None, &detail, at)
    {
        eprintln!(
            "portstamp-jobd: the delivery failure for {capability_id} was not recorded: {error:#}"
        );
    }
}

fn prepare(
    config: &Config,
    custody: &Custody,
    ledger: &mut Ledger,
    request_id: &str,
    capability_id: &str,
    profile: &str,
    audit: &crate::audit::Monitor,
) -> Result<crate::uploader::Handoff> {
    crate::audit::require_clear(config, ledger, Some(audit))?;
    let record = ledger
        .release(request_id)?
        .context("unknown release request")?;
    ensure!(
        record.status.state == ReleaseState::Issued,
        "release authorization is not issued"
    );
    let imported = record
        .decision
        .as_ref()
        .context("release request has no recorded decision")?;
    ensure!(
        imported.decision.outcome == ReleaseOutcome::Approved,
        "release authorization was a denial"
    );
    let trust_path = config
        .release_trust
        .as_deref()
        .context("no release trust file is configured")?;
    // Reload the trust file for the delivery: a rotated policy or key retires the authorization
    // before any bytes leave the laptop.
    let trust = ReleaseTrust::load(trust_path)?;
    ensure!(
        trust.policy_sha256 == record.request.policy_sha256
            && trust.key_sha256 == record.request.approver_key_sha256,
        "release authorization was issued under a policy or approver key that is no longer current"
    );
    ensure!(
        trust
            .destinations
            .iter()
            .any(|destination| destination == &record.request.input.destination),
        "release destination is no longer permitted by the release policy"
    );
    // Delivery matches the request's preflight profile and destination but does not re-check
    // its 15-minute lifetime: that window governs queue admission, and the issued capability's
    // own expiry bounds delivery.
    record.request.delivery_profile(profile)?;
    let at = contract::now()?;
    ensure!(
        imported.decision.issued_unix <= at && at < imported.decision.expires_unix,
        "release authorization expired before delivery"
    );
    let capability = ledger
        .capability_for_request(request_id)?
        .context("release authorization has no issued capability")?;
    ensure!(
        capability.id == capability_id,
        "release capability changed before delivery"
    );
    ensure!(
        capability.manifest_sha256 == record.request.manifest_sha256
            && capability.destination == record.request.input.destination,
        "release capability does not bind the recorded manifest and destination"
    );
    ensure!(
        at < capability.expires_unix,
        "release capability expired before delivery"
    );
    let summary = ledger.job(record.request.job)?.context("unknown job")?;
    ensure!(
        summary.processing == Processing::Reported,
        "delivery requires a reported job"
    );
    let delivery = ledger
        .delivery_for_capability(capability_id)?
        .context("delivery intent is not recorded")?;
    ensure!(
        delivery.state == DeliveryState::Delivering,
        "delivery is not in progress"
    );

    let files = ledger.files(record.request.job)?;
    ensure!(!files.is_empty(), "job has no originals");
    ensure!(
        files.len() == record.request.original_count as usize,
        "the original set changed since the release request"
    );
    for file in &files {
        ensure!(
            contract::is_lower_hex(&file.sha256, 64),
            "original {} has no recorded digest",
            file.seq + 1
        );
    }

    let snapshot = crate::receipt::ExportSnapshot::capture_release(
        ledger,
        record.request.job,
        record.clone(),
    )?;
    let receipt_bytes = crate::receipt::render(custody, &snapshot)?;
    ensure!(!receipt_bytes.is_empty(), "the receipt is empty");
    let receipt_sha256 = hex::encode(Sha256::digest(&receipt_bytes));
    let mut receipt = tempfile::tempfile().context("creating the receipt descriptor")?;
    receipt
        .write_all(&receipt_bytes)
        .context("writing the receipt descriptor")?;
    receipt
        .seek(SeekFrom::Start(0))
        .context("rewinding the receipt descriptor")?;

    let header = DeliveryHeader {
        job: record.request.job,
        request_id: record.request.id.clone(),
        job_request: record.request.job_request.clone(),
        capability: capability.id.clone(),
        destination: capability.destination.clone(),
        expires_unix: capability.expires_unix,
        manifest_sha256: capability.manifest_sha256.clone(),
        receipt_sha256: receipt_sha256.clone(),
        receipt_bytes: receipt_bytes.len() as u64,
        policy_id: record.request.policy_id.clone(),
        approver_key_sha256: record.request.approver_key_sha256.clone(),
        profile: profile.to_owned(),
        original_count: u32::try_from(files.len()).context("too many originals for delivery")?,
    };
    header.validate()?;
    let mut index = 0usize;
    let mut next = || -> Result<Option<crate::uploader::BoundOriginal>> {
        let Some(file) = files.get(index) else {
            return Ok(None);
        };
        index += 1;
        let descriptor = custody.open_original(record.request.job, file.seq, file.bytes)?;
        Ok(Some(crate::uploader::BoundOriginal {
            file: DeliveryFile {
                name: format!("original/{:04}", file.seq),
                title: title(&file.name),
                bytes: file.bytes,
                sha256: file.sha256.clone(),
            },
            descriptor,
        }))
    };
    // The receipt is rendered and the descriptors prepared, but no handoff may expose the
    // manifest after an audit hold began during preflight.
    crate::audit::require_clear(config, ledger, Some(audit))?;
    crate::uploader::handoff(
        &config.uploader_socket,
        &header,
        &receipt,
        header.receipt_bytes,
        &receipt_sha256,
        &mut next,
    )
}

/// OCI annotation values are bounded and control-free. The original is retained unchanged; only
/// the layer title is normalised for the registry.
fn title(name: &str) -> String {
    let mut out = String::new();
    for character in name.chars() {
        if out.len() + character.len_utf8() > MAX_TITLE_BYTES {
            break;
        }
        out.push(if character.is_control() {
            '\u{FFFD}'
        } else {
            character
        });
    }
    if out.is_empty() {
        "unnamed".into()
    } else {
        out
    }
}
