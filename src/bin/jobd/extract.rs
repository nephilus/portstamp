use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::lib_contract::{
    ExtractLimits, ExtractedObject, Extraction, ExtractionCode, ExtractionIssue, ObjectKind,
    manifest_limit,
};
use crate::options::Config;
use crate::scan;

/// Bytes allowed on the worker's stderr. It carries only the reason a worker could not run, so
/// it is bounded far below the manifest.
const MAX_STDERR: usize = 64 * 1024;

pub struct Extracted {
    pub extraction: Extraction,
    pub bytes: u64,
}

/// Runs the extraction worker against one immutable original and adopts its manifest only when the
/// worker exited cleanly and wrote a bounded, well-formed result that matches the tree it left.
pub fn extract(
    config: &Config,
    original: &Path,
    output: &Path,
    limits: &ExtractLimits,
    cancel: &crate::worker::Control,
) -> Result<Extracted> {
    let arguments = serde_json::to_string(limits)?;
    // The worker reads the immutable staged original itself, bound read-only, and writes into a
    // directory that belongs to this source alone. A retry starts from an empty directory, so
    // no slot from an earlier attempt can be mistaken for this attempt's output.
    clear_dir(output)?;
    let mounts = [
        scan::Mount {
            source: original,
            target: "/input",
            writable: false,
        },
        scan::Mount {
            source: output,
            target: "/output",
            writable: true,
        },
    ];
    // The bundled libarchive directory is mounted at /libs by the wrapper; the worker is told to
    // load the soname from there before any system copy.
    let mut args = Vec::with_capacity(5);
    if config.lib_dir.is_some() {
        args.push(OsStr::new("--lib-dir"));
        args.push(OsStr::new("/libs"));
    }
    args.extend([
        OsStr::new("/input"),
        OsStr::new("/output"),
        OsStr::new(arguments.as_str()),
    ]);
    // One output slot may hold at most the whole remaining expansion budget, so the worker's
    // per-file kernel write limit is that budget: every member the extractor would accept fits,
    // and a write past it could only come from a worker that is not honoring its own quota.
    let result = scan::isolated_under(
        &config.extractor,
        config.lib_dir.as_deref(),
        &args,
        &mounts,
        config.worker_timeout,
        cancel.flag(),
        scan::OutputBounds {
            stdout: usize::try_from(manifest_limit(limits)).unwrap_or(usize::MAX),
            stderr: MAX_STDERR,
        },
        scan::SandboxLimits::with_file_limit(limits.bytes),
        // The stand-in used by the controller tests is an interpreted script; the production
        // worker is a static binary and never takes this path.
        cfg!(test),
    );
    let result = result
        .context("running extraction worker")
        .and_then(|process| {
            if !process.status.success() {
                bail!("extraction worker exited with {}", process.status);
            }
            let extraction =
                serde_json::from_slice(&process.stdout).context("parsing extraction manifest")?;
            validate(&extraction, limits).context("rejected extraction manifest")?;
            let bytes = verify_tree(output, &extraction).context("rejected extraction tree")?;
            if bytes > limits.bytes {
                bail!("extraction tree expands past {} bytes", limits.bytes);
            }
            Ok(Extracted { extraction, bytes })
        });
    let issue = match result {
        Ok(extracted) => return Ok(extracted),
        Err(e) => format!("{e:#}"),
    };
    // A rejected or failed worker leaves nothing adoptable behind for the freeze step.
    clear_dir(output)?;
    let extraction = Extraction {
        kind: ObjectKind::Container,
        objects: Vec::new(),
        issues: vec![ExtractionIssue {
            code: ExtractionCode::Io,
            ancestry: Vec::new(),
            detail: issue,
        }],
    };
    Ok(Extracted {
        extraction,
        bytes: 0,
    })
}

/// Empties a per-source output directory without following anything inside it.
fn clear_dir(dir: &Path) -> Result<()> {
    for name in crate::fsutil::dir_entries_path(dir)? {
        let path = dir.join(&name);
        let meta = std::fs::symlink_metadata(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        if meta.is_dir() {
            std::fs::remove_dir_all(&path)?;
        } else {
            std::fs::remove_file(&path)?;
        }
    }
    Ok(())
}

/// Checks the worker's manifest before adopting its output.
fn validate(extraction: &Extraction, limits: &ExtractLimits) -> Result<()> {
    let mut ids = BTreeSet::new();
    for object in &extraction.objects {
        if !ids.insert(object.id) {
            bail!("duplicate object id");
        }
        if object.ancestry.is_empty() || object.ancestry.len() > limits.depth as usize + 1 {
            bail!(
                "object {} has an ancestry outside the depth limit",
                object.id
            );
        }
    }
    if extraction.objects.len() > limits.files as usize {
        bail!(
            "manifest reports {} objects, above the {}-file limit",
            extraction.objects.len(),
            limits.files
        );
    }
    if extraction.issues.len() > (limits.files as usize).saturating_add(1) {
        bail!("manifest reports too many issues");
    }
    for issue in &extraction.issues {
        if issue.ancestry.len() > limits.depth as usize + 1 {
            bail!("issue ancestry is outside the depth limit");
        }
    }
    Ok(())
}

/// Checks that every reported slot is one regular file with a single link and that nothing
/// unreported remains. Returns the total size of the adoptable tree.
fn verify_tree(output: &Path, extraction: &Extraction) -> Result<u64> {
    let mut seen = BTreeSet::new();
    let mut bytes = 0u64;
    for object in &extraction.objects {
        let name = object.id.to_string();
        let path = output.join(&name);
        let meta = std::fs::symlink_metadata(&path)
            .with_context(|| format!("reported object {} is missing", object.id))?;
        if !meta.file_type().is_file() || meta.nlink() != 1 {
            bail!("reported object {} is not a single regular file", object.id);
        }
        bytes = bytes.saturating_add(meta.size());
        seen.insert(name);
    }
    for name in crate::fsutil::dir_entries_path(output)? {
        if !seen.contains(&name) {
            bail!("output holds an unreported entry");
        }
    }
    Ok(bytes)
}

pub fn ancestry_text(object: &ExtractedObject) -> Vec<String> {
    object
        .ancestry
        .iter()
        .map(|part| crate::protocol::terminal_text(part))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn limits() -> ExtractLimits {
        ExtractLimits {
            bytes: 1 << 20,
            files: 4,
            depth: 2,
            path_bytes: 64,
        }
    }

    fn object(id: u32, ancestry: &[&str]) -> ExtractedObject {
        ExtractedObject {
            id,
            ancestry: ancestry.iter().map(|part| part.to_string()).collect(),
            kind: ObjectKind::Leaf,
        }
    }

    fn manifest(objects: Vec<ExtractedObject>) -> Extraction {
        Extraction {
            kind: ObjectKind::Container,
            objects,
            issues: Vec::new(),
        }
    }

    #[test]
    fn manifest_is_adopted_only_when_it_matches_the_tree() {
        let dir = tempfile::tempdir().expect("tree");
        std::fs::write(dir.path().join("1"), b"member").expect("member");
        let extraction = manifest(vec![object(1, &["a.zip", "member"])]);
        verify_tree(dir.path(), &extraction).expect("matching tree");
        assert!(verify_tree(dir.path(), &manifest(Vec::new())).is_err());
        std::fs::write(dir.path().join("2"), b"unreported").expect("stray");
        assert!(verify_tree(dir.path(), &extraction).is_err());
    }

    #[test]
    fn a_hard_linked_slot_is_not_a_single_regular_file() {
        let dir = tempfile::tempdir().expect("tree");
        std::fs::write(dir.path().join("1"), b"member").expect("member");
        std::fs::hard_link(dir.path().join("1"), dir.path().join("2")).expect("link");
        let extraction = manifest(vec![object(1, &["a.zip", "member"])]);
        assert!(verify_tree(dir.path(), &extraction).is_err());
    }

    /// A stand-in extractor for the controller tests: writes one member into its output
    /// directory, then either reports a manifest, reports one outside the limits, or dies
    /// without a report, as `STAND_IN` names.
    const STAND_IN: &str = r#"
import json, os, sys
args = sys.argv[1:]
if args[0] == '--lib-dir':
    args = args[1:]
_, out, limits = args
limits = json.loads(limits)
mode = STAND_IN
with open(os.path.join(out, '1'), 'wb') as member:
    member.write(b'x' * 4)
if mode == 'die':
    # Exit as a write past RLIMIT_FSIZE does: no report, an unsuccessful status.
    sys.exit(1)
if mode == 'unreported':
    with open(os.path.join(out, '2'), 'wb') as stray:
        stray.write(b'x')
objects = [{'id': 1, 'ancestry': ['a.zip', 'b' * 500], 'kind': 'leaf'}]
print(json.dumps({'kind': 'container', 'objects': objects, 'issues': []}))
"#;

    /// Writes the stand-in for one scenario. The mode is baked into the script, so tests never
    /// share process environment.
    fn stand_in(dir: &std::path::Path, mode: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("stand-in-extractor");
        std::fs::write(
            &path,
            format!("#!/usr/bin/env python3\nSTAND_IN = {mode:?}\n{STAND_IN}"),
        )
        .expect("script");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("mode");
        path
    }

    fn config(extractor: &std::path::Path) -> Config {
        crate::options::Options::parse_from([
            "portstamp-jobd",
            "--socket",
            "/s",
            "--intake",
            "/i",
            "--state",
            "/st",
            "--definitions",
            "/d",
            "--extractor",
            extractor.to_str().expect("utf-8 path"),
        ])
        .validate()
        .expect("valid configuration")
    }

    #[test]
    fn a_report_within_the_envelope_is_adopted() {
        let dir = tempfile::tempdir().expect("root");
        let extractor = stand_in(dir.path(), "match");
        let output = dir.path().join("out");
        std::fs::create_dir(&output).expect("output");
        let limits = limits();
        let extracted = extract(
            &config(&extractor),
            &extractor,
            &output,
            &limits,
            &crate::worker::Control::new(1),
        )
        .expect("extraction ran");
        assert!(
            extracted.extraction.issues.is_empty(),
            "{:?}",
            extracted.extraction.issues
        );
        assert_eq!(extracted.extraction.objects.len(), 1);
        verify_tree(&output, &extracted.extraction).expect("tree matches");
    }

    #[test]
    fn a_report_beyond_the_envelope_is_rejected_without_adoption() {
        // The stand-in reports two ancestry levels; these limits allow one.
        let dir = tempfile::tempdir().expect("root");
        let extractor = stand_in(dir.path(), "match");
        let output = dir.path().join("out");
        std::fs::create_dir(&output).expect("output");
        let limits = ExtractLimits {
            depth: 0,
            ..limits()
        };
        let extracted = extract(
            &config(&extractor),
            &extractor,
            &output,
            &limits,
            &crate::worker::Control::new(1),
        )
        .expect("extraction ran");
        assert!(extracted.extraction.objects.is_empty());
        assert_eq!(extracted.extraction.issues.len(), 1);
        assert!(
            extracted.extraction.issues[0]
                .detail
                .contains("depth limit")
        );
        assert_eq!(
            crate::fsutil::dir_entries_path(&output)
                .expect("entries")
                .len(),
            0
        );
    }

    #[test]
    fn a_worker_that_dies_mid_extraction_leaves_nothing_adoptable() {
        // A worker killed by its own write limit (SIGXFSZ) reports no manifest and exits
        // unsuccessfully; its partial tree must not survive into the freeze step.
        let dir = tempfile::tempdir().expect("root");
        let extractor = stand_in(dir.path(), "die");
        let output = dir.path().join("out");
        std::fs::create_dir(&output).expect("output");
        let extracted = extract(
            &config(&extractor),
            &extractor,
            &output,
            &limits(),
            &crate::worker::Control::new(1),
        )
        .expect("extraction ran");
        assert!(extracted.extraction.objects.is_empty());
        assert!(
            extracted.extraction.issues[0]
                .detail
                .contains("exited with"),
            "{:?}",
            extracted.extraction.issues
        );
        assert_eq!(
            crate::fsutil::dir_entries_path(&output)
                .expect("entries")
                .len(),
            0
        );
    }

    #[test]
    fn manifest_outside_the_limits_is_rejected() {
        let limits = limits();
        validate(&manifest(vec![object(1, &["a"])]), &limits).expect("within limits");
        let too_many: Vec<_> = (0..=limits.files).map(|id| object(id, &["a"])).collect();
        assert!(validate(&manifest(too_many), &limits).is_err());
        let too_deep = object(1, &["a", "b", "c", "d"]);
        assert!(validate(&manifest(vec![too_deep]), &limits).is_err());
        let duplicate = manifest(vec![object(1, &["a"]), object(1, &["b"])]);
        assert!(validate(&duplicate, &limits).is_err());
    }
}
