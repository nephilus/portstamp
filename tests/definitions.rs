use anyhow::{Result, bail};
use portstamp::ENGINE_VERSION;
use portstamp::definitions::{Active, Artifact, FILES, Manifest, active, import};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_AGE: Duration = Duration::from_secs(3600);
const LIVE: &[u8] = b"first database generation";
const NEXT: &[u8] = b"second database generation";

struct Fixture {
    root: tempfile::TempDir,
    bundle: PathBuf,
    store: PathBuf,
    published: u64,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let bundle = root.path().join("bundle");
        let store = root.path().join("store");
        fs::create_dir(&bundle).unwrap();
        fs::create_dir(&store).unwrap();
        // The store rejects group- or world-writable paths; a plain create_dir inherits the
        // session umask, so pin the mode instead of depending on it.
        fs::set_permissions(
            &store,
            <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        openssl(
            root.path(),
            &["genpkey", "-algorithm", "Ed25519", "-out", "private.pem"],
        );
        openssl(
            root.path(),
            &[
                "pkey",
                "-in",
                "private.pem",
                "-pubout",
                "-out",
                "public.pem",
            ],
        );
        let published = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 10;
        Self {
            root,
            bundle,
            store,
            published,
        }
    }

    // Tiny local payloads for the store tests, not loadable ClamAV databases.
    fn sign(&self, sequence: u64, published: u64, header_time: u64, main: &[u8]) {
        let mut header = format!("ClamAV-VDB:synthetic:{header_time}").into_bytes();
        header.resize(512, b' ');
        header.extend_from_slice(b"synthetic daily payload");
        let files = FILES
            .into_iter()
            .map(|name| {
                let data = match name {
                    "main.cvd" => main,
                    "daily.cvd" => &header,
                    _ => name.as_bytes(),
                };
                fs::write(self.bundle.join(name), data).unwrap();
                (
                    name.to_owned(),
                    Artifact {
                        bytes: data.len() as u64,
                        sha256: hex::encode(Sha256::digest(data)),
                    },
                )
            })
            .collect();
        let manifest = Manifest {
            schema: 1,
            engine: ENGINE_VERSION.into(),
            sequence,
            published_unix: published,
            files,
        };
        fs::write(
            self.bundle.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        openssl(
            self.root.path(),
            &[
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                "private.pem",
                "-in",
                "bundle/manifest.json",
                "-out",
                "bundle/manifest.sig",
            ],
        );
    }

    fn import(&self, check_database: impl FnOnce(&Path) -> Result<()>) -> Result<Active> {
        import(
            &self.bundle,
            &self.root.path().join("public.pem"),
            &self.store,
            MAX_AGE,
            check_database,
        )
    }

    fn read_active(&self) -> (u64, PathBuf, Vec<u8>) {
        let record = active(&self.store).unwrap();
        let db = record.database_path(&self.store);
        let main = fs::read(db.join("main.cvd")).unwrap();
        (record.manifest.sequence, db, main)
    }

    fn install_live(&self) {
        self.sign(2, self.published, self.published, LIVE);
        self.import(|staged| {
            assert_eq!(fs::read(staged.join("main.cvd"))?, LIVE);
            Ok(())
        })
        .unwrap();
    }
}

fn openssl(dir: &Path, args: &[&str]) {
    let output = Command::new("/usr/bin/openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn activation_switches_new_readers_but_preserves_a_pinned_generation() {
    let fixture = Fixture::new();
    fixture.install_live();
    let live = fixture.read_active();
    assert_eq!((live.0, live.2.as_slice()), (2, LIVE));
    fixture.sign(3, fixture.published, fixture.published, NEXT);
    fixture
        .import(|staged| {
            assert_eq!(fs::read(staged.join("main.cvd"))?, NEXT);
            assert_eq!(fixture.read_active(), live);
            Ok(())
        })
        .unwrap();
    let (next_seq, next_dir, next_main) = fixture.read_active();
    assert_eq!((next_seq, next_main.as_slice()), (3, NEXT));
    assert_ne!(next_dir, live.1);
    assert_eq!(fs::read(live.1.join("main.cvd")).unwrap(), LIVE);
}

#[test]
fn rejected_bundle_leaves_the_active_generation_unchanged() {
    let fixture = Fixture::new();
    fixture.install_live();
    let live = fixture.read_active();
    let now = fixture.published;
    let reject_before_verification = |reason: &str| {
        let err = fixture
            .import(|_| panic!("invalid bundle reached database verifier"))
            .unwrap_err();
        assert!(format!("{err:#}").contains(reason), "{err:#}");
        assert_eq!(fixture.read_active(), live);
    };

    fixture.sign(1, now, now, NEXT);
    reject_before_verification("greater than active sequence");
    fixture.sign(3, now - MAX_AGE.as_secs(), now - MAX_AGE.as_secs(), NEXT);
    reject_before_verification("stale");
    fixture.sign(3, now + MAX_AGE.as_secs(), now + MAX_AGE.as_secs(), NEXT);
    reject_before_verification("in the future");
    fixture.sign(3, now, now + 1, NEXT);
    reject_before_verification("differs from daily.cvd");

    fixture.sign(3, now, now, NEXT);
    let manifest = fixture.bundle.join("manifest.json");
    let mut bytes = fs::read(&manifest).unwrap();
    bytes.push(b'\n');
    fs::write(manifest, bytes).unwrap();
    reject_before_verification("signature verification failed");

    fixture.sign(3, now, now, NEXT);
    let main = fixture.bundle.join("main.cvd");
    let mut bytes = NEXT.to_vec();
    bytes[0] ^= 1;
    fs::write(&main, bytes).unwrap();
    reject_before_verification("does not match signed size and SHA-256");

    fixture.sign(3, now, now, NEXT);
    let off_bundle = fixture.root.path().join("real-main.cvd");
    fs::rename(&main, &off_bundle).unwrap();
    symlink(off_bundle, &main).unwrap();
    reject_before_verification("validating main.cvd");
    fs::remove_file(main).unwrap();

    fixture.sign(3, now, now, NEXT);
    let err = fixture
        .import(|staged| {
            assert_eq!(fs::read(staged.join("main.cvd"))?, NEXT);
            bail!("upstream verification rejected the captured database")
        })
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("upstream verification rejected"),
        "{err:#}"
    );
    assert_eq!(fixture.read_active(), live);

    // A failed verification must not consume the sequence number.
    fixture
        .import(|staged| {
            assert_eq!(fs::read(staged.join("main.cvd"))?, NEXT);
            Ok(())
        })
        .unwrap();
    assert_eq!(fixture.read_active().0, 3);
}
