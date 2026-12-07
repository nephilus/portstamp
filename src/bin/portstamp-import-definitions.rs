use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use portstamp::ENGINE_VERSION;
use portstamp::definitions::{self, DEFAULT_MAX_AGE_SECS, FILES};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(about = "Verify and activate a signed offline Portstamp definitions bundle")]
struct Options {
    /// Directory containing schema-1 manifest.json, raw Ed25519 manifest.sig and four DB files.
    #[arg(long)]
    bundle: PathBuf,
    /// Independently provisioned Ed25519 public key in PEM format.
    #[arg(long)]
    public_key: PathBuf,
    /// Provisioned, trusted definitions store. Import runs as its owner.
    #[arg(long)]
    store: PathBuf,
    #[arg(long, default_value = "/usr/bin/clamscan")]
    clamscan: PathBuf,
    #[arg(long, default_value = "/usr/bin/sigtool")]
    sigtool: PathBuf,
    #[arg(long)]
    lib_dir: Option<PathBuf>,
    /// Maximum age of the authenticated database publication timestamp.
    #[arg(long, default_value_t = DEFAULT_MAX_AGE_SECS)]
    definitions_max_age_secs: u64,
}

fn main() -> Result<()> {
    let options = Options::parse();
    for path in [
        &options.bundle,
        &options.public_key,
        &options.store,
        &options.clamscan,
        &options.sigtool,
    ]
    .into_iter()
    .chain(options.lib_dir.iter())
    {
        ensure!(
            path.is_absolute(),
            "path must be absolute: {}",
            path.display()
        );
    }
    let record = definitions::import(
        &options.bundle,
        &options.public_key,
        &options.store,
        Duration::from_secs(options.definitions_max_age_secs),
        |db| validate_databases(&options, db),
    )?;
    println!(
        "Activated definitions sequence {}",
        record.manifest.sequence
    );
    Ok(())
}

fn validate_databases(options: &Options, database: &Path) -> Result<()> {
    let libs = options.lib_dir.as_deref();
    for tool in [&options.sigtool, &options.clamscan] {
        let version = run(tool, libs, None, None, &["--version"])?;
        let expected = format!("ClamAV {ENGINE_VERSION}");
        ensure!(
            version.lines().any(|line| line == expected
                || line
                    .strip_prefix(&expected)
                    .is_some_and(|suffix| suffix.starts_with('/'))),
            "{} is not the pinned ClamAV {ENGINE_VERSION}",
            tool.display()
        );
    }
    for name in FILES.iter().filter(|name| name.ends_with(".cvd")) {
        let info = format!("--info=/db/{name}");
        let output = run(
            &options.sigtool,
            libs,
            Some(database),
            None,
            &["--cvdcertsdir=/db", &info],
        )?;
        ensure!(
            output.lines().any(|line| line.trim() == "Verification OK."),
            "ClamAV did not verify the upstream signature of {name}"
        );
    }
    let mut probe = tempfile::NamedTempFile::new()?;
    probe.write_all(b"This is a benign Portstamp definition load check.\n")?;
    let output = run(
        &options.clamscan,
        libs,
        Some(database),
        Some(probe.path()),
        &[
            "--database=/db",
            "--cvdcertsdir=/db",
            "--bytecode=no",
            "/probe",
        ],
    )?;
    ensure!(
        output.lines().any(|line| line.trim() == "Scanned files: 1")
            && output
                .lines()
                .filter_map(|line| line.strip_prefix("Known viruses:"))
                .any(|count| count.trim().parse::<u64>().is_ok_and(|count| count > 0)),
        "ClamAV did not report loading definitions and scanning the probe"
    );
    Ok(())
}

const OUTPUT_LIMIT: u64 = 1024 * 1024;

fn run(
    tool: &Path,
    libs: Option<&Path>,
    database: Option<&Path>,
    probe: Option<&Path>,
    args: &[&str],
) -> Result<String> {
    let mut command = Command::new("/usr/bin/bwrap");
    command
        .args([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--chdir",
            "/",
        ])
        .arg("--ro-bind")
        .arg(tool)
        .arg("/verifier");
    for (source, target) in [(database, "/db"), (probe, "/probe"), (libs, "/runtime-lib")] {
        if let Some(source) = source {
            command.arg("--ro-bind").arg(source).arg(target);
        }
    }
    if libs.is_some() {
        command.args(["--setenv", "LD_LIBRARY_PATH", "/runtime-lib"]);
    }
    let mut log = tempfile::tempfile()?;
    command
        .arg("/verifier")
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log.try_clone()?);
    // SAFETY: the hook only calls setrlimit and reads errno on failure.
    unsafe {
        command.pre_exec(|| {
            for (resource, limit) in [
                (libc::RLIMIT_FSIZE, OUTPUT_LIMIT),
                (libc::RLIMIT_AS, 2 << 30),
            ] {
                let limit = libc::rlimit {
                    rlim_cur: limit,
                    rlim_max: limit,
                };
                if libc::setrlimit(resource, &limit) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("starting {} in Bubblewrap", tool.display()))?;
    let deadline = Instant::now() + Duration::from_secs(90);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait()?;
            bail!("{} timed out during bundle verification", tool.display());
        }
        thread::sleep(Duration::from_millis(20));
    };
    let mut output = Vec::new();
    log.seek(SeekFrom::Start(0))?;
    File::take(log, OUTPUT_LIMIT).read_to_end(&mut output)?;
    let output = String::from_utf8_lossy(&output);
    ensure!(
        status.success(),
        "{} exited with {status}: {}",
        tool.display(),
        output.chars().take(400).collect::<String>()
    );
    Ok(output.into_owned())
}
