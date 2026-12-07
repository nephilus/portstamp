mod extractor;

use portstamp::{ExtractLimits, manifest_limit};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str =
    "usage: portstamp-worker-extract [--lib-dir <dir>] <input> <output-dir> <limits-json>";

/// Writes the manifest to stdout, refusing to report more than `limit` bytes. The controller
/// reads at most that many, so a report beyond it would be lost and the worker must fail
/// instead of appearing to succeed.
struct Bounded<W> {
    inner: W,
    limit: u64,
    written: u64,
}

impl<W: Write> Write for Bounded<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written.saturating_add(buf.len() as u64) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("extraction manifest exceeds {}-byte limit", self.limit),
            ));
        }
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn main() -> ExitCode {
    let mut lib_dir: Option<PathBuf> = None;
    let mut positional = Vec::new();
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--lib-dir" {
            match args.next() {
                Some(dir) => lib_dir = Some(PathBuf::from(dir)),
                None => {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
            }
        } else {
            positional.push(arg);
        }
    }
    let [input, output, limits] = positional.as_slice() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let limits = match limits.to_str() {
        Some(json) => serde_json::from_str::<ExtractLimits>(json),
        None => Err(serde_json::Error::io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "limits are not valid UTF-8",
        ))),
    };
    let limits = match limits {
        Ok(limits) => limits,
        Err(error) => {
            eprintln!("invalid limits: {error}");
            return ExitCode::from(2);
        }
    };
    // The sandbox wrapper binds the bundled libarchive directory at /libs and sets
    // LD_LIBRARY_PATH; the loader then resolves the bare soname there first. A path passed here
    // only adds a fallback when the wrapper did not set one.
    if let Some(dir) = lib_dir
        && std::env::var_os("LD_LIBRARY_PATH").is_none()
    {
        // SAFETY: the worker is single-threaded here and nothing else reads the environment.
        unsafe { std::env::set_var("LD_LIBRARY_PATH", dir) };
    }
    let input = PathBuf::from(input);
    let output = PathBuf::from(output);
    match extractor::run(&input, &output, limits) {
        Ok(extraction) => {
            let mut report = Bounded {
                inner: std::io::stdout().lock(),
                limit: manifest_limit(&limits),
                written: 0,
            };
            let written = serde_json::to_writer(&mut report, &extraction)
                .map_err(std::io::Error::from)
                .and_then(|()| report.flush());
            match written {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("write failed: {error}");
                    ExitCode::from(1)
                }
            }
        }
        Err(error) => {
            eprintln!("extractor unavailable: {error}");
            ExitCode::from(1)
        }
    }
}
