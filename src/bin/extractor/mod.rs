use portstamp::{
    ExtractLimits, ExtractedObject, Extraction, ExtractionCode, ExtractionIssue, ObjectKind,
};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

mod la {
    use std::ffi::{CStr, c_char, c_int, c_longlong, c_uint, c_void};
    use std::os::raw::c_long;

    pub const OK: c_int = 0;
    pub const EOF: c_int = 1;

    pub const AE_IFREG: c_uint = 0o100000;
    pub const AE_IFDIR: c_uint = 0o040000;

    pub type Archive = c_void;
    pub type Entry = c_void;

    #[repr(C)]
    pub struct Api {
        pub read_new: unsafe extern "C" fn() -> *mut Archive,
        pub read_support_filter_all: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_ar: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_cpio: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_empty: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_lha: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_tar: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_xar: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_warc: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_7zip: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_cab: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_rar: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_rar5: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_iso9660: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_zip: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_support_format_raw: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_open_fd: unsafe extern "C" fn(*mut Archive, c_int, usize) -> c_int,
        pub read_next_header: unsafe extern "C" fn(*mut Archive, *mut *mut Entry) -> c_int,
        pub read_data: unsafe extern "C" fn(*mut Archive, *mut c_void, usize) -> c_long,
        pub read_close: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub read_free: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub error_string: unsafe extern "C" fn(*mut Archive) -> *const c_char,
        pub filter_count: unsafe extern "C" fn(*mut Archive) -> c_int,
        pub filter_name: unsafe extern "C" fn(*mut Archive, c_int) -> *const c_char,
        pub format_name: unsafe extern "C" fn(*mut Archive) -> *const c_char,
        pub entry_pathname: unsafe extern "C" fn(*mut Entry) -> *const c_char,
        pub entry_filetype: unsafe extern "C" fn(*mut Entry) -> c_uint,
        pub entry_size: unsafe extern "C" fn(*mut Entry) -> c_longlong,
        pub entry_size_is_set: unsafe extern "C" fn(*mut Entry) -> c_int,
        pub entry_is_data_encrypted: unsafe extern "C" fn(*mut Entry) -> c_int,
        pub entry_symlink: unsafe extern "C" fn(*mut Entry) -> *const c_char,
        pub entry_hardlink: unsafe extern "C" fn(*mut Entry) -> *const c_char,
    }

    macro_rules! bind {
        ($lib:expr, $($field:ident),* $(,)?) => {
            Api { $($field: unsafe { *$lib.get(concat!("archive_", stringify!($field), "\0").as_bytes())? }),* }
        };
    }

    pub fn load(lib: &libloading::Library) -> Result<Api, libloading::Error> {
        Ok(bind!(
            lib,
            read_new,
            read_support_filter_all,
            read_support_format_ar,
            read_support_format_cpio,
            read_support_format_empty,
            read_support_format_lha,
            read_support_format_tar,
            read_support_format_xar,
            read_support_format_warc,
            read_support_format_7zip,
            read_support_format_cab,
            read_support_format_rar,
            read_support_format_rar5,
            read_support_format_iso9660,
            read_support_format_zip,
            read_support_format_raw,
            read_open_fd,
            read_next_header,
            read_data,
            read_close,
            read_free,
            error_string,
            filter_count,
            filter_name,
            format_name,
            entry_pathname,
            entry_filetype,
            entry_size,
            entry_size_is_set,
            entry_is_data_encrypted,
            entry_symlink,
            entry_hardlink,
        ))
    }

    impl Api {
        pub unsafe fn path(&self, entry: *mut Entry) -> Option<String> {
            unsafe { cstr((self.entry_pathname)(entry)) }
        }

        pub unsafe fn symlink(&self, entry: *mut Entry) -> Option<String> {
            unsafe { cstr((self.entry_symlink)(entry)) }
        }

        pub unsafe fn hardlink(&self, entry: *mut Entry) -> Option<String> {
            unsafe { cstr((self.entry_hardlink)(entry)) }
        }

        /// Every filter in the chain, outermost first. An unfiltered archive reports none.
        pub unsafe fn filters(&self, archive: *mut Archive) -> Vec<String> {
            let count = unsafe { (self.filter_count)(archive) };
            let mut names = Vec::new();
            for index in 0..count.max(0) {
                match unsafe { cstr((self.filter_name)(archive, index)) } {
                    Some(name) => names.push(name),
                    None => break,
                }
            }
            names
        }

        pub unsafe fn format(&self, archive: *mut Archive) -> String {
            unsafe { cstr((self.format_name)(archive)) }.unwrap_or_default()
        }

        pub unsafe fn error(&self, archive: *mut Archive) -> String {
            unsafe { cstr((self.error_string)(archive)) }.unwrap_or_default()
        }
    }

    unsafe fn cstr(ptr: *const c_char) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        Some(text)
    }
}

const SONAME: &str = "libarchive.so.13";
const CHUNK: usize = 64 * 1024;
/// Reported ancestry components and issue details are truncated to the widths the controller's
/// manifest bound charges for them, so a long member name or error can neither exceed the report
/// nor cost the manifest it belongs to.
const MAX_DETAIL: usize = portstamp::ISSUE_DETAIL_BYTES;

pub fn run(input: &Path, out: &Path, limits: ExtractLimits) -> anyhow::Result<Extraction> {
    let lib = load_library()?;
    let api = la::load(&lib)?;
    let mut worker = Worker::new(&api, out, limits);
    let kind = worker.classify(input);
    Ok(Extraction {
        kind,
        objects: worker.objects,
        issues: worker.issues,
    })
}

/// The sandbox wrapper binds a bundled libarchive directory and points `LD_LIBRARY_PATH` at it;
/// the bare soname then resolves there first. System locations are the fallback.
fn load_library() -> anyhow::Result<libloading::Library> {
    use std::ffi::OsString;
    let mut candidates = vec![OsString::from(SONAME)];
    if let Some(dirs) = std::env::var_os("LD_LIBRARY_PATH") {
        for dir in dirs.as_encoded_bytes().split(|byte| *byte == b':') {
            if !dir.is_empty() {
                // SAFETY: the bytes came straight from the environment value, so their encoding is unchanged.
                let dir = unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(dir) };
                let mut path = PathBuf::from(dir);
                path.push(SONAME);
                candidates.push(path.into_os_string());
            }
        }
    }
    candidates.extend(
        [
            "/usr/lib64",
            "/usr/lib/x86_64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
        ]
        .iter()
        .map(|dir| OsString::from(format!("{dir}/{SONAME}"))),
    );
    candidates.push(OsString::from("libarchive.so"));
    candidates
        .iter()
        .find_map(|name| unsafe { libloading::Library::new(name) }.ok())
        .ok_or_else(|| {
            let tried: Vec<String> = candidates
                .iter()
                .map(|name| name.to_string_lossy().into_owned())
                .collect();
            anyhow::anyhow!("libarchive not found ({})", tried.join(", "))
        })
}

/// What one file turned out to be. The root input is only ever classified, never copied: jobd
/// scans the staged original itself.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// A recognized container whose members were expanded under its ancestry.
    Container,
    /// A recognized container that could not be expanded completely. Its issues are recorded.
    Incomplete,
    Leaf,
}

impl Shape {
    fn kind(self) -> ObjectKind {
        match self {
            Shape::Container | Shape::Incomplete => ObjectKind::Container,
            Shape::Leaf => ObjectKind::Leaf,
        }
    }
}

/// Member names are recorded per archive, so a duplicate inside one archive is rejected while
/// two archives in a nested tree may each carry the same member name.
struct Members {
    names: HashSet<PathBuf>,
    dirs: HashSet<PathBuf>,
}

impl Members {
    fn new() -> Self {
        Self {
            names: HashSet::new(),
            dirs: HashSet::new(),
        }
    }

    /// Claims a file path unless it repeats a member, sits under one, or is an ancestor of one.
    /// A path also conflicts when a directory entry already claimed it, so a file and a directory
    /// can never normalize to the same output name.
    fn claim_file(&mut self, rel: &Path) -> bool {
        if self.names.contains(rel) || self.dirs.contains(rel) {
            return false;
        }
        let mut ancestor = PathBuf::new();
        for part in rel.components() {
            ancestor.push(part);
            if ancestor != rel && self.names.contains(&ancestor) {
                return false;
            }
        }
        self.names.insert(rel.to_path_buf());
        true
    }

    /// Claims a directory and its ancestors unless one of them is already a file member.
    fn claim_dir(&mut self, rel: &Path) -> bool {
        let mut ancestor = PathBuf::new();
        let mut parts = Vec::new();
        for part in rel.components() {
            ancestor.push(part);
            if self.names.contains(&ancestor) {
                return false;
            }
            parts.push(ancestor.clone());
        }
        self.dirs.extend(parts);
        true
    }
}

struct Worker<'a> {
    api: &'a la::Api,
    out: PathBuf,
    limits: ExtractLimits,
    objects: Vec<ExtractedObject>,
    issues: Vec<ExtractionIssue>,
    bytes: u64,
    files: u32,
    slots: u32,
    buf: Vec<u8>,
}

impl<'a> Worker<'a> {
    fn new(api: &'a la::Api, out: &Path, limits: ExtractLimits) -> Self {
        Self {
            api,
            out: out.to_path_buf(),
            limits,
            objects: Vec::new(),
            issues: Vec::new(),
            bytes: 0,
            files: 0,
            slots: 0,
            buf: vec![0; CHUNK],
        }
    }

    fn issue(&mut self, code: ExtractionCode, ancestry: &[String], detail: &str) {
        let limit = self.limits.files as usize;
        if self.issues.len() >= limit {
            if self.issues.len() == limit {
                self.issues.push(ExtractionIssue {
                    code: ExtractionCode::Limit,
                    ancestry: Vec::new(),
                    detail: "additional extraction issues omitted".to_owned(),
                });
            }
            return;
        }
        self.issues.push(ExtractionIssue {
            code,
            ancestry: ancestry.to_vec(),
            detail: sanitize(detail, MAX_DETAIL),
        });
    }

    fn classify(&mut self, path: &Path) -> ObjectKind {
        let chain = Vec::new();
        let shape = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(mut file) => self.open(&mut file, &chain, 0),
            Err(error) => {
                let detail = format!("open failed: {error}");
                self.issue(ExtractionCode::Io, &chain, &detail);
                Shape::Incomplete
            }
        };
        shape.kind()
    }

    /// Opens one regular file by descriptor from offset zero. The descriptor is a borrow, so
    /// libarchive never closes it and a member can be re-read without a second copy on disk.
    fn open(&mut self, file: &mut File, chain: &[String], depth: u32) -> Shape {
        use std::os::fd::AsRawFd;
        if let Err(error) = seek_start(file) {
            let detail = format!("seek failed: {error}");
            self.issue(ExtractionCode::Io, chain, &detail);
            return Shape::Incomplete;
        }
        let length = file_len(file);
        // A descriptor of another type (a directory or a special file planted in the output
        // tree) is never handed to the parser.
        if !file.metadata().is_ok_and(|meta| meta.is_file()) {
            self.issue(ExtractionCode::Io, chain, "not a regular file");
            return Shape::Incomplete;
        }
        if length == 0 {
            return Shape::Leaf;
        }
        let mut magic = [0; 8];
        if let Err(error) = file.read_at(&mut magic, 0) {
            self.issue(
                ExtractionCode::Io,
                chain,
                &format!("reading format header: {error}"),
            );
            return Shape::Incomplete;
        }
        if magic.starts_with(b"\x1f\x8b") {
            let mut gzip = flate2::read::MultiGzDecoder::new(file);
            return self.expand_stream(chain, depth, |worker, slot| {
                loop {
                    let n = gzip
                        .read(&mut worker.buf)
                        .map_err(|error| (ExtractionCode::Corrupt, error.to_string()))?;
                    if n == 0 {
                        return Ok(());
                    }
                    worker.write_member_bytes(slot, n)?;
                }
            });
        }
        if magic.starts_with(b"7z\xbc\xaf\x27\x1c")
            || magic.starts_with(b"Rar!\x1a\x07")
            || magic.starts_with(b"\x04\x22\x4d\x18")
            || magic.starts_with(b"!<arch>\n")
        {
            self.issue(
                ExtractionCode::Unsupported,
                chain,
                "unsupported archive or compression format",
            );
            return Shape::Incomplete;
        }
        // mtree is not registered, so an unmistakable specification would otherwise be read as
        // an opaque raw stream. Its signature is the first line, so it is recognised here and
        // held as unsupported instead.
        if magic.starts_with(b"#mtree") {
            self.issue(
                ExtractionCode::Unsupported,
                chain,
                "unsupported container format mtree",
            );
            return Shape::Incomplete;
        }
        let archive = unsafe { (self.api.read_new)() };
        if archive.is_null() {
            self.issue(ExtractionCode::Io, chain, "libarchive allocation failed");
            return Shape::Incomplete;
        }
        let _guard = ArchiveGuard {
            api: self.api,
            archive,
        };
        unsafe {
            (self.api.read_support_filter_all)(archive);
            // Register libarchive's own `format_all` set minus mtree, rather than calling
            // `format_all`. The mtree bidder accepts almost any text file, so a plain CSV would
            // be claimed as an mtree specification and fail as "corrupt". Without it, CSV falls
            // to the raw bidder (a leaf) while every other format still bids exactly as before.
            (self.api.read_support_format_ar)(archive);
            (self.api.read_support_format_cpio)(archive);
            (self.api.read_support_format_empty)(archive);
            (self.api.read_support_format_lha)(archive);
            (self.api.read_support_format_tar)(archive);
            (self.api.read_support_format_xar)(archive);
            (self.api.read_support_format_warc)(archive);
            (self.api.read_support_format_7zip)(archive);
            (self.api.read_support_format_cab)(archive);
            (self.api.read_support_format_rar)(archive);
            (self.api.read_support_format_rar5)(archive);
            (self.api.read_support_format_iso9660)(archive);
            (self.api.read_support_format_zip)(archive);
            (self.api.read_support_format_raw)(archive);
            if (self.api.read_open_fd)(archive, file.as_raw_fd(), CHUNK) != la::OK {
                self.issue(ExtractionCode::Io, chain, &self.api.error(archive));
                return Shape::Incomplete;
            }
            self.inspect(archive, chain, depth, file, length)
        }
    }

    unsafe fn inspect(
        &mut self,
        archive: *mut la::Archive,
        chain: &[String],
        depth: u32,
        file: &File,
        length: u64,
    ) -> Shape {
        let mut probe: *mut la::Entry = std::ptr::null_mut();
        let rc = unsafe { (self.api.read_next_header)(archive, &mut probe) };
        if rc < la::OK {
            self.issue(ExtractionCode::Corrupt, chain, &unsafe {
                self.api.error(archive)
            });
            return Shape::Incomplete;
        }
        let format = unsafe { self.api.format(archive) };
        let filters = unsafe { self.api.filters(archive) };
        if filters.iter().any(|filter| !supported_filter(filter)) {
            self.issue(
                ExtractionCode::Unsupported,
                chain,
                "unsupported compression format",
            );
            return Shape::Incomplete;
        }
        // A compressed stream is reported as `raw` behind its filter, so the filter chain
        // decides whether there is anything to expand; the header magic only has to agree.
        let filtered = filters.iter().any(|filter| filter != "none");
        match format.as_str() {
            "raw" | "Empty file" if !filtered => return Shape::Leaf,
            "raw" | "Empty file" => {
                return self.expand_stream(chain, depth, |worker, slot| unsafe {
                    worker.copy_member(archive, slot)
                });
            }
            _ if !supported_format(&format) => {
                self.issue(
                    ExtractionCode::Unsupported,
                    chain,
                    &format!("unsupported container format {format}"),
                );
                return Shape::Incomplete;
            }
            _ => {}
        }
        if format.starts_with("ZIP") && !zip_has_end(file, length) {
            self.issue(
                ExtractionCode::Corrupt,
                chain,
                "ZIP has no complete end-of-central-directory record",
            );
            return Shape::Incomplete;
        }
        if rc == la::EOF {
            return Shape::Container;
        }
        if depth >= self.limits.depth {
            let detail = format!("nested container beyond depth limit {}", self.limits.depth);
            self.issue(ExtractionCode::Limit, chain, &detail);
            return Shape::Incomplete;
        }
        unsafe { self.extract_entries(archive, probe, chain, depth) }
    }

    unsafe fn extract_entries(
        &mut self,
        archive: *mut la::Archive,
        first: *mut la::Entry,
        chain: &[String],
        depth: u32,
    ) -> Shape {
        let mut complete = true;
        let mut members = Members::new();
        let mut entry = first;
        loop {
            if entry.is_null() {
                let rc = unsafe { (self.api.read_next_header)(archive, &mut entry) };
                if rc == la::EOF {
                    break;
                }
                if rc < la::OK {
                    let detail = unsafe { self.api.error(archive) };
                    self.issue(ExtractionCode::Corrupt, chain, &detail);
                    return Shape::Incomplete;
                }
            }
            let current = std::mem::replace(&mut entry, std::ptr::null_mut());
            if !unsafe { self.read_entry(archive, current, chain, depth, &mut members) } {
                complete = false;
            }
        }
        // Every member was read without error, yet the stream still reports one: a ZIP whose
        // end-of-central-directory record is missing or truncated ends this way.
        let error = unsafe { self.api.error(archive) };
        if !error.is_empty() {
            self.issue(ExtractionCode::Corrupt, chain, &error);
            complete = false;
        }
        if complete {
            Shape::Container
        } else {
            Shape::Incomplete
        }
    }

    /// Returns whether the member was handled completely.
    unsafe fn read_entry(
        &mut self,
        archive: *mut la::Archive,
        entry: *mut la::Entry,
        chain: &[String],
        depth: u32,
        members: &mut Members,
    ) -> bool {
        let name = unsafe { self.api.path(entry) }.unwrap_or_default();
        let mut ancestry = chain.to_vec();
        ancestry.push(sanitize(&name, self.limits.path_bytes));
        if unsafe { (self.api.entry_filetype)(entry) } == la::AE_IFDIR {
            let claimed = safe_relative(&name).is_some_and(|rel| members.claim_dir(&rel));
            if !claimed {
                self.issue(
                    ExtractionCode::UnsafeEntry,
                    &ancestry,
                    "unsafe or duplicate directory entry",
                );
            }
            return claimed;
        }
        if self
            .prepare(entry, &name, &ancestry, depth, members)
            .is_err()
        {
            return false;
        }
        let expect = unsafe { (self.api.entry_size_is_set)(entry) > 0 }
            .then(|| unsafe { (self.api.entry_size)(entry) }.max(0) as u64);
        let id = self.slots;
        let mut file = match self.create_slot(id) {
            Ok(file) => file,
            Err(()) => return false,
        };
        if let Err((code, detail)) = unsafe { self.copy_member(archive, &mut file) } {
            self.issue(code, &ancestry, &detail);
            self.discard(id);
            return false;
        }
        if let Some(expect) = expect
            && file_len(&file) != expect
        {
            let detail = format!("declared size {expect} but read {} bytes", file_len(&file));
            self.issue(ExtractionCode::Corrupt, &ancestry, &detail);
            self.discard(id);
            return false;
        }
        // Every written member counts against the file budget, whether it is a leaf or a
        // container, so a container of many small members cannot exceed it.
        self.files += 1;
        // A nested container is retained as a container object, so the exact bytes stay
        // inspectable, and its members are expanded beside it. Leaves are classified too, so a
        // `.txt` that is really an archive is still expanded.
        let nested = self.open(&mut file, &ancestry, depth + 1);
        drop(file);
        self.objects.push(ExtractedObject {
            id,
            ancestry,
            kind: nested.kind(),
        });
        true
    }

    fn expand_stream(
        &mut self,
        chain: &[String],
        depth: u32,
        copy: impl FnOnce(&mut Self, &mut File) -> Result<(), (ExtractionCode, String)>,
    ) -> Shape {
        if depth >= self.limits.depth || self.files >= self.limits.files {
            self.issue(
                ExtractionCode::Limit,
                chain,
                "compression stream exceeds file or depth limit",
            );
            return Shape::Incomplete;
        }
        let mut ancestry = chain.to_vec();
        ancestry.push("decompressed".to_owned());
        let id = self.slots;
        let mut file = match self.create_slot(id) {
            Ok(file) => file,
            Err(()) => return Shape::Incomplete,
        };
        if let Err((code, detail)) = copy(self, &mut file) {
            self.issue(code, &ancestry, &detail);
            self.discard(id);
            return Shape::Incomplete;
        }
        self.files += 1;
        let kind = self.open(&mut file, &ancestry, depth + 1).kind();
        self.objects.push(ExtractedObject { id, ancestry, kind });
        Shape::Container
    }

    /// Charges the job-wide limits before a member is written, then streams it from the archive
    /// into its own slot. Bytes are charged as they are written, so a member that fails halfway
    /// still counts against the expansion budget.
    unsafe fn copy_member(
        &mut self,
        archive: *mut la::Archive,
        file: &mut File,
    ) -> Result<(), (ExtractionCode, String)> {
        if self.files >= self.limits.files {
            return Err((
                ExtractionCode::Limit,
                format!("file count exceeds limit {}", self.limits.files),
            ));
        }
        loop {
            let rc = unsafe {
                (self.api.read_data)(archive, self.buf.as_mut_ptr().cast(), self.buf.len())
            };
            if rc == 0 {
                return Ok(());
            }
            if rc < 0 {
                return Err((ExtractionCode::Corrupt, unsafe { self.api.error(archive) }));
            }
            self.write_member_bytes(file, rc as usize)?;
        }
    }

    fn write_member_bytes(
        &mut self,
        file: &mut File,
        n: usize,
    ) -> Result<(), (ExtractionCode, String)> {
        if self.bytes.saturating_add(n as u64) > self.limits.bytes {
            return Err((
                ExtractionCode::Limit,
                format!("expanded bytes exceed limit {}", self.limits.bytes),
            ));
        }
        file.write_all(&self.buf[..n])
            .map_err(|error| (ExtractionCode::Io, format!("write failed: {error}")))?;
        self.bytes += n as u64;
        Ok(())
    }

    /// Opens the next free output slot. Slots are numbered from a counter that only moves
    /// forward, so a discarded slot is never handed out twice.
    fn create_slot(&mut self, id: u32) -> Result<File, ()> {
        let dst = self.out.join(id.to_string());
        match std::fs::OpenOptions::new()
            .write(true)
            .read(true)
            .create_new(true)
            .mode(0o600)
            .open(&dst)
        {
            Ok(file) => {
                self.slots += 1;
                Ok(file)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let detail = format!("output slot {id} already occupied");
                self.issue(ExtractionCode::Opaque, &[], &detail);
                Err(())
            }
            Err(error) => {
                let detail = format!("create failed: {error}");
                self.issue(ExtractionCode::Io, &[], &detail);
                Err(())
            }
        }
    }

    fn discard(&mut self, id: u32) {
        let _ = std::fs::remove_file(self.out.join(id.to_string()));
    }

    fn prepare(
        &mut self,
        entry: *mut la::Entry,
        name: &str,
        ancestry: &[String],
        depth: u32,
        members: &mut Members,
    ) -> Result<(), ()> {
        unsafe {
            if (self.api.entry_is_data_encrypted)(entry) > 0 {
                self.issue(ExtractionCode::Opaque, ancestry, "encrypted member");
                return Err(());
            }
            if self.api.symlink(entry).is_some() || self.api.hardlink(entry).is_some() {
                self.issue(ExtractionCode::UnsafeEntry, ancestry, "link entry rejected");
                return Err(());
            }
            if (self.api.entry_filetype)(entry) != la::AE_IFREG {
                self.issue(
                    ExtractionCode::UnsafeEntry,
                    ancestry,
                    "special entry rejected",
                );
                return Err(());
            }
        }
        let rel = match safe_relative(name) {
            Some(rel) => rel,
            None => {
                self.issue(ExtractionCode::UnsafeEntry, ancestry, "unsafe entry path");
                return Err(());
            }
        };
        if rel.as_os_str().len() > self.limits.path_bytes {
            let detail = format!("entry path exceeds {} bytes", self.limits.path_bytes);
            self.issue(ExtractionCode::Limit, ancestry, &detail);
            return Err(());
        }
        if !members.claim_file(&rel) {
            self.issue(
                ExtractionCode::UnsafeEntry,
                ancestry,
                "duplicate canonical entry path",
            );
            return Err(());
        }
        if unsafe { (self.api.entry_size_is_set)(entry) } > 0 {
            let size = unsafe { (self.api.entry_size)(entry) }.max(0) as u64;
            if self.bytes.saturating_add(size) > self.limits.bytes {
                let detail = format!("expanded bytes exceed limit {}", self.limits.bytes);
                self.issue(ExtractionCode::Limit, ancestry, &detail);
                return Err(());
            }
        }
        // The member itself is still expanded and recorded; only its own members are withheld
        // once the depth budget is spent.
        if depth >= self.limits.depth {
            let detail = format!("nested container beyond depth limit {}", self.limits.depth);
            self.issue(ExtractionCode::Limit, ancestry, &detail);
            return Err(());
        }
        Ok(())
    }
}

struct ArchiveGuard<'a> {
    api: &'a la::Api,
    archive: *mut la::Archive,
}

impl Drop for ArchiveGuard<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.api.read_close)(self.archive);
            (self.api.read_free)(self.archive);
        }
    }
}

/// Resets a borrowed descriptor to offset zero so libarchive starts at the first byte.
fn seek_start(file: &mut File) -> std::io::Result<()> {
    use std::io::Seek;
    file.seek(std::io::SeekFrom::Start(0)).map(|_| ())
}

fn file_len(file: &File) -> u64 {
    file.metadata().map(|meta| meta.len()).unwrap_or(0)
}

/// Rejects absolute paths, traversal and empty names. Dot components are dropped, so two names
/// that normalize to the same member are duplicates.
fn safe_relative(name: &str) -> Option<PathBuf> {
    if name.is_empty() || name.contains('\0') {
        return None;
    }
    let mut rel = PathBuf::new();
    for component in Path::new(name).components() {
        match component {
            Component::Normal(part) => rel.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if rel.as_os_str().is_empty() {
        None
    } else {
        Some(rel)
    }
}

fn zip_has_end(file: &File, length: u64) -> bool {
    const END_RECORD: usize = 22;
    let tail_len = length.min((END_RECORD + u16::MAX as usize) as u64) as usize;
    let mut tail = vec![0; tail_len];
    if file
        .read_exact_at(&mut tail, length - tail_len as u64)
        .is_err()
        || tail.len() < END_RECORD
    {
        return false;
    }
    (0..=tail.len() - END_RECORD).rev().any(|i| {
        let record = &tail[i..];
        record.starts_with(b"PK\x05\x06")
            && record[4..8] == [0; 4]
            && u16::from_le_bytes([record[20], record[21]]) as usize == record.len() - END_RECORD
    })
}

/// The compression-method allowlist, matched on the filter name before any version suffix.
fn supported_filter(name: &str) -> bool {
    matches!(name, "none" | "gzip" | "bzip2" | "xz" | "zstd")
}

/// Only formats registered in `open` can win a bid; this is the allowlist those bids must pass.
fn supported_format(name: &str) -> bool {
    name.starts_with("ZIP")
        || name.starts_with("POSIX ustar")
        || name.starts_with("GNU tar")
        // PAX interchange (tar typeflag 'x'/'g' records) is the standard way tar carries
        // members over the 8 GiB octal-size limit or long pathnames. GNU tar emits it for
        // `--format=pax` and Python tarfile defaults to it since 3.8.
        || name.starts_with("POSIX pax interchange")
}

fn sanitize(text: &str, max: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max));
    for c in text.chars() {
        let c = if c.is_control() { '?' } else { c };
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}
