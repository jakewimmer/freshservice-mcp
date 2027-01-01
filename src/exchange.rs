// pattern: Imperative Shell
//! The attachment exchange directory: where downloaded files are published
//! and upload inputs are read.
//!
//! Two lifetimes exist. A private exchange root is a random directory under
//! the runtime OS temp directory, created `0700`, and removed on graceful
//! shutdown (an operator-selected directory persists instead; the operator
//! owns its cleanup). On Unix all file operations are rooted at a directory
//! handle held open since startup: names are single components, opening
//! rejects symlinks (`O_NOFOLLOW`) and nonregular files without a
//! check-then-reopen window, and publishing is atomic via `linkat` with
//! no-clobber semantics so a file never appears at its final name partially
//! written and an existing file is never replaced. On Windows the same
//! guarantees hold through native primitives in `exchange::windows`: a held
//! root handle, handle-relative `NtCreateFile` child opens that refuse
//! reparse points and nonregular files by handle, and an atomic no-replace
//! POSIX rename of the staged handle. Other platforms run through std with
//! pre-open metadata checks; those weaker guarantees are documented in the
//! README rather than hidden.
//!
//! # Platform trust boundary for publication
//!
//! An operator-selected root is, by definition, writable by whoever the
//! operator grants access. Within this design a party that can write the
//! root can (a) pre-create final names, which makes publication fail safely
//! with `EEXIST` rather than overwrite, and (b) plant files that agents may
//! read by name — reading is confined to the root, so planted content is
//! exposed only to agents who could list the directory anyway.
//!
//! Staging-name mutation differs **by platform**. On Linux the publish links
//! the held staging descriptor through `/proc/self/fd` with
//! `AT_SYMLINK_FOLLOW`, so the published inode is the staged one (identity,
//! not immunity: a writer who can open that same inode could still mutate its
//! content); if a mutator replaces the staging name — removing the last link
//! — the held inode becomes deleted and the kernel refuses the link, so
//! publication fails closed instead of publishing planted content. On
//! Windows the publish renames the held staging handle with POSIX
//! semantics, and publication first verifies by handle that the staged file
//! still owns a name (link count at least one), so a POSIX-style unlink of
//! the staging name equally leaves the held handle referring to a deleted
//! inode and publication fails closed. On other Unix targets the staging
//! name is re-resolved at link time; there, a mutator able to replace the
//! staging name could substitute published content, so those platforms must
//! only be used where the exchange root is protected from third-party
//! writers. The staged file is removed by name after publication on Unix;
//! on Windows the rename itself retires the stage name and failure cleanup
//! deletes the staged file by handle.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::Error;
use crate::identifiers::sanitize_file_name;
use crate::limits::{BINARY_AGGREGATE_LIMIT, EXCHANGE_RANDOM_BYTES};

/// Native Windows imp for the rooted file primitives; see its module
/// documentation for the Windows trust boundary.
#[cfg(windows)]
mod windows;

/// A file published into the exchange directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedFile {
    /// Absolute path of the published file (returned to the caller).
    pub absolute_path: PathBuf,
    /// File name relative to the exchange root.
    pub relative_name: String,
    /// Size of the published content in bytes.
    pub byte_size: usize,
}

pub struct Exchange {
    root: PathBuf,
    /// Directory handle for the root, held open for the process lifetime.
    #[cfg(unix)]
    dir_fd: std::os::fd::OwnedFd,
    /// Held root handle for handle-relative child opens (the Windows
    /// native path). Dropped before the private temp root so teardown
    /// never races the held handle.
    #[cfg(windows)]
    root_handle: std::os::windows::io::OwnedHandle,
    /// Present only for the private lifetime; dropping it removes the tree.
    _temp: Option<tempfile::TempDir>,
    persists: bool,
}

impl std::fmt::Debug for Exchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exchange")
            .field("root", &self.root)
            .field("persists", &self.persists)
            .finish()
    }
}

impl Exchange {
    /// Open the exchange directory from validated local settings: the
    /// operator-selected directory if configured, otherwise a private temp
    /// root. Deliberately independent of the tenant configuration so startup
    /// can fail fast before any discovery network use.
    pub fn open(attachment_dir: Option<&std::path::Path>) -> Result<Self, Error> {
        match attachment_dir {
            Some(dir) => Self::open_operator(dir),
            None => Self::open_private(),
        }
    }

    /// Open a private random exchange root under the runtime OS temp
    /// directory. The directory is removed when this value is dropped.
    pub fn open_private() -> Result<Self, Error> {
        let temp = tempfile::Builder::new()
            .prefix("freshservice-mcp-")
            .rand_bytes(6)
            .tempdir()
            .map_err(|e| Error::ExchangeInit {
                reason: format!("failed to create the private temp directory: {e}"),
            })?;
        let root = temp.path().to_path_buf();
        // Enforce owner-only permissions on the root regardless of the
        // platform default or umask.
        restrict_root_permissions(&root)?;
        #[cfg(unix)]
        let dir_fd = open_root_dir(&root)?;
        #[cfg(windows)]
        let root_handle = windows::open_root(&root)?;
        Ok(Self {
            root,
            #[cfg(unix)]
            dir_fd,
            #[cfg(windows)]
            root_handle,
            _temp: Some(temp),
            persists: false,
        })
    }

    /// Open an existing operator-selected exchange directory. The directory
    /// must already exist; it is never cleaned up by this process.
    pub fn open_operator(dir: &Path) -> Result<Self, Error> {
        if !dir.is_dir() {
            return Err(Error::ExchangeInit {
                reason: format!(
                    "the attachment directory {} does not exist or is not a directory",
                    dir.display()
                ),
            });
        }
        #[cfg(windows)]
        let root_handle = windows::open_root(dir)?;
        let canonical = std::fs::canonicalize(dir).map_err(|e| Error::ExchangeInit {
            reason: format!("failed to resolve the attachment directory: {e}"),
        })?;
        #[cfg(unix)]
        let dir_fd = open_root_dir(&canonical)?;
        Ok(Self {
            root: canonical,
            #[cfg(unix)]
            dir_fd,
            #[cfg(windows)]
            root_handle,
            _temp: None,
            persists: true,
        })
    }

    /// The absolute exchange root, advertised in server instructions.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether published files outlive this process.
    pub fn persists(&self) -> bool {
        self.persists
    }

    /// Publish bytes under a unique, non-clobbering name derived from the
    /// suggested name. The content becomes visible at the final name
    /// atomically and completely.
    pub fn publish_bytes(
        &self,
        suggested_name: &str,
        bytes: &[u8],
    ) -> Result<PublishedFile, Error> {
        let safe = sanitize_file_name(suggested_name)?;
        let (stem, extension) = split_extension(&safe);
        self.publish_with_namer(&stem, &extension, bytes, &random_hex)
    }

    /// Publish with an injectable final-name generator so the collision,
    /// no-clobber, and cleanup behavior is deterministic under test.
    pub(crate) fn publish_with_namer(
        &self,
        stem: &str,
        extension: &str,
        bytes: &[u8],
        namer: &dyn Fn() -> String,
    ) -> Result<PublishedFile, Error> {
        // Stage under a private temp name, then link the held file into place
        // (fails if the target exists) and unlink the stage name. The final
        // name appears atomically with the complete content.
        let stage = self.create_stage_file()?;
        self.publish_staged(stage, stem, extension, bytes, namer)
    }

    /// Publish an already-staged file: write, publish under a unique final
    /// name, and clean the stage name regardless of outcome. The final name
    /// only ever appears through the no-clobber link after the complete
    /// write, so a failed or interrupted staged write can never expose a
    /// partial file.
    fn publish_staged(
        &self,
        stage: StagedFile,
        stem: &str,
        extension: &str,
        bytes: &[u8],
        namer: &dyn Fn() -> String,
    ) -> Result<PublishedFile, Error> {
        let publish_result = self.write_and_publish(&stage, stem, extension, bytes, namer);
        // Stage cleanup differs by publication primitive. Unix links a
        // new name onto the staged inode, so the stage name survives the
        // publication and is removed by name. Windows renames the staged
        // inode itself, so on success the stage name is already retired;
        // on failure the staged file is deleted by handle, never by its
        // possibly-swapped name.
        #[cfg(windows)]
        {
            if publish_result.is_err() {
                windows::dispose_stage(&stage.file);
            }
        }
        #[cfg(not(windows))]
        self.remove_stage(&stage.name);
        let final_name = publish_result?;
        Ok(PublishedFile {
            absolute_path: self.root.join(&final_name),
            relative_name: final_name,
            byte_size: bytes.len(),
        })
    }

    /// Read an input file by its relative name inside the exchange root.
    ///
    /// The name must be a single safe component. The open rejects symlinks
    /// and the resulting file must be a regular file; the byte count is
    /// bounded by the supplied limit (the per-operation aggregate budget).
    pub fn read_input(&self, relative_name: &str, max_bytes: usize) -> Result<Vec<u8>, Error> {
        validate_component_name(relative_name)?;
        if max_bytes > BINARY_AGGREGATE_LIMIT {
            return Err(Error::InvalidParameter {
                name: "max_bytes",
                reason: format!(
                    "the limit exceeds the {BINARY_AGGREGATE_LIMIT} byte aggregate budget"
                ),
            });
        }
        let file = self.open_regular(relative_name, max_bytes)?;
        read_bounded(file, relative_name, max_bytes)
    }

    // -- rooted file primitives ------------------------------------------------

    /// Create a uniquely named staging file in the exchange root.
    fn create_stage_file(&self) -> Result<StagedFile, Error> {
        let stem = "stage";
        for _ in 0..8 {
            let name = format!(".{stem}.{}tmp", random_hex());
            match self.create_stage(&name) {
                Ok(file) => return Ok(StagedFile { name, file }),
                // EEXIST: the random name collided; try again.
                Err(StageError::Exists) => continue,
                Err(StageError::Other(reason)) => {
                    return Err(Error::ExchangePublish { reason });
                }
            }
        }
        Err(Error::ExchangePublish {
            reason: "could not create a staging file after repeated attempts".to_owned(),
        })
    }

    /// Write the staged file and publish it at a unique final name.
    fn write_and_publish(
        &self,
        stage: &StagedFile,
        stem: &str,
        extension: &str,
        bytes: &[u8],
        namer: &dyn Fn() -> String,
    ) -> Result<String, Error> {
        {
            let mut file = &stage.file;
            file.write_all(bytes).map_err(|e| Error::ExchangePublish {
                reason: format!("failed to write the file: {e}"),
            })?;
            file.sync_all().map_err(|e| Error::ExchangePublish {
                reason: format!("failed to flush the file: {e}"),
            })?;
        }
        // Bounded retries: the final name carries a random fragment, so a
        // collision is practically impossible, but the no-clobber link makes
        // the behavior safe even if one happens.
        for _ in 0..4 {
            let final_name = format!("{stem}-{}{extension}", namer());
            match self.link_stage(stage, &final_name) {
                Ok(()) => return Ok(final_name),
                Err(LinkError::Exists) => continue,
                Err(LinkError::Other(reason)) => return Err(Error::ExchangePublish { reason }),
            }
        }
        Err(Error::ExchangePublish {
            reason: "could not find a free file name after repeated attempts".to_owned(),
        })
    }

    #[cfg(not(windows))]
    fn remove_stage(&self, stage_name: &str) {
        self.unlink(stage_name);
    }

    #[cfg(unix)]
    fn create_stage(&self, name: &str) -> Result<File, StageError> {
        rustix::fs::openat(
            &self.dir_fd,
            name,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .map(File::from)
        .map_err(|e| match e {
            rustix::io::Errno::EXIST => StageError::Exists,
            other => StageError::Other(format!("failed to create the staging file: {other}")),
        })
    }

    /// Windows staging create: a handle-relative `NtCreateFile` with
    /// `FILE_CREATE` (exclusive) and reparse-point refusal; see
    /// `exchange::windows`.
    #[cfg(windows)]
    fn create_stage(&self, name: &str) -> Result<File, StageError> {
        windows::create_stage(&self.root_handle, name)
    }

    /// Non-Unix-non-Windows staging create: std exclusive create; the
    /// platform trust boundary note documents the weaker guarantees.
    #[cfg(not(any(unix, windows)))]
    fn create_stage(&self, name: &str) -> Result<File, StageError> {
        File::options()
            .write(true)
            .create_new(true)
            .open(self.root.join(name))
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => StageError::Exists,
                _ => StageError::Other(format!("failed to create the staging file: {e}")),
            })
    }

    /// Link the staged file into its final name without clobbering.
    ///
    /// On Linux the link is made through `/proc/self/fd` against the held
    /// descriptor, so the published inode is exactly the staged one: a
    /// concurrent replacement of the staging name in a writable operator
    /// directory cannot substitute different content — the kernel refuses to
    /// link a deleted inode, so publication fails closed instead. Other Unix
    /// targets resolve the staging name; see the module trust boundary note.
    #[cfg(target_os = "linux")]
    fn link_stage(&self, stage: &StagedFile, final_name: &str) -> Result<(), LinkError> {
        use std::os::fd::AsRawFd as _;
        let fd_path = format!("/proc/self/fd/{}", stage.file.as_raw_fd());
        rustix::fs::linkat(
            rustix::fs::CWD,
            &fd_path,
            &self.dir_fd,
            final_name,
            rustix::fs::AtFlags::SYMLINK_FOLLOW,
        )
        .map_err(|e| match e {
            rustix::io::Errno::EXIST => LinkError::Exists,
            other => LinkError::Other(format!("failed to publish the file: {other}")),
        })
    }

    /// Non-Linux Unix publish: no `/proc`, so the staging name is resolved;
    /// documented in the module trust boundary note.
    #[cfg(all(unix, not(target_os = "linux")))]
    fn link_stage(&self, stage: &StagedFile, final_name: &str) -> Result<(), LinkError> {
        rustix::fs::linkat(
            &self.dir_fd,
            &stage.name,
            &self.dir_fd,
            final_name,
            rustix::fs::AtFlags::empty(),
        )
        .map_err(|e| match e {
            rustix::io::Errno::EXIST => LinkError::Exists,
            other => LinkError::Other(format!("failed to publish the file: {other}")),
        })
    }

    /// Windows publish: an atomic no-replace rename of the staged handle
    /// to the final name (`FileRenameInfoEx` with POSIX semantics, no
    /// replace bit), so the published file is exactly the staged inode and
    /// an existing final name is never replaced. Fails closed when the
    /// staged file was unlinked while staged.
    #[cfg(windows)]
    fn link_stage(&self, stage: &StagedFile, final_name: &str) -> Result<(), LinkError> {
        windows::link_stage(&self.root, &stage.file, final_name)
    }

    /// Non-Unix-non-Windows publish: `hard_link` fails when the destination
    /// exists, which preserves the no-clobber property; the atomic-visibility
    /// window is narrower than Unix `linkat` and documented in the README.
    #[cfg(not(any(unix, windows)))]
    fn link_stage(&self, stage: &StagedFile, final_name: &str) -> Result<(), LinkError> {
        std::fs::hard_link(self.root.join(&stage.name), self.root.join(final_name)).map_err(|e| {
            match e.kind() {
                std::io::ErrorKind::AlreadyExists => LinkError::Exists,
                _ => LinkError::Other(format!("failed to publish the file: {e}")),
            }
        })
    }

    #[cfg(unix)]
    fn unlink(&self, name: &str) {
        let _ = rustix::fs::unlinkat(&self.dir_fd, name, rustix::fs::AtFlags::empty());
    }

    #[cfg(not(any(unix, windows)))]
    fn unlink(&self, name: &str) {
        let _ = std::fs::remove_file(self.root.join(name));
    }

    /// Open a regular file under the root, rejecting symlinks and
    /// nonregular files, with the size checked against the limit.
    ///
    /// The open is nonblocking so a FIFO with no writer cannot stall the
    /// operation before the type check rejects it.
    #[cfg(unix)]
    fn open_regular(&self, name: &str, max_bytes: usize) -> Result<File, Error> {
        use std::os::fd::{FromRawFd, IntoRawFd};
        let fd = rustix::fs::openat(
            &self.dir_fd,
            name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| Error::ExchangeRead {
            reason: format!("failed to open {name:?}: {e}"),
        })?;
        let stat = rustix::fs::fstat(&fd).map_err(|e| Error::ExchangeRead {
            reason: format!("failed to stat {name:?}: {e}"),
        })?;
        let file_type = rustix::fs::FileType::from_raw_mode(stat.st_mode);
        if !matches!(file_type, rustix::fs::FileType::RegularFile) {
            return Err(Error::ExchangeNotRegular {
                name: crate::error::sanitize_text(name, 80),
            });
        }
        if stat.st_size as u64 > max_bytes as u64 {
            return Err(Error::BodyTooLarge {
                kind: crate::error::BodyKind::Binary,
                limit_bytes: max_bytes,
            });
        }
        Ok(unsafe { File::from_raw_fd(fd.into_raw_fd()) })
    }

    /// Windows input open: handle-relative `NtCreateFile` read open with
    /// reparse-point refusal, a regular-file check by handle, and the size
    /// bound enforced from handle metadata before any read; see
    /// `exchange::windows`.
    #[cfg(windows)]
    fn open_regular(&self, name: &str, max_bytes: usize) -> Result<File, Error> {
        windows::open_regular(&self.root_handle, name, max_bytes)
    }

    /// Non-Unix-non-Windows input open: metadata checks before the open (a
    /// documented check-then-use window; the exchange root is operator or
    /// session private, which is the compensating control).
    #[cfg(not(any(unix, windows)))]
    fn open_regular(&self, name: &str, max_bytes: usize) -> Result<File, Error> {
        let path = self.root.join(name);
        let metadata = std::fs::symlink_metadata(&path).map_err(|e| Error::ExchangeRead {
            reason: format!("failed to inspect {name:?}: {e}"),
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(Error::ExchangeNotRegular {
                name: crate::error::sanitize_text(name, 80),
            });
        }
        if metadata.len() > max_bytes as u64 {
            return Err(Error::BodyTooLarge {
                kind: crate::error::BodyKind::Binary,
                limit_bytes: max_bytes,
            });
        }
        File::open(&path).map_err(|e| Error::ExchangeRead {
            reason: format!("failed to open {name:?}: {e}"),
        })
    }
}

struct StagedFile {
    /// Stage name. The Unix and non-Windows cleanup paths read it; the
    /// Windows cleanup deletes by handle instead, so outside tests only
    /// the constructors set it there.
    #[cfg_attr(windows, allow(dead_code))]
    name: String,
    file: File,
}

#[derive(Debug)]
enum StageError {
    Exists,
    Other(String),
}

#[derive(Debug)]
enum LinkError {
    Exists,
    Other(String),
}

/// Split a sanitized file name into a stem and an extension including its dot.
fn split_extension(safe: &str) -> (String, String) {
    match safe.rfind('.') {
        Some(0) | None => (safe.to_owned(), String::new()),
        Some(index) => (safe[..index].to_owned(), safe[index..].to_owned()),
    }
}

/// Monotonic counter mixed into generated names.
static NAME_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generate a bounded random-looking hex fragment from the clock, process ID,
/// and a counter. Uniqueness is enforced by O_EXCL creation and no-clobber
/// linking, not by the generator.
fn random_hex() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = u64::from(std::process::id());
    let counter = NAME_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut mix = nanos ^ (pid << 32) ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut hex = String::with_capacity(EXCHANGE_RANDOM_BYTES * 2);
    for _ in 0..EXCHANGE_RANDOM_BYTES {
        hex.push(char::from_digit((mix & 0xF) as u32, 16).unwrap_or('0'));
        mix >>= 4;
    }
    hex
}

/// Validate that a name is a single safe component inside the exchange root.
fn validate_component_name(name: &str) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= crate::limits::MAX_ATTACHMENT_NAME_LEN
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
        && !name.chars().any(char::is_control);
    if ok {
        Ok(())
    } else {
        Err(Error::ExchangeName {
            name: crate::error::sanitize_text(name, 80),
        })
    }
}

/// Restrict the private root to owner-only permissions.
#[cfg(unix)]
fn restrict_root_permissions(root: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
        Error::ExchangeInit {
            reason: format!("failed to restrict the exchange directory: {e}"),
        }
    })
}

/// Non-Unix platforms enforce privacy through the user temp directory.
#[cfg(not(unix))]
fn restrict_root_permissions(_root: &Path) -> Result<(), Error> {
    Ok(())
}

/// Open the exchange root as a directory handle.
#[cfg(unix)]
fn open_root_dir(root: &Path) -> Result<std::os::fd::OwnedFd, Error> {
    rustix::fs::open(
        root,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| Error::ExchangeInit {
        reason: format!("failed to open the exchange directory: {e}"),
    })
}

/// Read a file fully under a byte bound.
fn read_bounded(mut file: File, name: &str, max_bytes: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    {
        use std::io::Read as _;
        (&mut file)
            .take(max_bytes as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| Error::ExchangeRead {
                reason: format!("failed to read {name:?}: {e}"),
            })?;
    }
    if bytes.len() > max_bytes {
        return Err(Error::BodyTooLarge {
            kind: crate::error::BodyKind::Binary,
            limit_bytes: max_bytes,
        });
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_exchange() -> Exchange {
        Exchange::open_private().unwrap_or_else(|e| panic!("private exchange must open: {e}"))
    }

    #[test]
    fn private_root_is_private_and_cleaned_on_drop() {
        let root;
        let published;
        {
            let exchange = private_exchange();
            root = exchange.root().to_path_buf();
            assert!(!exchange.persists());
            let file = exchange
                .publish_bytes("report data.bin", b"hello")
                .unwrap_or_else(|e| panic!("publish must succeed: {e}"));
            assert_eq!(file.byte_size, 5);
            assert!(file.absolute_path.starts_with(&root));
            published = file;
            assert!(published.absolute_path.is_file());
            // No stray staging files remain.
            let entries: Vec<_> = std::fs::read_dir(&root).expect("read root").collect();
            assert_eq!(entries.len(), 1, "only the published file remains");
            // The private root carries owner-only permissions.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(&root)
                    .expect("root metadata")
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o700, "private root must be 0700");
            }
        }
        assert!(
            !root.exists(),
            "the private root must be removed on drop: {root:?}"
        );
        assert!(!published.absolute_path.exists());
    }

    #[test]
    fn deterministic_name_collision_never_overwrites_and_cleans_up() {
        let exchange = private_exchange();
        // Pre-create the exact name the first namer would pick: the publish
        // must skip it (no overwrite) and land on the second candidate.
        let first_pick = "doc-aaaaaaaa.json";
        std::fs::write(exchange.root().join(first_pick), b"original").expect("seed collision");
        let calls = std::cell::RefCell::new(0u32);
        let namer = |_calls: &std::cell::RefCell<u32>| {
            let n = {
                let mut c = _calls.borrow_mut();
                *c += 1;
                *c
            };
            if n == 1 {
                "aaaaaaaa".to_owned()
            } else {
                "bbbbbbbb".to_owned()
            }
        };
        let published = exchange
            .publish_with_namer("doc", ".json", b"fresh", &|| namer(&calls))
            .expect("publish must succeed past the collision");
        assert_eq!(published.relative_name, "doc-bbbbbbbb.json");
        // The pre-existing file is untouched.
        assert_eq!(
            std::fs::read(exchange.root().join(first_pick)).expect("read pre-existing"),
            b"original"
        );
        // The published file carries the new content.
        assert_eq!(
            std::fs::read(&published.absolute_path).expect("read published"),
            b"fresh"
        );
        // Only the pre-existing file and the published file remain: the stage
        // name was cleaned up.
        let count = std::fs::read_dir(exchange.root()).expect("list").count();
        assert_eq!(count, 2, "stage files must be cleaned up");
    }

    #[test]
    fn exhausted_name_candidates_fail_without_publishing_or_strays() {
        let exchange = private_exchange();
        let calls = std::cell::RefCell::new(0u32);
        let namer = |_calls: &std::cell::RefCell<u32>| {
            let n = {
                let mut c = _calls.borrow_mut();
                *c += 1;
                *c
            };
            // Every candidate collides: publication must fail cleanly.
            std::fs::write(
                exchange.root().join(format!("doc-{n:0>8}.json")),
                b"occupied",
            )
            .expect("seed");
            format!("{n:0>8}").to_owned()
        };
        let outcome = exchange.publish_with_namer("doc", ".json", b"fresh", &|| namer(&calls));
        assert!(outcome.is_err(), "exhausted candidates must fail");
        // The occupied files still hold their original content.
        assert_eq!(
            std::fs::read(exchange.root().join("doc-00000001.json")).expect("read"),
            b"occupied"
        );
        // No staging files or partial publications remain.
        let stray: Vec<String> = std::fs::read_dir(exchange.root())
            .expect("list")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with('.'))
            .collect();
        assert!(stray.is_empty(), "stray staging files: {stray:?}");
    }

    #[test]
    // Cross-platform since the native Windows publication path (held
    // handle, no-replace rename) landed: the rename is issued from the
    // STAGED inode, so a swapped staging name cannot substitute content on
    // either platform. The mutation mechanics differ per platform (see the
    // setup below); the assertion is identical.
    fn staging_name_mutation_fails_closed_without_publishing_planted_content() {
        let exchange = private_exchange();
        let mut stage = exchange.create_stage_file().expect("stage");
        stage.file.write_all(b"held content").expect("write held");
        stage.file.sync_all().expect("sync held");
        // Replace the staging NAME with a different inode (unlink + create;
        // plain truncation would mutate the held inode itself). The held
        // descriptor then refers to a deleted inode, and the handle-based
        // publication must refuse to publish anything rather than publish
        // the name's planted content.
        #[cfg(windows)]
        {
            // The held stage handle shares delete access (Unix threat-model
            // parity: a root writer can unlink a staging name), so the
            // removal must use POSIX unlink semantics: a classic
            // DeleteFile would leave the name reserved until the last
            // handle closes and the re-create below could not succeed.
            posix_unlink_by_name(&exchange.root().join(&stage.name))
                .expect("posix unlink the stage name");
        }
        #[cfg(not(windows))]
        std::fs::remove_file(exchange.root().join(&stage.name)).expect("remove stage name");
        std::fs::write(exchange.root().join(&stage.name), b"planted content")
            .expect("replace stage name");
        let final_name = "swapped-target.txt";
        let outcome = exchange.link_stage(&stage, final_name);
        assert!(outcome.is_err(), "publish must fail closed: {outcome:?}");
        assert!(
            !exchange.root().join(final_name).exists(),
            "no content may appear at the final name after staging mutation"
        );
        // The held inode itself is intact for diagnostics.
        drop(stage);
    }

    /// POSIX-style unlink by name for the staging-mutation test: open the
    /// name with delete access and dispose of it with POSIX semantics, so
    /// the name disappears immediately while the held stage handle keeps
    /// referring to the now-deleted inode.
    #[cfg(windows)]
    fn posix_unlink_by_name(path: &std::path::Path) -> std::io::Result<()> {
        use std::os::windows::ffi::OsStrExt as _;
        use std::os::windows::io::{AsRawHandle as _, FromRawHandle};
        use windows_sys::Wdk::Storage::FileSystem::{
            FILE_DISPOSITION_DELETE, FILE_DISPOSITION_POSIX_SEMANTICS,
        };
        use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, DELETE, FILE_DISPOSITION_INFO_EX, FILE_FLAGS_AND_ATTRIBUTES,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfoEx,
            OPEN_EXISTING, SetFileInformationByHandle,
        };
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: CreateFileW reads the NUL-terminated UTF-16 buffer for
        // the call duration only; the returned handle is either
        // INVALID_HANDLE_VALUE (checked immediately) or adopted and closed
        // by the OwnedHandle below.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                DELETE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0 as FILE_FLAGS_AND_ATTRIBUTES,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the handle came from CreateFileW above and is owned for
        // this scope; the OwnedHandle closes it on drop.
        let owned = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) };
        let info = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS,
        };
        // SAFETY: info is a plain struct of the documented size; POSIX
        // disposition removes the name immediately even while other
        // handles (the held stage handle) keep the inode alive.
        let disposed = unsafe {
            SetFileInformationByHandle(
                owned.as_raw_handle(),
                FileDispositionInfoEx,
                std::ptr::from_ref(&info).cast::<std::ffi::c_void>(),
                std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
            )
        };
        if disposed == 0 {
            // SAFETY: GetLastError is read immediately after the failure.
            let code = unsafe { GetLastError() };
            return Err(std::io::Error::from_raw_os_error(code as i32));
        }
        Ok(())
    }

    #[test]
    fn stage_creation_is_exclusive_never_overwrites_a_staging_entry() {
        let exchange = private_exchange();
        // Deterministic O_EXCL evidence at the staging primitive: a second
        // create with the same name must fail as a collision, leaving the
        // first staged content intact.
        let mut first = exchange.create_stage_file().expect("first stage");
        first.file.write_all(b"first").expect("write first");
        first.file.sync_all().expect("sync first");
        let collision = exchange.create_stage(&first.name);
        assert!(
            matches!(collision, Err(StageError::Exists)),
            "re-creating a staging name must collide: {collision:?}"
        );
        // The existing staging entry is untouched by the failed create.
        let staged_bytes = std::fs::read(exchange.root().join(&first.name)).expect("read stage");
        assert_eq!(
            staged_bytes, b"first",
            "the first staged content must be intact"
        );
        drop(first);
        // And the published path reuses the same exclusivity.
        let file = exchange.publish_bytes("doc.txt", b"body").expect("publish");
        assert!(file.absolute_path.is_file());
    }

    #[test]
    fn failed_link_aborts_publication_without_partial_visibility() {
        let exchange = private_exchange();
        // A namer that yields an unresolvable final path makes the link fail
        // with a non-EEXIST error after the staged write completed: the
        // staged bytes must never become visible under any name and the stage
        // must be cleaned up.
        let published = exchange.publish_with_namer("doc", ".json", b"content", &|| {
            "unresolvable/dir/target".to_owned()
        });
        assert!(published.is_err(), "an unresolvable link target must fail");
        let entries: Vec<String> = std::fs::read_dir(exchange.root())
            .expect("list root")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries.is_empty(),
            "a failed publication must leave no files behind: {entries:?}"
        );
    }

    #[test]
    fn failed_staged_write_never_exposes_a_final_file_and_cleans_the_stage() {
        let exchange = private_exchange();
        // Seed a REAL staging entry in the root, including partial content,
        // then drive the publication path with a write-less descriptor to
        // that same entry: the staged write fails at the OS level (EBADF on
        // Unix, access denied on Windows) before completion, and the
        // publication must remove the staging entry and never expose
        // anything under a final name.
        let stage = exchange.create_stage_file().expect("real stage");

        {
            let mut file = &stage.file;
            file.write_all(b"par").expect("partial write");
            file.sync_all().expect("sync partial");
        }
        // Release the writable descriptor, then reopen the same entry
        // without write access so the staged write inside the publication
        // path fails.
        let StagedFile { name, file } = stage;
        drop(file);
        let stage_path = exchange.root().join(&name);
        assert!(
            stage_path.is_file(),
            "the staging entry must exist before the failed write"
        );
        #[cfg(windows)]
        let replacement = {
            // On Windows the failure cleanup deletes the staged file by
            // handle, so the replacement handle must still carry DELETE
            // access; it omits write access instead, which is what makes
            // the staged write fail at the OS level.
            use std::os::windows::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Storage::FileSystem::DELETE;
            std::fs::OpenOptions::new()
                .access_mode(DELETE)
                .open(&stage_path)
                .expect("open staging entry without write access")
        };
        #[cfg(not(windows))]
        let replacement = std::fs::File::open(&stage_path).expect("open staging entry read-only");
        let stage = StagedFile {
            name,
            file: replacement,
        };

        let result = exchange.publish_staged(stage, "doc", ".json", b"content", &random_hex);
        let error = result.expect_err("a failing staged write must fail publication");
        assert!(
            matches!(error, Error::ExchangePublish { .. }),
            "expected a publish failure from the write branch: {error}"
        );
        // The staging entry was removed and no file under any final name
        // exists: the partial staged content never became visible.
        let entries: Vec<String> = std::fs::read_dir(exchange.root())
            .expect("list root")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries.is_empty(),
            "the failed write must clean the staging entry and publish nothing: {entries:?}"
        );
        // The exchange still works normally afterwards.
        let published = exchange
            .publish_bytes("after.bin", b"fine")
            .expect("publish after failure");
        assert!(published.absolute_path.is_file());
    }

    #[test]
    fn publish_generates_unique_names_without_overwrite() {
        let exchange = private_exchange();
        let first = exchange.publish_bytes("log.txt", b"one").expect("first");
        let second = exchange.publish_bytes("log.txt", b"two").expect("second");
        assert_ne!(first.relative_name, second.relative_name);
        assert_eq!(
            std::fs::read(&first.absolute_path).expect("read first"),
            b"one"
        );
        assert_eq!(
            std::fs::read(&second.absolute_path).expect("read second"),
            b"two"
        );
        // The suggested name shapes the readable prefix and extension.
        assert!(first.relative_name.starts_with("log-"));
        assert!(first.relative_name.ends_with(".txt"));
    }

    #[test]
    fn publish_preserves_bytes_with_escapes_and_multibyte_names() {
        let exchange = private_exchange();
        let content: &[u8] = &[
            0x00, 0x01, 0xFF, 0xFE, b'"', b'\\', 0x0A, 0x0D, b'a', 0x80, 0xF0, 0x9F, 0x92, 0xA9,
        ];
        let file = exchange
            .publish_bytes("wéird \\ name.json", content)
            .expect("publish");
        // The name collapses to its final path component, multibyte and
        // separator characters become underscores, and the extension survives.
        assert!(file.relative_name.starts_with("name-"));
        assert!(file.relative_name.ends_with(".json"));
        let round = std::fs::read(&file.absolute_path).expect("read back");
        assert_eq!(round, content);
    }

    #[test]
    fn read_input_rejects_escapes_symlinks_and_nonregular_files() {
        let exchange = private_exchange();
        exchange.publish_bytes("input.txt", b"body").expect("seed");
        let names: Vec<String> = std::fs::read_dir(exchange.root())
            .expect("list")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1);
        let bytes = exchange.read_input(&names[0], 1024).expect("read");
        assert_eq!(bytes, b"body");

        // Traversal and separator names are rejected before any open.
        for hostile in ["../x", "sub/dir", "..", ".", "", "\0", "a\\b"] {
            assert!(
                exchange.read_input(hostile, 1024).is_err(),
                "expected rejection of {hostile:?}"
            );
        }
        // A symlink pointing at a real file is rejected.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&names[0], exchange.root().join("link.txt"))
                .expect("create symlink");
            assert!(exchange.read_input("link.txt", 1024).is_err());
        }
        // Oversized inputs are rejected without reading.
        assert!(exchange.read_input(&names[0], 2).is_err());
    }

    #[tokio::test]
    async fn nonregular_inputs_are_rejected_promptly() {
        let exchange = private_exchange();
        // A directory named as an input is a nonregular source.
        std::fs::create_dir(exchange.root().join("subdir")).expect("mkdir");
        let outcome = exchange.read_input("subdir", 1024);
        assert!(
            matches!(outcome, Err(Error::ExchangeNotRegular { .. })),
            "directory input must be rejected as nonregular: {outcome:?}"
        );
        // A FIFO with no writer must be rejected promptly, not block the
        // read-only open: the open is nonblocking.
        #[cfg(unix)]
        {
            use std::time::Duration;
            nix_like_mkfifo(&exchange.root().join("pipe"), 0o600).expect("mkfifo");
            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::task::spawn_blocking({
                    let root = exchange.root().to_path_buf();
                    move || {
                        // A fresh handle on the same root: open_regular is
                        // what must not block.
                        let exchange = Exchange::open_operator(&root).expect("reopen");
                        exchange.read_input("pipe", 1024)
                    }
                }),
            )
            .await
            .expect("must not hang on a FIFO")
            .expect("task");
            assert!(
                matches!(outcome, Err(Error::ExchangeNotRegular { .. })),
                "FIFO input must be rejected as nonregular: {outcome:?}"
            );
        }
    }

    #[test]
    fn bounded_read_enforces_the_cap_independently_of_metadata() {
        // The read primitive itself caps what it reads even when the file
        // grows after being opened.
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("growing.txt");
        std::fs::write(&path, b"0123456789").expect("seed");
        let file = std::fs::File::open(&path).expect("open");
        {
            let mut append = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .expect("append handle");
            use std::io::Write as _;
            append.write_all(b"0123456789").expect("grow");
            append.flush().expect("flush");
        }
        let outcome = read_bounded(file, "growing.txt", 5);
        assert!(
            matches!(outcome, Err(Error::BodyTooLarge { .. })),
            "{outcome:?}"
        );
    }

    /// Minimal FIFO creation without a libc dependency in tests.
    #[cfg(unix)]
    fn nix_like_mkfifo(path: &std::path::Path, mode: u32) -> std::io::Result<()> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;
        let c_path = CString::new(path.as_os_str().as_bytes()).expect("path");
        let rc = unsafe { libc_mkfifo(c_path.as_ptr(), mode) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    #[cfg(unix)]
    unsafe extern "C" {
        #[link_name = "mkfifo"]
        fn libc_mkfifo(path: *const std::ffi::c_char, mode: u32) -> i32;
    }

    #[cfg(windows)]
    #[test]
    fn windows_rejects_junction_as_exchange_root() {
        let temp = tempfile::tempdir().expect("tempdir");
        let outside = temp.path().join("outside");
        let junction = temp.path().join("exchange-junction");
        std::fs::create_dir(&outside).expect("create outside directory");
        let target = outside.display().to_string();
        let link = junction.display().to_string();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J", &link, &target])
            .status()
            .expect("run mklink junction command");
        assert!(status.success(), "mklink /J must create the root junction");

        let result = Exchange::open(Some(&junction));
        assert!(
            matches!(result, Err(Error::ExchangeInit { ref reason }) if reason.contains("reparse point")),
            "junction root must be rejected: {result:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_rejects_child_junction_read_and_publication() {
        let temp = tempfile::tempdir().expect("tempdir");
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).expect("create outside directory");
        std::fs::write(outside.join("secret.txt"), b"outside data").expect("seed outside file");
        let exchange_root = temp.path().join("exchange");
        std::fs::create_dir(&exchange_root).expect("create exchange root");
        let exchange = Exchange::open(Some(&exchange_root)).expect("open exchange root");
        let child_junction = exchange.root().join("child-junction-.txt");
        let target = outside.display().to_string();
        let link = child_junction.display().to_string();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J", &link, &target])
            .status()
            .expect("run mklink junction command");
        assert!(status.success(), "mklink /J must create the child junction");

        let read = exchange.read_input("child-junction-.txt", 1024);
        assert!(
            matches!(read, Err(Error::ExchangeNotRegular { .. })),
            "reading a child junction must fail closed: {read:?}"
        );
        let publish =
            exchange
                .publish_with_namer("child-junction", ".txt", b"replacement", &|| String::new());
        assert!(
            publish.is_err(),
            "publishing over a junction must fail closed"
        );
        assert_eq!(
            std::fs::read(outside.join("secret.txt")).expect("outside file remains intact"),
            b"outside data"
        );
    }

    #[test]
    fn operator_directory_persists_and_requires_existence() {
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = temp.path().join("exchange");
        std::fs::create_dir(&dir).expect("create operator dir");
        let exchange = Exchange::open_operator(&dir).expect("open operator dir");
        assert!(exchange.persists());
        let file = exchange
            .publish_bytes("keep.bin", b"data")
            .expect("publish");
        drop(exchange);
        assert!(
            file.absolute_path.is_file(),
            "operator-selected files persist"
        );
        // A missing directory is rejected at startup.
        assert!(Exchange::open_operator(&temp.path().join("missing")).is_err());
    }

    #[test]
    fn split_extension_handles_names_without_dots() {
        assert_eq!(split_extension("name"), ("name".to_owned(), String::new()));
        assert_eq!(
            split_extension("name.tar.gz"),
            ("name.tar".to_owned(), ".gz".to_owned())
        );
        assert_eq!(
            split_extension(".hidden"),
            (".hidden".to_owned(), String::new())
        );
    }
}
