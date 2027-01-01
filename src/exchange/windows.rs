//! Native Windows confinement for the attachment exchange directory.
//!
//! Platform trust boundary (Windows): the guarantees match the Unix
//! openat/linkat design. The validated root is opened once at startup and
//! its handle is held for the process lifetime; every child open is issued
//! through `NtCreateFile` with `RootDirectory` set to that handle, so the
//! directory identity can never be re-resolved from a path after startup.
//! Child opens use single validated component names only (the portable
//! layer validates first; this module re-asserts the single-component
//! property, including refusing `:` so NTFS alternate data streams are
//! impossible through this API), open reparse points themselves instead of
//! following them and then reject them by handle, and require regular disk
//! files (`GetFileType` and attribute checks, no directories).
//!
//! Publication renames the held staging handle to a final NT absolute path
//! with `FILE_RENAME_POSIX_SEMANTICS` and no `FILE_RENAME_REPLACE_IF_EXISTS`
//! bit: the rename is atomic, never replaces an existing final name, and
//! the published file is exactly the staged inode. The source is handle-based;
//! the destination is not handle-relative. Before renaming, the
//! staged file must still own a name (link count at least one), so a
//! POSIX-style unlink of the staging name by another root writer — which
//! leaves the held handle referring to a deleted inode — makes
//! publication fail closed instead of publishing replacement content, the
//! same guarantee the Linux descriptor-linking path gets from the kernel
//! refusing to link a deleted inode. Failure cleanup deletes the staged
//! file by handle (delete-on-close disposition), never by a
//! possibly-swapped name.
//!
//! Share modes: the root and read handles share read (and write for
//! reads) so ordinary enumeration and concurrently-held inputs keep
//! working while the handles are held, matching the Unix threat model
//! where a root writer can always touch names; staging handles additionally
//! share delete so name mutation stays possible and observable —
//! publication must survive it, not prevent it. Confinement never relies on
//! share modes; it relies on handle-relative opens plus reparse and
//! file-type rejection. NT object-manager names are case-insensitive by
//! default; no `OBJ_CASE_INSENSITIVITY` is requested because the
//! validated-name layer remains the naming authority, and case confusion
//! inside the root cannot escape the root.

use std::ffi::c_void;
use std::fs::File;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle, IntoRawHandle as _, OwnedHandle};
use std::path::Path;

use super::{LinkError, StageError};
use crate::error::Error;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_RENAME_POSIX_SEMANTICS, FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_DISPOSITION,
    NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_INVALID_PARAMETER, GENERIC_READ, GENERIC_WRITE,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, STATUS_FILE_IS_A_DIRECTORY,
    STATUS_OBJECT_NAME_COLLISION, UNICODE_STRING, WIN32_ERROR,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TYPE_DISK, FileDispositionInfo, FileRenameInfo, FileRenameInfoEx,
    GetFileInformationByHandle, GetFileType, OPEN_EXISTING, SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

/// NT_SUCCESS: NTSTATUS values are signed and every success code is
/// nonnegative.
fn nt_success(status: NTSTATUS) -> bool {
    status >= 0
}

/// Classify an NtCreateFile failure. Only the mapped codes become retry or
/// nonregular outcomes; everything else stays a generic failure so unknown
/// statuses fail closed.
fn map_open_status(status: NTSTATUS) -> OpenError {
    match status {
        STATUS_OBJECT_NAME_COLLISION => OpenError::Collision,
        STATUS_FILE_IS_A_DIRECTORY => OpenError::NotRegular,
        other => OpenError::Failed(format!("NTSTATUS {other:#010X}")),
    }
}

/// Map a failed rename's Win32 error code. Both "exists" codes map to the
/// collision retry path; everything else is a generic publication failure.
fn map_rename_error(code: WIN32_ERROR, final_name: &str) -> LinkError {
    match code {
        ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS => LinkError::Exists,
        other => LinkError::Other(format!(
            "failed to publish the file: {final_name:?}: {}",
            std::io::Error::from_raw_os_error(other as i32)
        )),
    }
}

/// Report why a name is not a single safe NTFS component. Separators would
/// address outside the held root (or into subpaths), `:` would address an
/// alternate data stream, and a NUL cannot appear in an object name.
fn single_component_violation(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        Some("the name is empty")
    } else if name.contains(['/', '\\']) {
        Some("the name contains a path separator")
    } else if name.contains(':') {
        Some("the name contains a stream separator (alternate data streams are rejected)")
    } else if name.contains('\0') {
        Some("the name contains a NUL")
    } else {
        None
    }
}

/// The full size of a file from its high and low 32-bit halves.
fn file_size(info: &BY_HANDLE_FILE_INFORMATION) -> u64 {
    (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow)
}

/// Encode a component name as UTF-16 without a terminator; the
/// UNICODE_STRING length carries the extent.
fn wide_name(name: &str) -> Vec<u16> {
    name.encode_utf16().collect()
}

/// Encode a filesystem path as a NUL-terminated UTF-16 buffer for
/// wide-character APIs.
fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt as _;
    path.as_os_str().encode_wide().chain([0]).collect()
}

/// The last Win32 error as an io::Error; must be captured immediately
/// after the failing call.
fn win32_error() -> std::io::Error {
    // SAFETY: GetLastError is a thread-local query with no preconditions.
    let code = unsafe { GetLastError() };
    std::io::Error::from_raw_os_error(code as i32)
}

/// A rooted NtCreateFile open failure: collision (retry path), nonregular
/// (directory or other non-file target), or another failure with its
/// formatted cause.
enum OpenError {
    Collision,
    NotRegular,
    Failed(String),
}

/// Query a handle's metadata; the caller owns the handle.
fn file_info(handle: HANDLE) -> Result<BY_HANDLE_FILE_INFORMATION, String> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: handle is a live handle owned by the caller and info is a
    // plain out-parameter of the documented size.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(win32_error().to_string());
    }
    Ok(info)
}

/// Verify by handle that the opened object is a regular disk file: not a
/// reparse point (it was opened, not followed, via
/// FILE_OPEN_REPARSE_POINT) and not a directory.
fn verify_regular(handle: HANDLE, what: &str) -> Result<(), String> {
    // SAFETY: GetFileType only reads the handle and returns a type code.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(format!("the {what} is not a regular disk file"));
    }
    let info = file_info(handle)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!("the {what} is a reparse point"));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(format!("the {what} is a directory"));
    }
    Ok(())
}

/// Transfer a live handle into a std File, which closes it on drop.
fn owned_handle_into_file(handle: OwnedHandle) -> File {
    // SAFETY: the handle is owned by this function and was produced by a
    // successful open; ownership moves into the File.
    unsafe { File::from_raw_handle(handle.into_raw_handle()) }
}

/// Open the validated exchange root directory as a held handle. A
/// reparse-point root (junction, directory symlink) is rejected outright:
/// the root must be a real directory so later handle-relative child opens
/// cannot be redirected.
pub(super) fn open_root(root: &Path) -> Result<OwnedHandle, Error> {
    // A verbatim \\?\ prefix supports long paths (the operator directory may
    // exceed MAX_PATH) and disables normalization; the final component is
    // still opened without following reparse points via the flag below, so a
    // junction root is caught by the attribute check.
    let wide = {
        let rendered = root.display().to_string().replace('/', "\\");
        let verbatim = if let Some(rest) = rendered.strip_prefix(r"\\?\UNC\") {
            format!(r"\\?\UNC\{rest}")
        } else if let Some(rest) = rendered.strip_prefix(r"\\?\") {
            format!(r"\\?\{rest}")
        } else if rendered.starts_with('\\') {
            // Drive-relative or device form; open as given.
            rendered
        } else if root.is_absolute() {
            format!(r"\\?\{rendered}")
        } else {
            rendered
        };
        verbatim
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>()
    };
    // SAFETY: CreateFileW reads the NUL-terminated UTF-16 buffer for the
    // call duration only. The returned handle is either
    // INVALID_HANDLE_VALUE (checked immediately, before any other call
    // can clobber the error) or adopted into an OwnedHandle below so every
    // later failure path closes it on drop.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            // Read AND write: handle-relative child creation (FILE_ADD_FILE
            // via GENERIC_WRITE) and later renames under this root require
            // the directory handle itself to hold write access; a read-only
            // root handle makes every staging creation fail with
            // ERROR_ACCESS_DENIED. Delete access is not requested.
            GENERIC_READ | GENERIC_WRITE,
            // Shared read/write keeps enumeration and entry creation by
            // others working while the handle is held (Unix parity: a root
            // writer can always touch names); delete stays unshared so the
            // root cannot be torn down beneath the held handle. Confinement
            // does not rely on this — child opens are handle-relative.
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(Error::ExchangeInit {
            reason: format!("failed to open the exchange directory: {}", win32_error()),
        });
    }
    // SAFETY: the handle came from CreateFileW above and is now owned.
    let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
    let info = file_info(owned.as_raw_handle()).map_err(|reason| Error::ExchangeInit {
        reason: format!("failed to inspect the exchange directory: {reason}"),
    })?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Error::ExchangeInit {
            reason: "the exchange directory is a reparse point (for example a \
                     junction or directory symlink); a real directory is required"
                .to_owned(),
        });
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(Error::ExchangeInit {
            reason: "the exchange root is not a directory".to_owned(),
        });
    }
    Ok(owned)
}

/// Open a child of the held root by handle-relative name.
///
/// The name must be a single component (no separators, no `:`); the open
/// uses FILE_OPEN_REPARSE_POINT so a reparse point at the name is opened
/// itself, never followed, and FILE_NON_DIRECTORY_FILE so directories fail
/// the open. Synchronous non-alert I/O makes the handle usable by std's
/// File read/write calls.
fn nt_open_rooted(
    root: &OwnedHandle,
    name: &str,
    desired_access: FILE_ACCESS_RIGHTS,
    share_access: FILE_SHARE_MODE,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
) -> Result<OwnedHandle, OpenError> {
    if let Some(violation) = single_component_violation(name) {
        return Err(OpenError::Failed(format!(
            "rejected {name:?} at the Windows boundary: {violation}"
        )));
    }
    let mut wide = wide_name(name);
    let mut handle: HANDLE = std::ptr::null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    let object_name = UNICODE_STRING {
        Length: (wide.len() * 2) as u16,
        MaximumLength: (wide.len() * 2) as u16,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        // Child opens are resolved relative to the held root handle, so
        // the root identity is never re-resolved from a path.
        RootDirectory: root.as_raw_handle(),
        ObjectName: &object_name,
        // NT object names are case-insensitive by default; no
        // OBJ_CASE_INSENSITIVITY is requested because the validated-name
        // layer is the naming authority.
        Attributes: 0,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    // SAFETY: every pointer references a live local of this function and
    // the UTF-16 buffer outlives the call; the root handle is borrowed for
    // the call duration only. On failure NtCreateFile leaves the out-handle
    // null; on success it is adopted into an OwnedHandle before returning.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            desired_access,
            &attributes,
            &mut status_block,
            std::ptr::null(),
            0,
            share_access,
            disposition,
            FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    if !nt_success(status) {
        return Err(map_open_status(status));
    }
    if handle.is_null() {
        return Err(OpenError::Failed(format!(
            "NtCreateFile succeeded without returning a handle for {name:?}"
        )));
    }
    // SAFETY: the handle was produced by a successful NtCreateFile and is
    // owned by nothing else.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Create the staging entry with exclusive semantics: FILE_CREATE fails
/// with a collision when the name already exists.
///
/// The staging handle carries write plus delete access — write for the
/// staged content and flush, delete for the handle-relative rename at
/// publication and the by-handle failure cleanup. Sharing allows read and
/// delete (a root writer may inspect or unlink the staging name, matching
/// the Unix threat model) but never a concurrent writer.
pub(super) fn create_stage(root: &OwnedHandle, name: &str) -> Result<File, StageError> {
    let handle = nt_open_rooted(
        root,
        name,
        // FILE_READ_ATTRIBUTES is required for the post-open regular-file
        // verification (GetFileInformationByHandle); FILE_GENERIC_WRITE does
        // not include it.
        FILE_GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        FILE_CREATE,
    )
    .map_err(|e| match e {
        OpenError::Collision => StageError::Exists,
        OpenError::NotRegular => StageError::Other(format!(
            "failed to create the staging file: {name:?} does not address a plain file"
        )),
        OpenError::Failed(reason) => {
            StageError::Other(format!("failed to create the staging file: {reason}"))
        }
    })?;
    verify_regular(handle.as_raw_handle(), "staging file").map_err(|reason| {
        StageError::Other(format!("failed to create the staging file: {reason}"))
    })?;
    Ok(owned_handle_into_file(handle))
}

/// Publish the staged file by renaming its held handle to the final name.
///
/// The rename uses FileRenameInfoEx with FILE_RENAME_POSIX_SEMANTICS and
/// without FILE_RENAME_REPLACE_IF_EXISTS, so it is atomic, fails when the
/// final name exists (mapped to the retry path), and never replaces an
/// existing file. Publication first verifies by handle that the staged
/// file still owns a name: a POSIX-style unlink of the staging name by
/// another root writer leaves the held handle referring to a deleted
/// inode, and publication fails closed instead of publishing planted
/// replacement content.
pub(super) fn link_stage(
    root_path: &std::path::Path,
    stage: &File,
    final_name: &str,
) -> Result<(), LinkError> {
    if let Some(violation) = single_component_violation(final_name) {
        return Err(LinkError::Other(format!(
            "failed to publish the file: rejected {final_name:?}: {violation}"
        )));
    }
    let info = file_info(stage.as_raw_handle())
        .map_err(|reason| LinkError::Other(format!("failed to publish the file: {reason}")))?;
    if info.nNumberOfLinks == 0 {
        return Err(LinkError::Other(
            "failed to publish the file: the staged file was unlinked while staged".to_owned(),
        ));
    }
    let wide = {
        // RootDirectory-relative rename through SetFileInformationByHandle is
        // rejected with ERROR_INVALID_PARAMETER on current Windows (both the
        // POSIX and legacy classes), so the destination is named by its full NT
        // absolute path. The staged source remains the held handle; no-replace
        // semantics make an existing target of any kind fail closed.
        // A canonicalized root may already carry the \\?\ (or \\?\UNC\)
        // verbatim prefix; strip it so the NT prefix lands exactly once.
        let raw = root_path
            .join(final_name)
            .display()
            .to_string()
            .replace('/', "\\");
        let unc = raw
            .strip_prefix(r"\\?\UNC\")
            .map(|rest| format!(r"\??\UNC\{rest}"));
        let local = raw.strip_prefix(r"\\?\").map(|rest| format!(r"\??\{rest}"));
        let full = unc.or(local).unwrap_or_else(|| format!(r"\??\{raw}"));
        full.encode_utf16().collect::<Vec<u16>>()
    };
    // FILE_RENAME_INFO is variable-length: the repr(C) header plus the
    // UTF-16 final path after the trailing [u16; 1] placeholder. Allocate
    // u64 storage so the allocation meets the struct's alignment requirement.
    let byte_len = size_of::<FILE_RENAME_INFO>() + wide.len() * size_of::<u16>();
    let word_count = byte_len.div_ceil(size_of::<u64>());
    let mut buffer = vec![0u64; word_count];
    // SAFETY: Vec<u64> guarantees alignment at least as strict as FILE_RENAME_INFO;
    // zero-initialization covers the header, and byte_len plus the trailing
    // [u16; 1] layout bounds all writes. The allocation remains live through
    // both FFI calls, and all fields are written through this aligned pointer.
    let fill = |buffer: &mut [u64], flags: u32, replace: u8| unsafe {
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // ReplaceIfExists shares the union's low byte with Flags: write it
        // first so the flag value lands last.
        (*info).Anonymous.ReplaceIfExists = replace;
        (*info).Anonymous.Flags = flags;
        (*info).RootDirectory = std::ptr::null_mut();
        (*info).FileNameLength = (wide.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(wide.as_ptr(), (*info).FileName.as_mut_ptr(), wide.len());
    };
    // Preferred: FileRenameInfoEx with POSIX semantics and no REPLACE bit —
    // atomic, fails if the target exists. Some Windows versions reject the
    // POSIX-relative combination with ERROR_INVALID_PARAMETER; fall back to
    // the plan's literal mechanism, FileRenameInfo with ReplaceIfExists
    // false, which is also no-replace and fails closed on an existing
    // target. Both map an existing target to the collision retry path.
    fill(&mut buffer, FILE_RENAME_POSIX_SEMANTICS, 0);
    // SAFETY: the rename-information buffer size matches the call, and the
    // handle is the caller's live staged file opened with DELETE access.
    let renamed = unsafe {
        SetFileInformationByHandle(
            stage.as_raw_handle(),
            FileRenameInfoEx,
            buffer.as_ptr().cast::<c_void>(),
            byte_len as u32,
        )
    };
    let renamed = if renamed == 0 && unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
        fill(&mut buffer, 0, 0);
        // SAFETY: as above; the buffer is refilled for the legacy class.
        unsafe {
            SetFileInformationByHandle(
                stage.as_raw_handle(),
                FileRenameInfo,
                buffer.as_ptr().cast::<c_void>(),
                byte_len as u32,
            )
        }
    } else {
        renamed
    };
    if renamed == 0 {
        // SAFETY: GetLastError is captured immediately after the failed
        // call, before anything else can reset the thread's error.
        let code = unsafe { GetLastError() };
        return Err(map_rename_error(code, final_name));
    }
    Ok(())
}

/// Delete the staged file by handle (delete-on-close disposition).
///
/// The staged handle carries DELETE access, so the disposition targets the
/// exact inode the handle refers to; a swapped staging name is never
/// unlinked by path. Failure is ignored deliberately: this runs on the
/// cleanup path after the real error was already chosen, mirroring the
/// best-effort Unix stage unlink.
pub(super) fn dispose_stage(stage: &File) {
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: info is a plain struct of the documented size, and the
    // handle is the caller's live staged file.
    let _ = unsafe {
        SetFileInformationByHandle(
            stage.as_raw_handle(),
            FileDispositionInfo,
            std::ptr::from_ref(&info).cast::<c_void>(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
}

/// Open an input file for reading by handle-relative name, enforcing the
/// size bound from handle metadata before any read. Read handles share
/// read/write so concurrently-held inputs (an editor preview, for example)
/// do not cause spurious failures; the read itself is the delivery of the
/// content, so confidentiality is unaffected.
pub(super) fn open_regular(
    root: &OwnedHandle,
    name: &str,
    max_bytes: usize,
) -> Result<File, Error> {
    let handle = nt_open_rooted(
        root,
        name,
        FILE_GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN,
    )
    .map_err(|e| match e {
        OpenError::NotRegular => Error::ExchangeNotRegular {
            name: crate::error::sanitize_text(name, 80),
        },
        // FILE_OPEN cannot collide; keep that case a read failure anyway
        // rather than assume it away.
        OpenError::Collision => Error::ExchangeRead {
            reason: format!("failed to open {name:?}: the name already exists"),
        },
        OpenError::Failed(reason) => Error::ExchangeRead {
            reason: format!("failed to open {name:?}: {reason}"),
        },
    })?;
    // A reparse point at the name was opened itself, not followed; reject
    // it by handle together with the other non-file types.
    verify_regular(handle.as_raw_handle(), "input file").map_err(|_| {
        Error::ExchangeNotRegular {
            name: crate::error::sanitize_text(name, 80),
        }
    })?;
    let info = file_info(handle.as_raw_handle()).map_err(|reason| Error::ExchangeRead {
        reason: format!("failed to inspect {name:?}: {reason}"),
    })?;
    if file_size(&info) > max_bytes as u64 {
        return Err(Error::BodyTooLarge {
            kind: crate::error::BodyKind::Binary,
            limit_bytes: max_bytes,
        });
    }
    Ok(owned_handle_into_file(handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{STATUS_ACCESS_DENIED, STATUS_OBJECT_NAME_NOT_FOUND};

    #[test]
    fn rename_buffer_word_alignment_covers_the_ffi_struct() {
        assert!(
            std::mem::align_of::<u64>() >= std::mem::align_of::<FILE_RENAME_INFO>(),
            "u64 backing storage must align FILE_RENAME_INFO"
        );
    }

    #[test]
    fn nt_success_accepts_only_nonnegative_statuses() {
        assert!(nt_success(0));
        assert!(nt_success(1));
        assert!(!nt_success(STATUS_OBJECT_NAME_COLLISION));
        assert!(!nt_success(STATUS_ACCESS_DENIED));
    }

    #[test]
    fn open_status_mapping_keeps_unknown_statuses_generic() {
        assert!(matches!(
            map_open_status(STATUS_OBJECT_NAME_COLLISION),
            OpenError::Collision
        ));
        assert!(matches!(
            map_open_status(STATUS_FILE_IS_A_DIRECTORY),
            OpenError::NotRegular
        ));
        // Unknown failures must never be classified as collisions or
        // nonregular content: they fail closed as generic errors.
        assert!(matches!(
            map_open_status(STATUS_OBJECT_NAME_NOT_FOUND),
            OpenError::Failed(_)
        ));
        assert!(matches!(
            map_open_status(STATUS_ACCESS_DENIED),
            OpenError::Failed(_)
        ));
    }

    #[test]
    fn rename_error_mapping_treats_both_exist_codes_as_collision() {
        assert!(matches!(
            map_rename_error(ERROR_ALREADY_EXISTS, "x.txt"),
            LinkError::Exists
        ));
        assert!(matches!(
            map_rename_error(ERROR_FILE_EXISTS, "x.txt"),
            LinkError::Exists
        ));
        assert!(matches!(
            map_rename_error(5, "x.txt"), // ERROR_ACCESS_DENIED
            LinkError::Other(_)
        ));
    }

    #[test]
    fn component_rejection_blocks_separators_colon_and_nul() {
        assert!(single_component_violation("").is_some());
        assert!(single_component_violation("a/b").is_some());
        assert!(single_component_violation("a\\b").is_some());
        assert!(single_component_violation("stream:ads").is_some());
        assert!(single_component_violation("a\0b").is_some());
        assert!(single_component_violation(".stage.9f2a1b3ctmp").is_none());
        assert!(single_component_violation("naïve.txt").is_none());
    }

    #[test]
    fn file_size_combines_high_and_low_words() {
        let info = BY_HANDLE_FILE_INFORMATION {
            nFileSizeHigh: 2,
            nFileSizeLow: 7,
            ..Default::default()
        };
        assert_eq!(file_size(&info), (2u64 << 32) | 7);
    }

    #[test]
    fn wide_name_is_exact_utf16_without_a_terminator() {
        let wide = wide_name("naïve.bin");
        assert_eq!(String::from_utf16(&wide).unwrap(), "naïve.bin");
        assert!(!wide.contains(&0));
    }
}
