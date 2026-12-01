//! Bloch-SIS Protocol — Shared utility functions.
//!
//! Small helpers that don't fit cleanly into any subsystem module.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Default encrypted wallet input budget (64 MiB), before JSON parsing or KDF work.
pub const DEFAULT_WALLET_FILE_LIMIT: usize = 64 * 1024 * 1024;
/// Maximum explicit recovery budget. This bounds file bytes, not total process memory.
pub const MAX_WALLET_FILE_LIMIT: usize = 512 * 1024 * 1024;

pub(crate) fn read_wallet_file(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    validate_wallet_file_limit(max_bytes)?;
    read_wallet_bytes(fs::File::open(path)?, max_bytes)
}

fn validate_wallet_file_limit(max_bytes: usize) -> io::Result<()> {
    if max_bytes == 0 || max_bytes > MAX_WALLET_FILE_LIMIT {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "wallet file limit must be between 1 byte and 512 MiB"));
    }
    Ok(())
}

fn read_wallet_bytes(reader: impl io::Read, max_bytes: usize) -> io::Result<Vec<u8>> {
    use io::Read;
    validate_wallet_file_limit(max_bytes)?;
    // Read at most one extra byte: metadata alone is not a bound when files grow.
    let mut bytes = Vec::new();
    reader.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "wallet file exceeds configured byte limit"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod wallet_input_budget_tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn bounded_reader_checks_actual_bytes_and_leaves_remainder_unread() {
        assert_eq!(read_wallet_bytes(&b"abcd"[..], 4).unwrap(), b"abcd");
        let mut stream = &b"abcdefgh"[..];
        assert_eq!(read_wallet_bytes(&mut stream, 4).unwrap_err().kind(), io::ErrorKind::InvalidData);
        let mut rest = String::new();
        stream.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "fgh");
        assert!(read_wallet_bytes(&b""[..], 0).is_err());
        assert!(read_wallet_bytes(&b""[..], usize::MAX).is_err());
    }
}

/// Atomically write `contents` to `path`.
///
/// Sprint T.5 — Audit L-4 fix.
///
/// `std::fs::write()` is NOT atomic — it opens the file, writes some bytes,
/// closes. A crash/power loss midway leaves a truncated or partial file on
/// disk. For wallet keystores this is catastrophic: the old working file
/// gets mangled and the user loses access to their keys with no way back.
///
/// This helper implements the canonical safe-write dance:
///   1. Write the full contents to a sibling temp file (`path.tmp.NNNN`).
///   2. fsync the temp file so bytes reach disk.
///   3. Atomically rename temp → target. On POSIX, rename(2) is atomic for
///      paths on the same filesystem, so either the old file or the new file
///      is observable, never a partial blend.
///   4. Best-effort fsync the parent directory so the rename itself is
///      durable (otherwise a crash right after rename might lose the new
///      name even though the temp bytes are safe).
///
/// # Portability
///
/// - On Unix, rename(2) is guaranteed atomic within one filesystem.
/// - On Windows, `std::fs::rename` maps to `MoveFileExW` with
///   `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` since Rust 1.74,
///   which provides the equivalent guarantee.
/// - If `path` is on a different filesystem from the directory's temp file,
///   the rename may fall back to copy+unlink, which is NOT atomic. In
///   practice wallet paths are single-filesystem, so this edge case does
///   not arise.
///
/// # Errors
///
/// Returns any I/O error from the sequence. On failure, the temp file may
/// remain on disk; callers typically do not need to clean up since a second
/// save attempt overwrites it.
///
/// # Example
///
/// ```ignore
/// use bloch::util::atomic_write;
/// atomic_write(Path::new("/path/to/wallet.json"), b"...json bytes...")?;
/// ```
pub fn atomic_write(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = write_synced_temp_sibling(path, contents)?;

    // Atomic rename into place.
    if let Err(e) = fs::rename(&tmp_path, path) {
        // Best-effort cleanup of orphan temp file on failure.
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    sync_parent_directory(parent);
    Ok(())
}

/// Steps 1 and 2 of [`atomic_write`]: the full contents in a sibling temp
/// file of `path`, owner-only, fsynced. Returns the temp file's path.
fn write_synced_temp_sibling(path: &Path, contents: &[u8]) -> io::Result<std::path::PathBuf> {
    // Temp filename: sibling of target. Using PID + time as uniqueness source
    // avoids collisions if multiple Bloch-SIS Protocol processes touch the same path.
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "path has no file name")
    })?;

    let pid = std::process::id();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let tmp_name = format!("{}.tmp.{}.{}", file_name.to_string_lossy(), pid, nonce);
    let tmp_path = parent.join(&tmp_name);

    // Write + fsync the temp file. A failure to CREATE it (a name collision
    // included) removes nothing: that file is not this call's.
    let mut f = owner_only_create_new(&tmp_path)?;
    // fsync the data before it is given its final name
    if let Err(e) = f.write_all(contents).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(tmp_path)
}

/// Open `path` for writing, failing if anything already has that name.
fn owner_only_create_new(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true)
        .create_new(true);  // explicit: fail if collision
    // SECURITY (audit M): every current caller writes wallet keystore
    // material through this helper. Create the file with owner-only
    // permissions (0600) BEFORE the first secret byte is written, so
    // there is never a window where the keystore is group/world-readable
    // under a permissive umask. rename(2) and link(2) preserve the temp
    // file's mode, so the final file ends up 0600 as well (including when
    // it replaces an older, more permissive keystore).
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Best-effort: fsync the parent directory so the new name itself is durable.
/// Some filesystems (ext4 with default options, APFS) order rename-with-
/// previous-fsync conservatively already, so failure here is not fatal.
fn sync_parent_directory(parent: &Path) {
    #[cfg(unix)]
    {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = parent;
}

/// Write `contents` to `path` only if NOTHING has that name yet.
///
/// [`atomic_write`] replaces its target on purpose (saving a wallet file
/// again must replace the older copy). A file that holds a newly generated
/// key is different: replacing another keystore with it destroys the other
/// key for good. This is the create-new counterpart for that case.
///
/// The refusal does not depend on a check made earlier: the complete, fsynced
/// temp file is given its final name with `link(2)`, which fails with
/// `AlreadyExists` if anything (a file, a directory, a symlink, dangling or
/// not) has the name at that instant. Two concurrent writers therefore cannot
/// both succeed, and the loser's target is untouched. As with
/// [`atomic_write`], the target is either absent or complete, never partial.
///
/// On a filesystem without hard links the name is taken with an exclusive
/// create instead (`O_EXCL`), which keeps the no-replace guarantee; only the
/// "never partial" property is lost there (a crash mid-write can leave a
/// truncated NEW file, never a damaged old one).
///
/// # Errors
///
/// `io::ErrorKind::AlreadyExists` when the name is taken; otherwise the I/O
/// error of the failing step. Nothing is left behind on failure.
pub fn atomic_write_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let taken = || io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("{} already exists and was left untouched", path.display()),
    );
    // Cheap early answer; the link below is what actually decides.
    if fs::symlink_metadata(path).is_ok() {
        return Err(taken());
    }
    let tmp_path = write_synced_temp_sibling(path, contents)?;
    let linked = fs::hard_link(&tmp_path, path);
    let _ = fs::remove_file(&tmp_path);
    match linked {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(taken()),
        Err(_) => {
            // No hard links here (FAT, some network mounts): take the name
            // exclusively and write through it.
            let mut f = owner_only_create_new(path).map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists { taken() } else { e }
            })?;
            if let Err(e) = f.write_all(contents).and_then(|()| f.sync_all()) {
                // This call created the file, so removing it destroys nothing.
                drop(f);
                let _ = fs::remove_file(path);
                return Err(e);
            }
        }
    }
    sync_parent_directory(parent);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn atomic_write_creates_new_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.txt");
        atomic_write(&path, b"hello world").unwrap();

        let read = fs::read(&path).unwrap();
        assert_eq!(read, b"hello world");
    }

    #[test]
    fn atomic_write_overwrites_existing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.txt");

        fs::write(&path, b"old contents").unwrap();
        atomic_write(&path, b"new contents").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new contents");
    }

    /// Audit REGRESSION: keystore files must be created owner-only (0600).
    /// Before the fix the temp file inherited the process umask (typically
    /// 0644), leaving the encrypted keystore world-readable.
    #[cfg(unix)]
    #[test]
    fn atomic_write_creates_owner_only_keystore_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wallet.json");
        atomic_write(&path, b"{\"cipher\":\"secret keystore bytes\"}").unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600,
            "keystore file must be 0600, got {:o}", mode & 0o777);
    }

    /// Overwriting an older, more permissive keystore must also end at 0600
    /// (rename replaces the target with the 0600 temp file).
    #[cfg(unix)]
    #[test]
    fn atomic_write_overwrite_tightens_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wallet.json");

        fs::write(&path, b"old keystore").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        atomic_write(&path, b"new keystore").unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600,
            "replaced keystore must be 0600, got {:o}", mode & 0o777);
    }

    #[test]
    fn atomic_write_leaves_no_temp_files_on_success() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wallet.json");
        atomic_write(&path, b"{}").unwrap();

        let entries: Vec<_> = fs::read_dir(dir.path()).unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .collect();

        // Only wallet.json should remain — no .tmp.* siblings.
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], "wallet.json");
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir).unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn atomic_write_new_creates_a_fresh_file_and_leaves_no_temp_files() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wallet.json");
        atomic_write_new(&path, b"first keystore").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first keystore");
        assert_eq!(names_in(dir.path()), ["wallet.json"]);
    }

    /// The property the keystore-creating commands rely on: an existing file
    /// is never replaced, and it is byte-for-byte what it was.
    #[test]
    fn atomic_write_new_refuses_an_existing_file_and_leaves_it_untouched() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wallet.json");
        fs::write(&path, b"the only copy of a key").unwrap();

        let refusal = atomic_write_new(&path, b"a different key").unwrap_err();
        assert_eq!(refusal.kind(), io::ErrorKind::AlreadyExists);
        assert!(refusal.to_string().contains("already exists"), "{refusal}");
        assert_eq!(fs::read(&path).unwrap(), b"the only copy of a key");
        assert_eq!(names_in(dir.path()), ["wallet.json"], "no temp file left behind");

        // A second refusal changes nothing either, and the replacing helper
        // still replaces: the two are deliberately different.
        assert!(atomic_write_new(&path, b"again").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"the only copy of a key");
        atomic_write(&path, b"replaced on purpose").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"replaced on purpose");
    }

    /// The name is what is protected, whatever holds it: a directory, or a
    /// symlink that points nowhere (which `Path::exists` reports as absent).
    #[cfg(unix)]
    #[test]
    fn atomic_write_new_refuses_a_directory_and_a_dangling_symlink() {
        let dir = TempDir::new().unwrap();
        let as_dir = dir.path().join("taken-by-a-directory");
        fs::create_dir(&as_dir).unwrap();
        assert_eq!(atomic_write_new(&as_dir, b"x").unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert!(as_dir.is_dir());

        let link = dir.path().join("dangling");
        let elsewhere = dir.path().join("not-created");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        assert!(!link.exists(), "the fixture is a dangling link");
        assert_eq!(atomic_write_new(&link, b"x").unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert!(!elsewhere.exists(), "nothing was written through the link");
        assert_eq!(names_in(dir.path()), ["dangling", "taken-by-a-directory"]);
    }

    /// The decision is made by the final link, not by the early look: with
    /// many writers racing for one fresh name exactly one wins, and the file
    /// holds that writer's complete contents.
    #[test]
    fn atomic_write_new_lets_exactly_one_of_many_concurrent_writers_win() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wallet.json");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8u8)
            .map(|i| {
                let (path, barrier) = (path.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    atomic_write_new(&path, &vec![b'a' + i; 4096]).map(|()| i)
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<u8> = results.iter().filter_map(|r| r.as_ref().ok().copied()).collect();
        assert_eq!(winners.len(), 1, "{results:?}");
        for refused in results.iter().filter_map(|r| r.as_ref().err()) {
            assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
        }
        assert_eq!(fs::read(&path).unwrap(), vec![b'a' + winners[0]; 4096]);
        assert_eq!(names_in(dir.path()), ["wallet.json"]);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_new_creates_owner_only_keystore_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wallet.json");
        atomic_write_new(&path, b"{\"cipher\":\"secret keystore bytes\"}").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "keystore file must be 0600, got {:o}", mode & 0o777);
    }
}
