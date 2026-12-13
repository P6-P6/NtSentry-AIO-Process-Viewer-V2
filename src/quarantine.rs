//! Quarantine: move an executable out of the way, restorably.
//!
//! The file is copied into `quarantine\<id>\payload.bin`, masked with a repeating
//! key so it cannot be run or re-scanned by accident (this is obfuscation, not
//! encryption), next to a `manifest.json` with its original path and SHA-256.
//! The copy is verified before the original is deleted. Restoring writes the file
//! back only if nothing exists at the original path, and checks the hash.

use crate::storage::{DataDir, write_new};
use crate::winutil::{now_unix, sha256_hex};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_SHARE_READ, FileDispositionInfo, SetFileInformationByHandle,
};

const MASK: &[u8] = b"ntsentry-quarantine";
const MANIFEST: &str = "manifest.json";
const PAYLOAD: &str = "payload.bin";
const RESTORED_SUFFIX: &str = ".restored";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub size: u64,
    pub quarantined_unix: u64,
    /// Process that was running the file, e.g. `pid 1234 tool.exe`.
    pub process: String,
    pub signature: String,
    #[serde(default)]
    pub protected: bool,
    #[serde(default)]
    pub service_before: Option<crate::system::ServiceInfo>,
    #[serde(default)]
    pub original_security: Option<String>,
    #[serde(default)]
    pub original_attributes: u32,
    #[serde(default)]
    pub original_created: u64,
    #[serde(default)]
    pub original_modified: u64,
    #[serde(default)]
    pub zone_identifier: Option<Vec<u8>>,
    #[serde(default)]
    pub original_removed: bool,
}

pub fn quarantine_dir(data: &DataDir) -> PathBuf {
    data.root.join("quarantine")
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

/// Restrict restore destinations to ordinary absolute local paths. Device paths,
/// relative paths, alternate streams and parent traversal are never accepted.
fn validate_destination(path: &str) -> Result<(), String> {
    let target = Path::new(path);
    if !target.is_absolute()
        || !matches!(target.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        || target.components().any(|c| matches!(c, Component::ParentDir))
        || target.components().any(|c| matches!(c, Component::Normal(n) if n.to_string_lossy().contains([':', '\0'])))
    {
        return Err("Quarantine requires an absolute local file path without traversal or alternate streams".into());
    }
    Ok(())
}

/// Refuse existing junctions and symbolic links. These checks reduce accidental
/// redirection; user-writable metadata is still not a privilege boundary.
fn refuse_reparse_paths(path: &Path) -> Result<(), String> {
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                return Err(format!("{} is a reparse point; quarantine refuses redirected paths", ancestor.display()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Cannot check {}: {e}", ancestor.display())),
        }
    }
    Ok(())
}

/// Keep the exact file open without sharing write/delete access while reading.
fn locked_file(path: &Path, delete_access: bool) -> Result<fs::File, String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .access_mode(FILE_GENERIC_READ | if delete_access { DELETE } else { 0 })
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| format!("Cannot lock {} against changes: {e}", path.display()))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!("{} is not an ordinary file", path.display()));
    }
    Ok(file)
}

fn mask(bytes: &mut [u8]) {
    for (i, b) in bytes.iter_mut().enumerate() {
        *b ^= MASK[i % MASK.len()];
    }
}

/// Files that must never be quarantined: Windows' own files and this program.
pub fn refusal(path: &str, windows_dir: &str) -> Option<String> {
    let lower = path.to_lowercase();
    let windows = format!("{}\\", windows_dir.trim_end_matches('\\').to_lowercase());
    if lower.starts_with(&windows) {
        return Some(format!("{path} is under the Windows folder; quarantining Windows files can break the system"));
    }
    own_file_refusal(path)
}

/// Refuses this program's own file.
pub fn own_file_refusal(path: &str) -> Option<String> {
    let own = std::env::current_exe().ok().map(|p| p.to_string_lossy().to_lowercase());
    (own.as_deref() == Some(path.to_lowercase().as_str())).then(|| "The dashboard does not quarantine itself".to_string())
}

/// Copies `path` into quarantine, verifies the copy, then deletes the original.
/// If the original cannot be deleted, the copy is kept and an error says so.
pub fn quarantine_file(data: &DataDir, path: &str, process: &str, signature: &str) -> Result<QuarantineEntry, String> {
    validate_destination(path)?;
    let windows = crate::winutil::windows_directory().unwrap_or_else(|| "C:\\Windows".into());
    if let Some(reason) = refusal(path, &windows) {
        return Err(reason);
    }
    move_into_quarantine(data, path, process, signature, None, None)
}

/// For a stopped service or driver. Third-party drivers normally live under the
/// Windows folder, so the caller refuses Microsoft's own files by signature instead.
pub fn quarantine_service_file(data: &DataDir, path: &str, owner: &str, signature: &str) -> Result<QuarantineEntry, String> {
    if let Some(reason) = own_file_refusal(path) {
        return Err(reason);
    }
    move_into_quarantine(data, path, owner, signature, None, None)
}

pub(crate) fn quarantine_protected_file(data: &DataDir, path: &str, owner: &str, signature: &str,
    service: Option<crate::system::ServiceInfo>, expected_sha256: &str) -> Result<QuarantineEntry, String> {
    if !crate::system::is_elevated() { return Err("Protected quarantine requires the elevated helper".into()); }
    move_into_quarantine(data, path, owner, signature, service, Some(expected_sha256))
}

fn move_into_quarantine(data: &DataDir, path: &str, process: &str, signature: &str,
    service_before: Option<crate::system::ServiceInfo>, expected_sha256: Option<&str>) -> Result<QuarantineEntry, String> {
    validate_destination(path)?;
    let _source_parent = crate::securefs::PinnedPath::parent(Path::new(path))?;
    refuse_reparse_paths(Path::new(path))?;
    let mut original = locked_file(Path::new(path), true)?;
    let metadata = original.metadata().map_err(|e| e.to_string())?;
    let original_security = if expected_sha256.is_some() { Some(crate::securefs::security_sddl(&original)?) } else { None };
    let zone_identifier = if expected_sha256.is_some() {
        match fs::File::open(format!("{path}:Zone.Identifier")) {
            Ok(file) => { let mut bytes = Vec::new(); file.take(8193).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
                if bytes.len() > 8192 { return Err("Provenance stream exceeds the safe preservation limit; original left untouched".into()); }
                Some(bytes) }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(format!("Cannot preserve original provenance stream: {error}")),
        }
    } else { None };
    let mut bytes = Vec::new();
    original.read_to_end(&mut bytes).map_err(|e| format!("Cannot read {path}: {e}"))?;
    let sha256 = sha256_hex(&bytes);
    if expected_sha256.is_some_and(|expected| expected != sha256) { return Err("The source bytes changed after approval; original left untouched".into()); }
    let root = quarantine_dir(data);
    refuse_reparse_paths(&root)?;
    fs::create_dir_all(&root).map_err(|e| format!("Cannot create {}: {e}", root.display()))?;
    let stamp = now_unix();
    let (id, dir) = (0..1000)
        .map(|n| if n == 0 { format!("{stamp}") } else { format!("{stamp}-{n}") })
        .find_map(|id| {
            let dir = root.join(&id);
            fs::create_dir(&dir).ok().map(|_| (id, dir))
        })
        .ok_or("Cannot create a quarantine folder")?;
    let mut entry = QuarantineEntry {
        id,
        original_path: path.to_string(),
        sha256: sha256.clone(),
        size: bytes.len() as u64,
        quarantined_unix: stamp,
        process: process.to_string(),
        signature: signature.to_string(),
        protected: expected_sha256.is_some(),
        service_before,
        original_security,
        original_attributes: metadata.file_attributes(),
        original_created: metadata.creation_time(),
        original_modified: metadata.last_write_time(),
        zone_identifier,
        original_removed: false,
    };
    let mut masked = bytes;
    mask(&mut masked);
    write_new(&dir.join(PAYLOAD), &masked)?;
    let json = serde_json::to_string_pretty(&entry).map_err(|e| e.to_string())?;
    write_new(&dir.join(MANIFEST), json.as_bytes())?;
    let mut quarantine_copy = locked_file(&dir.join(PAYLOAD), false)?;
    let mut check = Vec::new();
    quarantine_copy.read_to_end(&mut check).map_err(|e| format!("Cannot verify the quarantine copy: {e}"))?;
    mask(&mut check);
    if sha256_hex(&check) != sha256 {
        return Err(format!("The quarantine copy in {} does not match; the original was left in place", dir.display()));
    }
    let mut manifest_copy = locked_file(&dir.join(MANIFEST), false)?;
    let mut stored_manifest = String::new();
    manifest_copy.read_to_string(&mut stored_manifest).map_err(|e| e.to_string())?;
    if serde_json::from_str::<QuarantineEntry>(&stored_manifest).ok().as_ref() != Some(&entry) {
        return Err("The quarantine manifest changed during copying; the original was left in place".into());
    }
    // Delete through the same locked handle that supplied the verified bytes.
    // Reopening the path here could delete a replacement file instead.
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let removed = unsafe {
        SetFileInformationByHandle(
            original.as_raw_handle(), FileDispositionInfo, (&raw const disposition).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if removed == 0 {
        return Err(format!("Copied to {} but could not delete the original: {}", dir.display(), std::io::Error::last_os_error()));
    }
    drop(original);
    drop(manifest_copy);
    entry.original_removed = true;
    let complete = dir.join("manifest.complete.json");
    write_new(&complete, &serde_json::to_vec_pretty(&entry).map_err(|e| e.to_string())?)?;
    fs::rename(complete, dir.join(MANIFEST))
        .map_err(|e| format!("Original removed and backup retained, but completion metadata could not be committed: {e}"))?;
    Ok(entry)
}

/// Quarantined (not yet restored) entries, newest first.
pub fn list(data: &DataDir) -> Vec<QuarantineEntry> {
    let Ok(dirs) = fs::read_dir(quarantine_dir(data)) else { return Vec::new() };
    let mut entries: Vec<QuarantineEntry> = dirs
        .flatten()
        .filter(|d| !d.file_name().to_string_lossy().ends_with(RESTORED_SUFFIX))
        .filter_map(|d| {
            let entry: QuarantineEntry = serde_json::from_str(&fs::read_to_string(d.path().join(MANIFEST)).ok()?).ok()?;
            let mut entry = entry;
            entry.protected = false; // Runtime origin is established by Vault, never this legacy JSON field.
            (valid_id(&entry.id) && d.file_name() == entry.id.as_str() && validate_destination(&entry.original_path).is_ok()).then_some(entry)
        })
        .collect();
    entries.sort_by_key(|e| std::cmp::Reverse(e.quarantined_unix));
    entries
}

/// Writes the file back to its original path (never overwriting) and marks the
/// entry restored; the quarantine copy is kept under `<id>.restored`.
pub fn restore(data: &DataDir, expected: &QuarantineEntry) -> Result<String, String> {
    let id = &expected.id;
    if !valid_id(id) {
        return Err("Invalid quarantine id".into());
    }
    let dir = quarantine_dir(data).join(id);
    let entry_pin = crate::securefs::PinnedPath::directory(&dir, false)?;
    refuse_reparse_paths(&dir)?;
    let mut manifest = locked_file(&dir.join(MANIFEST), false)?;
    let mut json = String::new();
    manifest.read_to_string(&mut json).map_err(|e| format!("Cannot read the quarantine manifest: {e}"))?;
    let entry: QuarantineEntry = serde_json::from_str(&json)
    .map_err(|e| format!("Quarantine manifest is not valid: {e}"))?;
    if &entry != expected {
        return Err("The quarantine entry changed after it was listed or confirmed; nothing was restored. Refresh and review it again".into());
    }
    validate_destination(&entry.original_path)?;
    let target = Path::new(&entry.original_path);
    let _destination_parent = crate::securefs::PinnedPath::parent(target)?;
    refuse_reparse_paths(target)?;
    if target.exists() {
        return Err(format!("{} already exists; restore refuses to overwrite it", entry.original_path));
    }
    let mut payload = locked_file(&dir.join(PAYLOAD), false)?;
    let mut bytes = Vec::new();
    payload.read_to_end(&mut bytes).map_err(|e| format!("Cannot read the quarantine copy: {e}"))?;
    mask(&mut bytes);
    if bytes.len() as u64 != entry.size || sha256_hex(&bytes) != entry.sha256 {
        return Err("The quarantine copy no longer matches its recorded hash; not restored".into());
    }
    if entry.protected {
        crate::securefs::restore_file(target, &bytes, entry.original_security.as_deref().ok_or("Protected entry has no original permissions")?,
            entry.original_created, entry.original_modified, entry.original_attributes, entry.zone_identifier.as_deref())?;
    } else { write_new(target, &bytes)?; }
    drop(payload);
    drop(manifest);
    drop(entry_pin);
    let done = quarantine_dir(data).join(format!("{id}{RESTORED_SUFFIX}"));
    fs::rename(&dir, &done).map_err(|e| format!("Restored, but could not mark the entry restored: {e}"))?;
    Ok(entry.original_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::tests::scratch_dir;

    #[test]
    fn quarantine_and_restore_round_trip() {
        let root = scratch_dir("quarantine");
        let data = DataDir::at(root.join("data"));
        let victim_dir = root.join("app");
        fs::create_dir_all(&victim_dir).unwrap();
        let victim = victim_dir.join("tool.exe");
        fs::write(&victim, b"MZ pretend program").unwrap();
        let path = victim.to_string_lossy().to_string();

        let entry = quarantine_file(&data, &path, "pid 1 tool.exe", "Unsigned").unwrap();
        assert!(!victim.exists(), "original removed");
        let payload = fs::read(quarantine_dir(&data).join(&entry.id).join(PAYLOAD)).unwrap();
        assert_ne!(payload, b"MZ pretend program", "stored masked");
        assert_eq!(list(&data), vec![entry.clone()]);

        fs::write(&victim, b"something new").unwrap();
        assert!(restore(&data, &entry).unwrap_err().contains("refuses to overwrite"));
        fs::remove_file(&victim).unwrap();
        assert_eq!(restore(&data, &entry).unwrap(), path);
        assert_eq!(fs::read(&victim).unwrap(), b"MZ pretend program");
        assert!(list(&data).is_empty());
        let mut invalid = entry.clone();
        invalid.id = "..\\x".into();
        assert!(restore(&data, &invalid).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn windows_files_are_refused() {
        assert!(refusal(r"C:\Windows\System32\svchost.exe", r"C:\Windows").is_some());
        assert!(refusal(r"C:\WINDOWS\explorer.exe", r"C:\Windows\").is_some());
        assert!(refusal(r"C:\Users\a\AppData\Local\Temp\x.exe", r"C:\Windows").is_none());
    }

    #[test]
    fn changed_manifest_cannot_redirect_a_confirmed_restore() {
        let root = scratch_dir("quarantine-manifest");
        fs::create_dir_all(&root).unwrap();
        let data = DataDir::at(root.join("data"));
        let original = root.join("original.exe");
        fs::write(&original, b"MZ harmless payload").unwrap();
        let approved = quarantine_file(&data, &original.to_string_lossy(), "test", "unsigned").unwrap();
        let redirected = root.join("different.exe");
        let mut changed = approved.clone();
        changed.original_path = redirected.to_string_lossy().into_owned();
        let manifest = quarantine_dir(&data).join(&approved.id).join(MANIFEST);
        fs::write(&manifest, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(restore(&data, &approved).unwrap_err().contains("changed"));
        assert!(!redirected.exists());
        assert!(!original.exists());
        fs::write(&manifest, serde_json::to_vec(&approved).unwrap()).unwrap();
        restore(&data, &approved).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn payload_tampering_and_size_changes_are_refused() {
        let root = scratch_dir("quarantine-payload");
        fs::create_dir_all(&root).unwrap();
        let data = DataDir::at(root.join("data"));
        let original = root.join("original.exe");
        fs::write(&original, b"MZ harmless payload").unwrap();
        let approved = quarantine_file(&data, &original.to_string_lossy(), "test", "unsigned").unwrap();
        let payload = quarantine_dir(&data).join(&approved.id).join(PAYLOAD);
        let bytes = fs::read(&payload).unwrap();
        fs::write(&payload, b"replaced").unwrap();
        assert!(restore(&data, &approved).unwrap_err().contains("recorded hash"));
        assert!(!original.exists());
        fs::write(&payload, &bytes).unwrap();
        let mut changed = approved.clone();
        changed.size += 1;
        fs::write(quarantine_dir(&data).join(&approved.id).join(MANIFEST), serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(restore(&data, &changed).unwrap_err().contains("recorded hash"));
        assert!(!original.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn dangerous_destinations_and_ids_are_refused() {
        for path in [r"relative.exe", r"C:\app\..\Windows\bad.exe", r"\\?\C:\bad.exe", r"C:\app.exe:stream", r"\\server\share\bad.exe"] {
            assert!(validate_destination(path).is_err(), "{path}");
        }
        for id in ["", "..", "C:bad", "x/y", "123:456", "arbitrary"] {
            assert!(!valid_id(id), "{id}");
        }
    }

    #[test]
    fn locked_source_cannot_be_replaced_or_modified() {
        let root = scratch_dir("quarantine-lock");
        fs::create_dir_all(&root).unwrap();
        let original = root.join("original.exe");
        fs::write(&original, b"original").unwrap();
        let handle = locked_file(&original, true).unwrap();
        assert!(fs::write(&original, b"replacement").is_err());
        assert!(fs::rename(&original, root.join("renamed.exe")).is_err());
        drop(handle);
        assert_eq!(fs::read(&original).unwrap(), b"original");
        fs::remove_dir_all(root).unwrap();
    }
}
