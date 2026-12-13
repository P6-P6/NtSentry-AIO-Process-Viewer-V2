//! Administrator-owned, per-user quarantine. NTSENTRY_DATA is deliberately never
//! consulted. Production roots come from Windows known folders, with pinned and
//! verified ancestor permissions. Legacy user-writable entries are not imported.
use crate::quarantine::{self, QuarantineEntry};
use crate::securefs::{self, PinnedPath};
use crate::storage::{DataDir, write_new};
use crate::system::ServiceInfo;
use crate::winutil::now_unix;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};

pub const PRODUCT_DIRECTORY: &str = "NtSentry-V3";

pub struct Vault { data: DataDir, _pin: PinnedPath }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub id: String,
    pub operation: String,
    pub target: String,
    pub sha256: String,
    pub created_unix: u64,
    pub state: String,
    pub detail: String,
    pub service_before: Option<ServiceInfo>,
}

pub fn random_id() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    if unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), bytes.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } < 0 {
        return Err("Windows random-number generation failed".into());
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn root_for_sid(sid: &str) -> Result<PathBuf, String> {
    // SIDs passed by the helper come only from a Windows token, not its request.
    if !sid.starts_with("S-1-") || !sid.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'S') {
        return Err("Invalid requesting user SID".into());
    }
    Ok(securefs::known_folder(false)?.join(PRODUCT_DIRECTORY).join(sid))
}

impl Vault {
    pub fn open(sid: &str, create: bool) -> Result<Self, String> {
        let root = root_for_sid(sid)?;
        let base = root.parent().ok_or("Missing vault parent")?;
        if create {
            let _parent = PinnedPath::directory(base.parent().ok_or("No known-folder parent")?, true)?;
            securefs::create_protected_directory(base, None)?;
            let _base = PinnedPath::directory(base, true)?;
            securefs::create_protected_directory(&root, Some(sid))?;
        }
        let pin = PinnedPath::directory(&root, true)?;
        Ok(Self { data: DataDir::at(root), _pin: pin })
    }

    pub fn path(&self) -> &Path { &self.data.root }

    pub fn serialize_actions(&self) -> Result<File, String> {
        if !crate::system::is_elevated() { return Err("Protected actions require an elevated helper".into()); }
        OpenOptions::new().read(true).write(true).create(true).truncate(false).share_mode(0)
            .open(self.path().join("action.lock"))
            .map_err(|e| format!("Another protected action may be in progress: {e}"))
    }

    pub fn list(&self) -> Result<Vec<QuarantineEntry>, String> {
        let root = quarantine::quarantine_dir(&self.data);
        if !root.exists() { return Ok(Vec::new()); }
        let _pin = PinnedPath::directory(&root, true)?;
        let mut entries = Vec::new();
        for entry in quarantine::list(&self.data) {
            let path = root.join(&entry.id);
            let _pin = PinnedPath::directory(&path, true)?;
            let _manifest = securefs::trusted_file(&path.join("manifest.json"))?;
            let _payload = securefs::trusted_file(&path.join("payload.bin"))?;
            let mut entry = entry;
            entry.protected = true;
            entries.push(entry);
        }
        Ok(entries)
    }

    pub fn entry(&self, id: &str, expected_hash: &str) -> Result<QuarantineEntry, String> {
        self.list()?.into_iter().find(|e| e.id == id && e.sha256 == expected_hash)
            .ok_or_else(|| "The protected entry is missing or changed; refresh and review it again".into())
    }

    pub fn quarantine(&self, path: &str, owner: &str, signature: &str, service: Option<ServiceInfo>, expected_sha256: &str) -> Result<QuarantineEntry, String> {
        quarantine::quarantine_protected_file(&self.data, path, owner, signature, service, expected_sha256)
    }

    pub fn restore(&self, entry: &QuarantineEntry) -> Result<String, String> {
        let current = self.entry(&entry.id, &entry.sha256)?;
        quarantine::restore(&self.data, &current)
    }

    pub fn begin(&self, operation: &str, target: &str, approved_hash: &str, service: Option<ServiceInfo>) -> Result<Journal, String> {
        let log = self.path().join("operations");
        fs::create_dir_all(&log).map_err(|e| e.to_string())?;
        let _log_pin = PinnedPath::directory(&log, true)?;
        let journal = Journal { id: random_id()?, operation: operation.into(), target: target.into(),
            sha256: approved_hash.into(), created_unix: now_unix(), state: "pending".into(),
            detail: "Operation recorded before any system change".into(), service_before: service };
        write_new(&log.join(format!("{}.json", journal.id)), &serde_json::to_vec_pretty(&journal).map_err(|e| e.to_string())?)?;
        Ok(journal)
    }

    pub fn finish(&self, journal: &mut Journal, state: &str, detail: &str) -> Result<(), String> {
        journal.state = state.into();
        journal.detail = detail.into();
        let dir = self.path().join("operations");
        let _log_pin = PinnedPath::directory(&dir, true)?;
        let temporary = dir.join(format!("{}.{}.partial", journal.id, random_id()?));
        write_new(&temporary, &serde_json::to_vec_pretty(journal).map_err(|e| e.to_string())?)?;
        fs::rename(&temporary, dir.join(format!("{}.json", journal.id))).map_err(|e| e.to_string())
    }

    pub fn pending(&self) -> Result<Vec<Journal>, String> {
        let dir = self.path().join("operations");
        if !dir.exists() { return Ok(Vec::new()); }
        let _pin = PinnedPath::directory(&dir, true)?;
        let mut records = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.extension().is_none_or(|x| x != "json") { continue; }
            let _file = securefs::trusted_file(&path)?;
            let journal: Journal = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            if matches!(journal.state.as_str(), "pending" | "failed") { records.push(journal); }
        }
        Ok(records)
    }
}

pub fn current_entries() -> Result<Vec<QuarantineEntry>, String> {
    // Demo mode shows made-up data only, never the real protected vault.
    if crate::demo::enabled() { return Ok(Vec::new()); }
    let sid = securefs::process_sid(std::process::id())?;
    if !root_for_sid(&sid)?.exists() { return Ok(Vec::new()); }
    Vault::open(&sid, false)?.list()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::winutil::sha256_file;
    use std::os::windows::fs::MetadataExt;
    #[test]
    fn caller_cannot_choose_an_arbitrary_vault_path() {
        for sid in ["..", r"S-1-5-21\..\Windows", "S-1-5-21:stream", "S-1-5-21\0"] { assert!(root_for_sid(sid).is_err()); }
    }

    #[test]
    #[ignore = "requires elevation; creates an isolated NtSentryV3-Test-* directory under ProgramData and removes it"]
    fn protected_vault_round_trip_and_durable_failure_journal() {
        assert!(crate::system::is_elevated());
        let known = securefs::known_folder(false).unwrap();
        let root = known.join(format!("NtSentryV3-Test-{}", random_id().unwrap()));
        struct Cleanup(PathBuf, PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                assert_eq!(self.0.parent(), Some(self.1.as_path()));
                assert!(self.0.file_name().unwrap().to_string_lossy().starts_with("NtSentryV3-Test-"));
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone(), known);
        let sid = securefs::process_sid(std::process::id()).unwrap();
        securefs::create_protected_directory(&root, Some(&sid)).unwrap();
        let pin = PinnedPath::directory(&root, true).unwrap();
        let store = Vault { data: DataDir::at(&root), _pin: pin };
        let _serial = store.serialize_actions().unwrap();
        let source = root.join("fixture.exe");
        fs::write(&source, b"MZ harmless fixture").unwrap();
        let provenance = b"[ZoneTransfer]\r\nZoneId=3\r\n";
        fs::write(format!("{}:Zone.Identifier", source.display()), provenance).unwrap();
        let metadata = fs::metadata(&source).unwrap();
        let hash = sha256_file(&source.to_string_lossy()).unwrap();
        let mut journal = store.begin("test interrupted action", &source.to_string_lossy(), &hash, None).unwrap();
        assert_eq!(store.pending().unwrap().len(), 1);
        let entry = store.quarantine(&source.to_string_lossy(), "fixture", "unsigned", None, &hash).unwrap();
        assert!(!source.exists());
        assert!(store.list().unwrap()[0].protected);
        store.finish(&mut journal, "failed", "simulated interruption after file removal").unwrap();
        assert_eq!(store.pending().unwrap()[0].detail, "simulated interruption after file removal");
        let manifest = quarantine::quarantine_dir(&store.data).join(&entry.id).join("manifest.json");
        let _verified = securefs::trusted_file(&manifest).unwrap();
        drop(_verified);
        store.restore(&entry).unwrap();
        assert_eq!(fs::read(&source).unwrap(), b"MZ harmless fixture");
        assert_eq!(fs::read(format!("{}:Zone.Identifier", source.display())).unwrap(), provenance);
        assert_eq!(fs::metadata(&source).unwrap().last_write_time(), metadata.last_write_time());
        assert_eq!(fs::metadata(&source).unwrap().creation_time(), metadata.creation_time());
        assert_eq!(securefs::security_sddl(&File::open(&source).unwrap()).unwrap(), entry.original_security.clone().unwrap());
        store.finish(&mut journal, "committed", "recovery completed").unwrap();
        assert!(store.pending().unwrap().is_empty());

        // Exercise the actual new service path on a never-running dummy service.
        let service_file = root.join("service-fixture.exe");
        fs::write(&service_file, b"MZ invalid harmless service fixture").unwrap();
        let service_name = format!("NtSentryV3Test{}", random_id().unwrap());
        struct ServiceCleanup(String);
        impl Drop for ServiceCleanup { fn drop(&mut self) {
            let _ = std::process::Command::new("sc.exe").args(["delete", &self.0]).stdout(std::process::Stdio::null()).status();
        } }
        let created = std::process::Command::new("sc.exe").args(["create", &service_name, "binPath=", &format!("\"{}\"", service_file.display()), "start=", "demand"])
            .stdout(std::process::Stdio::null()).status().unwrap();
        assert!(created.success());
        let _service_cleanup = ServiceCleanup(service_name.clone());
        let info = || crate::system::list_services(false).unwrap().into_iter().find(|s| s.name == service_name).unwrap();
        let before = info();
        let approved_hash = sha256_file(&service_file.to_string_lossy()).unwrap();
        let original_permissions = fs::metadata(&service_file).unwrap().permissions();
        let mut permissions = original_permissions.clone();
        permissions.set_readonly(true);
        fs::set_permissions(&service_file, permissions).unwrap();
        assert!(crate::service_control::apply_protected(&store, &before, crate::service_control::ServiceOp::Quarantine, &approved_hash).is_err());
        assert!(service_file.exists());
        assert_eq!(info().start_type, "Manual", "failed removal rolls back disabled startup configuration");
        fs::set_permissions(&service_file, original_permissions).unwrap();
        crate::service_control::apply_protected(&store, &before, crate::service_control::ServiceOp::Quarantine, &approved_hash).unwrap();
        assert!(!service_file.exists());
        assert_eq!(info().start_type, "Disabled");
        let entry = store.list().unwrap().into_iter().find(|e| e.original_path == service_file.to_string_lossy() && e.original_removed).unwrap();
        crate::broker::restore_entry(&store, &entry).unwrap();
        assert!(service_file.exists());
        assert_eq!(info().start_type, "Manual");
        assert_eq!(info().state, "Stopped", "restore never starts a service implicitly");
    }
}
