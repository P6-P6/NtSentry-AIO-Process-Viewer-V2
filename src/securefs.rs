//! Windows security primitives for the installed helper and protected vault.
//! Directory handles deny deletion for the entire operation, preventing ancestor
//! substitution. Trusted storage also checks owner and every effective allow ACE.
use crate::winutil::{OwnedHandle, wide};
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, LocalFree};
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::Shell::*;

struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) { unsafe { LocalFree(self.0); } }
}

pub fn ordinary_path(path: &Path) -> Result<(), String> {
    let text = path.to_string_lossy();
    if text.len() > 240 || !path.is_absolute()
        || !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        || text.contains('\0')
    { return Err("An ordinary absolute local path of at most 240 bytes is required".into()); }
    for component in path.components() {
        match component {
            Component::ParentDir | Component::CurDir => return Err("Path traversal is refused".into()),
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
                if name.contains(':') || name.ends_with([' ', '.'])
                    || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                    || ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4 && stem.as_bytes()[3].is_ascii_digit())
                { return Err("Device names, alternate streams and ambiguous names are refused".into()); }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Holds every directory from the drive root through the parent (or directory).
pub struct PinnedPath { _directories: Vec<File> }
impl PinnedPath {
    pub fn parent(file: &Path) -> Result<Self, String> {
        ordinary_path(file)?;
        Self::directory(file.parent().ok_or("File has no parent")?, false)
    }
    pub fn directory(path: &Path, trusted: bool) -> Result<Self, String> {
        ordinary_path(path)?;
        let mut chain: Vec<PathBuf> = path.ancestors().map(Path::to_path_buf).collect();
        chain.reverse();
        let mut directories = Vec::new();
        for part in chain {
            let file = OpenOptions::new().read(true)
                .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&part).map_err(|e| format!("Cannot pin {}: {e}", part.display()))?;
            let meta = file.metadata().map_err(|e| e.to_string())?;
            if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(format!("{} is a redirected path, not an ordinary directory", part.display()));
            }
            if trusted { trusted_permissions(&file, part == path)?; }
            directories.push(file);
        }
        Ok(Self { _directories: directories })
    }
}

fn sid_is(sid: PSID, sddl: &str) -> bool {
    let mut candidate = null_mut();
    if unsafe { ConvertStringSidToSidW(wide(sddl).as_ptr(), &mut candidate) } == 0 { return false; }
    let allocation = LocalAllocation(candidate);
    unsafe { EqualSid(sid, allocation.0) != 0 }
}

fn trusted_sid(sid: PSID) -> bool {
    !sid.is_null() && (sid_is(sid, "S-1-5-18") || sid_is(sid, "S-1-5-32-544")
        || sid_is(sid, "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"))
}

pub fn trusted_permissions(file: &File, strict: bool) -> Result<(), String> {
    let (mut owner, mut dacl, mut descriptor) = (null_mut(), null_mut(), null_mut());
    let status = unsafe { GetSecurityInfo(file.as_raw_handle(), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, null_mut(), &mut dacl, null_mut(), &mut descriptor) };
    if status != 0 { return Err(format!("Cannot inspect security descriptor: Windows error {status}")); }
    let _descriptor = LocalAllocation(descriptor);
    if !trusted_sid(owner) || dacl.is_null() { return Err("Storage/helper has an untrusted owner or unrestricted DACL".into()); }
    // Ancestors may allow creation of unrelated children, but never deletion of
    // an existing child, permission changes, or ownership takeover. The actual
    // vault/helper directory additionally forbids all untrusted writes.
    let dangerous = DELETE | WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD | 0x1000_0000
        | if strict { FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | 0x4000_0000 } else { 0 };
    let count = unsafe { (*dacl).AceCount };
    for index in 0..count {
        let mut ace = null_mut();
        if unsafe { GetAce(dacl, index as u32, &mut ace) } == 0 { return Err("Cannot inspect an access-control entry".into()); }
        let header = unsafe { &*(ace as *const ACE_HEADER) };
        if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 { continue; }
        match header.AceType {
            0 => {
                let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
                let sid = (&raw const allowed.SidStart).cast_mut().cast();
                if allowed.Mask & dangerous != 0 && !trusted_sid(sid) {
                    return Err("An untrusted account can modify the protected storage/helper or its path".into());
                }
            }
            1 => {} // Deny ACEs never add access.
            _ => return Err("Unsupported DACL entry; refusing to guess effective protection".into()),
        }
    }
    Ok(())
}

pub fn create_protected_directory(path: &Path, reader_sid: Option<&str>) -> Result<(), String> {
    let reader = reader_sid.map_or("(A;;FR;;;BU)".to_string(), |sid| format!("(A;OICI;FR;;;{sid})"));
    create_directory_policy(path, &reader)
}

pub fn create_install_directory(path: &Path) -> Result<(), String> {
    create_directory_policy(path, "(A;OICI;FRFX;;;BU)")
}

fn create_directory_policy(path: &Path, reader: &str) -> Result<(), String> {
    if !crate::system::is_elevated() { return Err("Creating protected storage requires administrator approval".into()); }
    let _parent = PinnedPath::directory(path.parent().ok_or("No parent directory")?, false)?;
    let sddl = wide(&format!("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){reader}"));
    let mut descriptor = null_mut();
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut descriptor, null_mut()) } == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let _descriptor = LocalAllocation(descriptor);
    let attributes = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor, bInheritHandle: 0 };
    let created = unsafe { CreateDirectoryW(wide(&path.to_string_lossy()).as_ptr(), &attributes) };
    if created == 0 && std::io::Error::last_os_error().raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
        return Err(format!("Cannot create protected {}: {}", path.display(), std::io::Error::last_os_error()));
    }
    let _pin = PinnedPath::directory(path, false)?;
    let file = OpenOptions::new().read(true).access_mode(READ_CONTROL).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path).map_err(|e| e.to_string())?;
    trusted_permissions(&file, true)
}

pub fn known_folder(program_files: bool) -> Result<PathBuf, String> {
    let id = if program_files { FOLDERID_ProgramFiles } else { FOLDERID_ProgramData };
    let mut value = null_mut();
    if unsafe { SHGetKnownFolderPath(&id, 0, null_mut(), &mut value) } < 0 { return Err("Windows could not resolve its protected data/program directory".into()); }
    let mut len = 0;
    unsafe { while *value.add(len) != 0 { len += 1; } }
    let path = PathBuf::from(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(value, len) }));
    unsafe { CoTaskMemFree(value.cast()); }
    Ok(path)
}

pub fn process_sid(pid: u32) -> Result<String, String> {
    process_sid_checked(pid, None)
}

pub fn requester_sid(identity: crate::system::ProcessIdentity) -> Result<String, String> {
    process_sid_checked(identity.pid, Some(identity.creation_time))
}

fn process_sid_checked(pid: u32, expected_creation: Option<u64>) -> Result<String, String> {
    let process = OwnedHandle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
    if process.0.is_null() { return Err("Cannot open requesting process".into()); }
    if let Some(expected) = expected_creation {
        let (mut created, mut exited, mut kernel, mut user) = unsafe { (std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed()) };
        if unsafe { GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user) } == 0 { return Err("Cannot recheck requesting process".into()); }
        let observed = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        if expected == 0 || observed != expected { return Err("Requesting PID was reused or its creation time changed".into()); }
    }
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 { return Err("Cannot identify requesting user".into()); }
    let token = OwnedHandle(token);
    let mut needed = 0;
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed); }
    if needed == 0 || needed > 65536 { return Err("Invalid token information size".into()); }
    let mut bytes = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
    if unsafe { GetTokenInformation(token.0, TokenUser, bytes.as_mut_ptr().cast(), needed, &mut needed) } == 0 { return Err("Cannot read requesting user".into()); }
    let user = unsafe { &*(bytes.as_ptr() as *const TOKEN_USER) };
    let mut text = null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 { return Err("Cannot format user SID".into()); }
    let _text = LocalAllocation(text.cast());
    let mut len = 0;
    unsafe { while *text.add(len) != 0 { len += 1; } }
    Ok(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) }))
}

pub fn trusted_file(path: &Path) -> Result<PinnedPath, String> {
    let pin = PinnedPath::directory(path.parent().ok_or("No parent")?, true)?;
    let file = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path).map_err(|e| e.to_string())?;
    if file.metadata().map_err(|e| e.to_string())?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Err("Redirected trusted file".into()); }
    trusted_permissions(&file, true)?;
    Ok(pin)
}

pub fn security_sddl(file: &File) -> Result<String, String> {
    let information = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut descriptor = null_mut();
    let status = unsafe { GetSecurityInfo(file.as_raw_handle(), SE_FILE_OBJECT, information,
        null_mut(), null_mut(), null_mut(), null_mut(), &mut descriptor) };
    if status != 0 { return Err(format!("Cannot preserve original file permissions: {status}")); }
    let _descriptor = LocalAllocation(descriptor);
    let mut text = null_mut();
    let mut length = 0;
    if unsafe { ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, information, &mut text, &mut length) } == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let _text = LocalAllocation(text.cast());
    Ok(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length.saturating_sub(1) as usize) }))
}

struct RestorePrivilege { token: OwnedHandle, previous: TOKEN_PRIVILEGES }
impl Drop for RestorePrivilege {
    fn drop(&mut self) { unsafe { AdjustTokenPrivileges(self.token.0, 0, &self.previous, 0, null_mut(), null_mut()); } }
}
impl RestorePrivilege {
    fn enable() -> Result<Self, String> {
        let mut token = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &mut token) } == 0 { return Err("Cannot open restore token".into()); }
        let mut privilege = Self { token: OwnedHandle(token), previous: unsafe { std::mem::zeroed() } };
        let mut luid = unsafe { std::mem::zeroed() };
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), wide("SeRestorePrivilege").as_ptr(), &mut luid) } == 0 { return Err("Restore privilege is unavailable".into()); }
        let requested = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
        let mut returned = 0;
        unsafe { windows_sys::Win32::Foundation::SetLastError(0); }
        if unsafe { AdjustTokenPrivileges(privilege.token.0, 0, &requested, std::mem::size_of::<TOKEN_PRIVILEGES>() as u32, &mut privilege.previous, &mut returned) } == 0
            || unsafe { windows_sys::Win32::Foundation::GetLastError() } != 0 { return Err("Administrator restore privilege could not be enabled".into()); }
        Ok(privilege)
    }
}

/// Create-new restoration uses the authenticated original owner/DACL at file
/// creation, with exclusive access until bytes and metadata have been flushed.
pub(crate) fn restore_file(path: &Path, bytes: &[u8], sddl: &str, created: u64, modified: u64,
    attributes: u32, zone: Option<&[u8]>) -> Result<(), String> {
    use std::io::Write;
    use std::os::windows::io::FromRawHandle;
    let _privilege = RestorePrivilege::enable()?;
    let mut descriptor = null_mut();
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), 1, &mut descriptor, null_mut()) } == 0 { return Err("Recorded permissions are invalid".into()); }
    let _descriptor = LocalAllocation(descriptor);
    let security = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor, bInheritHandle: 0 };
    let handle = unsafe { CreateFileW(wide(&path.to_string_lossy()).as_ptr(), FILE_GENERIC_WRITE | DELETE | WRITE_DAC | WRITE_OWNER,
        0, &security, CREATE_NEW, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, null_mut()) };
    if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE { return Err(format!("Cannot restore new file with original permissions: {}", std::io::Error::last_os_error())); }
    let mut file = unsafe { File::from_raw_handle(handle) };
    let result = (|| {
        file.write_all(bytes).map_err(|e| e.to_string())?;
        if let Some(zone) = zone {
            let name = format!("{}:Zone.Identifier", path.display());
            let stream = unsafe { CreateFileW(wide(&name).as_ptr(), FILE_GENERIC_WRITE, FILE_SHARE_DELETE, std::ptr::null(), CREATE_NEW,
                FILE_FLAG_BACKUP_SEMANTICS, null_mut()) };
            if stream == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE { return Err(format!("Cannot preserve the Zone.Identifier provenance stream: {}", std::io::Error::last_os_error())); }
            let mut stream = unsafe { File::from_raw_handle(stream) };
            stream.write_all(zone).and_then(|_| stream.sync_all()).map_err(|e| e.to_string())?;
        }
        let basic = FILE_BASIC_INFO { CreationTime: created as i64, LastAccessTime: 0, LastWriteTime: modified as i64, ChangeTime: 0,
            FileAttributes: { let safe = attributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
                if safe == 0 { FILE_ATTRIBUTE_NORMAL } else { safe } } };
        if unsafe { SetFileInformationByHandle(handle, FileBasicInfo, (&raw const basic).cast(), std::mem::size_of_val(&basic) as u32) } == 0 { return Err(format!("Cannot restore original timestamps/attributes: {}", std::io::Error::last_os_error())); }
        file.sync_all().map_err(|e| e.to_string())
    })();
    if let Err(error) = &result {
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        if unsafe { SetFileInformationByHandle(handle, FileDispositionInfo, (&raw const disposition).cast(), std::mem::size_of_val(&disposition) as u32) } == 0 {
            return Err(format!("{error}; incomplete destination could not be removed; protected backup remains available"));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn ambiguous_and_device_paths_are_rejected() {
        for path in [r"C:\x\..\Windows\a", r"C:\x\NUL.txt", r"C:\x\a:stream", r"C:\x\a.", r"\\?\C:\x", r"\\server\share\x"] {
            assert!(ordinary_path(Path::new(path)).is_err(), "{path}");
        }
    }
    #[test]
    fn pin_prevents_directory_replacement() {
        let root = crate::storage::tests::scratch_dir("pinned");
        fs::create_dir_all(root.join("parent")).unwrap();
        let pin = PinnedPath::parent(&root.join(r"parent\file.exe")).unwrap();
        assert!(fs::rename(root.join("parent"), root.join("moved")).is_err());
        drop(pin);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "requires elevation; tests protected ACLs with an impersonated unelevated token"]
    fn protected_files_reject_medium_token_writes() {
        assert!(crate::system::is_elevated());
        let root = crate::storage::tests::scratch_dir("protected-acl");
        struct Cleanup(PathBuf);
        impl Drop for Cleanup { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
        let _cleanup = Cleanup(root.clone());
        let sid = process_sid(std::process::id()).unwrap();
        create_protected_directory(&root, Some(&sid)).unwrap();
        let marker = root.join("manifest.json");
        fs::write(&marker, b"protected").unwrap();
        let pin = PinnedPath::directory(&root, false).unwrap();
        let file = File::open(&marker).unwrap();
        trusted_permissions(&file, true).unwrap();
        drop(file);
        assert!(PinnedPath::directory(&root, true).is_err(), "a user-writable ancestor is never a production trusted root");
        let mut token = null_mut();
        assert_ne!(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut token) }, 0);
        let token = OwnedHandle(token);
        let mut admin_sid = null_mut();
        assert_ne!(unsafe { ConvertStringSidToSidW(wide("S-1-5-32-544").as_ptr(), &mut admin_sid) }, 0);
        let _admin_sid = LocalAllocation(admin_sid);
        let disabled = SID_AND_ATTRIBUTES { Sid: admin_sid, Attributes: 0 };
        let mut restricted = null_mut();
        assert_ne!(unsafe { CreateRestrictedToken(token.0, DISABLE_MAX_PRIVILEGE, 1, &disabled,
            0, std::ptr::null(), 0, std::ptr::null(), &mut restricted) }, 0, "{}", std::io::Error::last_os_error());
        let restricted = OwnedHandle(restricted);
        let mut medium_sid = null_mut();
        assert_ne!(unsafe { ConvertStringSidToSidW(wide("S-1-16-8192").as_ptr(), &mut medium_sid) }, 0);
        let _medium_sid = LocalAllocation(medium_sid);
        let label = TOKEN_MANDATORY_LABEL { Label: SID_AND_ATTRIBUTES { Sid: medium_sid, Attributes: 0x20 /* SE_GROUP_INTEGRITY */ } };
        assert_ne!(unsafe { SetTokenInformation(restricted.0, TokenIntegrityLevel, (&raw const label).cast(),
            std::mem::size_of_val(&label) as u32 + GetLengthSid(medium_sid)) }, 0, "{}", std::io::Error::last_os_error());
        let mut impersonation = null_mut();
        assert_ne!(unsafe { DuplicateTokenEx(restricted.0, TOKEN_QUERY | TOKEN_IMPERSONATE, std::ptr::null(),
            SecurityImpersonation, TokenImpersonation, &mut impersonation) }, 0, "{}", std::io::Error::last_os_error());
        let impersonation = OwnedHandle(impersonation);
        struct Revert;
        impl Drop for Revert { fn drop(&mut self) { assert_ne!(unsafe { RevertToSelf() }, 0); } }
        {
            assert_ne!(unsafe { ImpersonateLoggedOnUser(impersonation.0) }, 0);
            let _revert = Revert;
            assert_eq!(fs::read(&marker).unwrap(), b"protected");
            assert!(fs::write(&marker, b"forged").is_err());
            assert!(fs::remove_file(&marker).is_err());
            assert!(fs::write(root.join("new-manifest.json"), b"forged").is_err());
            assert!(OpenOptions::new().read(true).access_mode(WRITE_DAC | WRITE_OWNER).open(&marker).is_err());
            assert!(fs::rename(&root, root.with_extension("moved")).is_err());
        }
        drop(pin);
        fs::remove_dir_all(root).unwrap();
    }
}
