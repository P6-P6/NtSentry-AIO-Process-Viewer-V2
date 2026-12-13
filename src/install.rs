//! Installer core: only a fixed Windows-known-folder destination is accepted.
//! Does not import a user-selected vault or execute scripts from the data folder.
use crate::{securefs, vault};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

pub fn install() -> Result<String, String> {
    if !crate::system::is_elevated() { return Err("Run Install-NtSentry.ps1 and approve Windows administrator access".into()); }
    let source = std::env::current_exe().map_err(|e| e.to_string())?;
    let destination = crate::broker::installed_helper()?;
    if source == destination { return Err("This is already the installed copy; run the installer from the extracted release folder".into()); }
    let parent = destination.parent().ok_or("No install directory")?;
    let _known_parent = securefs::PinnedPath::directory(parent.parent().ok_or("No program directory")?, true)?;
    securefs::create_install_directory(parent)?;
    let _installed_parent = securefs::PinnedPath::directory(parent, true)?;
    let _source_parent = securefs::PinnedPath::parent(&source)?;
    let mut input = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(source).map_err(|e| e.to_string())?;
    if input.metadata().map_err(|e| e.to_string())?.len() > 128 * 1024 * 1024 { return Err("Installer binary exceeds the safety bound".into()); }
    let mut bytes = Vec::new();
    input.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    let temporary = parent.join(format!("ntsentry-{}.pending", vault::random_id()?));
    let mut output = OpenOptions::new().write(true).create_new(true).share_mode(0).open(&temporary).map_err(|e| e.to_string())?;
    output.write_all(&bytes).and_then(|_| output.sync_all()).map_err(|e| e.to_string())?;
    securefs::trusted_permissions(&output, true)?;
    drop(output);
    fs::rename(&temporary, &destination).map_err(|e| format!("Close all installed NtSentry windows/helpers before updating. New binary kept at {}: {e}", temporary.display()))?;
    securefs::trusted_file(&destination)?;
    Ok(format!("Installed {}. Administrator-owned per-user vaults are created on the first approved protected action", destination.display()))
}
