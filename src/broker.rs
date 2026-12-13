//! One-shot, installed elevated helper. The command line is untrusted input;
//! requests are bounded and revalidated, and the helper asks its own native
//! confirmation before mutation. It accepts no output/data-directory argument.
use crate::{process_inventory, quarantine::QuarantineEntry, securefs, service_control, system, vault};
use crate::service_control::ServiceOp;
use crate::system::{ProcessIdentity, ServiceInfo};
use crate::winutil::{OwnedHandle, wide};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", deny_unknown_fields)]
pub enum Operation {
    QuarantineProcess { identity: ProcessIdentity, path: String, sha256: String },
    Restore { id: String, sha256: String },
    Service { target: ServiceInfo, op: ServiceOp },
    ReviewRecovery,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request { caller: ProcessIdentity, operation: Operation }

pub fn installed_helper() -> Result<PathBuf, String> {
    Ok(securefs::known_folder(true)?.join(vault::PRODUCT_DIRECTORY).join("ntsentry.exe"))
}

fn encode(request: &Request) -> Result<String, String> {
    let json = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    if json.len() > 8000 { return Err("Action request is too large".into()); }
    Ok(json.iter().map(|b| format!("{b:02x}")).collect())
}
fn decode(text: &str) -> Result<Request, String> {
    if text.is_empty() || text.len() > 16000 || !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err("Invalid helper request length".into());
    }
    let bytes: Result<Vec<u8>, _> = text.as_bytes().chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap_or(""), 16)).collect();
    serde_json::from_slice(&bytes.map_err(|_| "Invalid request encoding")?).map_err(|e| format!("Invalid request: {e}"))
}

pub fn request(operation: Operation) -> Result<String, String> {
    let helper = installed_helper()?;
    let _pin = securefs::trusted_file(&helper)
        .map_err(|e| format!("Install the protected NtSentry V3 helper before using system actions. {e}"))?;
    let (_, creation) = process_inventory::image_path(std::process::id())?;
    let request = Request { caller: ProcessIdentity { pid: std::process::id(), creation_time: creation.ok_or("No caller identity")? }, operation };
    let parameters = wide(&format!("--protected-action {}", encode(&request)?));
    let executable = wide(&helper.to_string_lossy());
    let directory = wide(&helper.parent().ok_or("Helper has no directory")?.to_string_lossy());
    let verb = wide("runas");
    let initialized = unsafe { CoInitializeEx(null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32) } >= 0;
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr(); info.lpFile = executable.as_ptr(); info.lpParameters = parameters.as_ptr();
    info.lpDirectory = directory.as_ptr(); info.nShow = SW_HIDE;
    let launched = unsafe { ShellExecuteExW(&mut info) };
    if initialized { unsafe { CoUninitialize(); } }
    if launched == 0 { return Err(format!("Administrator approval was cancelled or the helper could not start: {}", std::io::Error::last_os_error())); }
    if info.hProcess.is_null() { return Err("Windows did not return a helper process handle".into()); }
    let process = OwnedHandle(info.hProcess);
    unsafe { WaitForSingleObject(process.0, u32::MAX); }
    let mut code = 1;
    if unsafe { GetExitCodeProcess(process.0, &mut code) } == 0 { return Err("Cannot obtain helper result".into()); }
    match code { 0 => Ok("Protected action completed; inventory and quarantine refreshed".into()),
        2 => Err("Protected action cancelled; no action approved".into()),
        _ => Err("Protected action failed. The helper displayed details; use Review recovery for interrupted service/file actions".into()) }
}

fn confirm(text: &str) -> bool {
    unsafe { MessageBoxW(null_mut(), wide(text).as_ptr(), wide("NtSentry V3 — approve protected action").as_ptr(),
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND) == IDYES }
}

fn perform(request: Request) -> Result<String, String> {
    if !system::is_elevated() { return Err("The protected helper requires elevation".into()); }
    let own = std::env::current_exe().map_err(|e| e.to_string())?;
    let installed = installed_helper()?;
    if own != installed { return Err("Protected actions run only from the installed helper".into()); }
    let _helper = securefs::trusted_file(&own)?;
    let sid = securefs::requester_sid(request.caller)?;
    let store = vault::Vault::open(&sid, true)?;
    let _serial = store.serialize_actions()?;
    match request.operation {
        Operation::QuarantineProcess { identity, path, sha256 } => {
            let (current_path, created) = process_inventory::image_path(identity.pid)?;
            if created != Some(identity.creation_time) || !current_path.eq_ignore_ascii_case(&path) {
                return Err("Process identity or executable changed".into());
            }
            let _source = securefs::PinnedPath::parent(std::path::Path::new(&path))?;
            if crate::winutil::sha256_file(&path)? != sha256 { return Err("The file changed after it was selected".into()); }
            if let Some(reason) = crate::quarantine::refusal(&path, &crate::winutil::windows_directory().ok_or("No Windows directory")?) { return Err(reason); }
            if !confirm(&format!("End PID {} and quarantine this exact file?\n\n{path}\n\nSHA-256 {sha256}", identity.pid)) { return Err("cancelled".into()); }
            let mut journal = store.begin("quarantine process", &path, &sha256, None)?;
            let result = (|| {
                system::terminate_process(&identity)?;
                let signature = crate::signature::signature_info(&path)?.summary();
                let entry = store.quarantine(&path, &format!("pid {}", identity.pid), &signature, None, &sha256)?;
                Ok(format!("Quarantined {}", entry.id))
            })();
            finish(&store, &mut journal, result)
        }
        Operation::Restore { id, sha256 } => {
            let entry = store.entry(&id, &sha256)?;
            let service_note = entry.service_before.as_ref().map_or(String::new(), |s| format!("\n\nAlso restore service {} startup configuration to {}. It will remain stopped; Start is a separate approved action.", s.name, s.start_type));
            if !confirm(&format!("Restore the protected entry to its recorded location?\n\n{}\n\nSHA-256 {}\n\nExisting files are never overwritten.{service_note}", entry.original_path, entry.sha256)) { return Err("cancelled".into()); }
            let mut journal = store.begin("restore", &entry.original_path, &entry.sha256, entry.service_before.clone())?;
            let result = restore_entry(&store, &entry);
            finish(&store, &mut journal, result)
        }
        Operation::Service { target, op } => {
            let path = crate::inventory::image_path_from_command(&target.binary_path).ok_or("Cannot resolve service file")?;
            let approved_hash = crate::winutil::sha256_file(&path).unwrap_or_default();
            if op == ServiceOp::Quarantine && approved_hash.is_empty() { return Err("Cannot hash the service file before approval".into()); }
            if !confirm(&format!("Apply {op:?} to service/driver {}?\n\n{}\n\nCurrent start type: {}\nFile SHA-256: {approved_hash}", target.name, target.binary_path, target.start_type)) { return Err("cancelled".into()); }
            let mut journal = store.begin("service action", &path, &approved_hash, Some(target.clone()))?;
            let result = service_control::apply_protected(&store, &target, op, &approved_hash);
            finish(&store, &mut journal, result)
        }
        Operation::ReviewRecovery => {
            let records = store.pending()?;
            for mut record in records {
                let service_text = record.service_before.as_ref().map_or(String::new(), |s| format!("\nRecorded service: {}\nRecorded startup: {}", s.name, s.start_type));
                let text = format!("{}\n{}\n\n{}{service_text}\n\nRestore the service's recorded startup configuration? The original file must exist and match its recorded hash. A stopped service is not started automatically.", record.operation, record.target, record.detail);
                if record.service_before.is_some() && confirm(&text) {
                    let result = recover_service(&record);
                    let _ = finish(&store, &mut record, result)?;
                } else if record.service_before.is_none() && confirm(&format!("{}\n{}\n\n{}\n\nReview the original location and protected Quarantine tab. Mark this record reviewed without changing files or processes?", record.operation, record.target, record.detail)) {
                    store.finish(&mut record, "reviewed", "User reviewed the interrupted action; no automatic file or process changes")?;
                }
            }
            Ok("Recovery review finished".into())
        }
    }
}

pub(crate) fn restore_entry(store: &vault::Vault, entry: &QuarantineEntry) -> Result<String, String> {
    let path = store.restore(entry)?;
    if let Some(service) = &entry.service_before {
        service_control::restore_start_configuration(service)
            .map_err(|e| format!("File restored to {path}, but service configuration needs recovery: {e}"))?;
    }
    Ok(format!("Restored {path}; services/drivers are not started automatically"))
}

fn recover_service(record: &vault::Journal) -> Result<String, String> {
    if record.sha256.is_empty() || crate::winutil::sha256_file(&record.target)? != record.sha256 {
        return Err("Original file is missing or changed. Restore the protected quarantine entry first".into());
    }
    service_control::restore_start_configuration(record.service_before.as_ref().ok_or("No service state recorded")?)?;
    Ok("Restored recorded startup configuration; service was not started automatically".into())
}
fn finish(store: &vault::Vault, journal: &mut vault::Journal, result: Result<String, String>) -> Result<String, String> {
    let (state, detail) = match &result { Ok(text) => ("committed", text.as_str()), Err(text) => ("failed", text.as_str()) };
    store.finish(journal, state, detail).map_err(|e| format!("Action result: {detail}. Recovery journal update failed: {e}"))?;
    result
}
pub fn run(encoded: &str) -> i32 {
    match decode(encoded).and_then(perform) {
        Ok(_) => 0,
        Err(error) if error == "cancelled" => 2,
        Err(error) => { unsafe { MessageBoxW(null_mut(), wide(&error).as_ptr(), wide("NtSentry V3 — protected action failed").as_ptr(), MB_OK | MB_ICONERROR); } 1 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn broker_rejects_unbounded_or_malformed_requests() {
        for invalid in ["".to_string(), "f".into(), "zz".into(), "00".repeat(8001), "İ".into()] { assert!(decode(&invalid).is_err()); }
        let request = Request { caller: ProcessIdentity { pid: 1, creation_time: 2 }, operation: Operation::ReviewRecovery };
        assert!(matches!(decode(&encode(&request).unwrap()).unwrap().operation, Operation::ReviewRecovery));
    }
}
