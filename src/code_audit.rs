//! Native and WOW64 ntdll audit against signed files, with actual module bases.
//! Memory is never modified. A matching prefix is scoped evidence, not a verdict
//! about the rest of a module or the safety of a process.
use crate::findings::{Confidence, Coverage, Finding, ScanReport, Severity, sort_findings};
use crate::integrity_monitor::{self, HookJump, HookOwner, decode_hook, diff_runs, grade_hook_owner, hook_owner, read_process_memory};
use crate::pe::{Export, PeImage, Relocation, unrelocate};
use crate::process_inventory::{KnownDirs, classify_path};
use crate::signature::{SignatureCache, SignatureInfo, SignatureState};
use crate::system::{self, ProcessIdentity};
use crate::winutil::{OwnedHandle, dos_devices, hex, now_unix};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::time::Instant;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

struct Reference { bytes: Vec<u8>, path: String }
fn reference(path: String, cache: &mut SignatureCache) -> Result<Reference, String> {
    let sig = cache.get(&path).ok_or("Reference signature is unreadable")?;
    if sig.state != SignatureState::Valid || !sig.signer.starts_with("Microsoft") {
        return Err(format!("Reference does not verify as a Microsoft file: {path}"));
    }
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    if bytes.len() > 32 * 1024 * 1024 { return Err("Reference image exceeds the safety bound".into()); }
    PeImage::parse(&bytes)?;
    Ok(Reference { bytes, path })
}

pub fn decode_for_arch(code: &[u8], address: u64, is_64: bool) -> Option<HookJump> {
    if is_64 { return decode_hook(code, address); }
    match code {
        [0xFF, 0x25, a, b, c, d, ..] => Some(HookJump::Indirect(u32::from_le_bytes([*a, *b, *c, *d]) as u64)),
        [op @ 0xB8..=0xBF, a, b, c, d, 0xFF, jump, ..] if *jump == 0xE0 + (op - 0xB8) =>
            Some(HookJump::Direct(u32::from_le_bytes([*a, *b, *c, *d]) as u64)),
        _ => decode_hook(code, address).map(|jump| match jump {
            HookJump::Direct(value) => HookJump::Direct(value & 0xFFFF_FFFF),
            HookJump::Indirect(value) => HookJump::Indirect(value & 0xFFFF_FFFF),
        }),
    }
}

fn resolve(process: HANDLE, jump: HookJump, is_64: bool) -> Option<u64> {
    match jump {
        HookJump::Direct(value) => Some(value),
        HookJump::Indirect(pointer) => {
            let width = if is_64 { 8 } else { 4 };
            let (bytes, bad) = read_process_memory(process, pointer as usize, width);
            if !bad.is_empty() { return None; }
            Some(if is_64 { u64::from_le_bytes(bytes.try_into().ok()?) } else { u32::from_le_bytes(bytes.try_into().ok()?) as u64 })
        }
    }
}

fn appended_image_target(process: HANDLE, base: usize, image_size: u32, target: i64) -> bool {
    if target < i64::from(image_size) || target > i64::from(image_size) + 16 * 1024 * 1024 { return false; }
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let found = unsafe { VirtualQueryEx(process, (base + target as usize) as *const _, &mut info, std::mem::size_of_val(&info)) };
    found != 0 && info.AllocationBase as usize == base && info.Type == MEM_IMAGE && info.State == MEM_COMMIT
        && matches!(info.Protect & 0xFF, PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefixState { Matches, Differs, NotChecked }

/// A bounded streaming read avoids loading entire large EXEs just to inspect a
/// 64-byte target. Relocation data is bounded and normalized on the memory copy.
pub fn compare_prefix(file: &mut File, memory: &[u8], rva: u32, delta: u64) -> Result<PrefixState, String> {
    let length = file.metadata().map_err(|e| e.to_string())?.len();
    file.rewind().map_err(|e| e.to_string())?;
    let mut header = vec![0; length.min(65536) as usize];
    file.read_exact(&mut header).map_err(|e| e.to_string())?;
    let pe = PeImage::parse(&header)?;
    let section = pe.executable_sections().find(|s| rva >= s.virtual_address
        && u64::from(rva) + memory.len() as u64 <= u64::from(s.virtual_address) + u64::from(s.comparable_len()))
        .ok_or("Target prefix is outside file-backed executable code")?;
    let offset = u64::from(section.raw_offset) + u64::from(rva - section.virtual_address);
    if offset + memory.len() as u64 > length { return Err("Target prefix exceeds the file".into()); }
    let mut expected = vec![0; memory.len()];
    file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    file.read_exact(&mut expected).map_err(|e| e.to_string())?;
    let mut relocations = Vec::new();
    if delta != 0 && let Some((table_rva, size)) = pe.directory(5) {
        if size > 16 * 1024 * 1024 { return Err("Relocation table exceeds the safety bound".into()); }
        let offset = pe.rva_to_offset(table_rva).ok_or("Invalid relocation address")? as u64;
        if offset + size as u64 > length { return Err("Relocation table exceeds the file".into()); }
        let mut table = vec![0; size as usize];
        file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
        file.read_exact(&mut table).map_err(|e| e.to_string())?;
        let mut unknown = false;
        crate::pe::relocation_blocks(&table, |address, kind| match kind {
            0 => {}, 3 => relocations.push(Relocation { rva: address, width: 4 }),
            10 => relocations.push(Relocation { rva: address, width: 8 }), _ => unknown = true,
        })?;
        if unknown { return Err("Unsupported relocation type in target file".into()); }
        relocations.sort_by_key(|r| r.rva);
        if relocations.iter().any(|r| r.rva < rva && u64::from(r.rva) + u64::from(r.width) > u64::from(rva)) {
            return Err("A relocation crosses the sampled prefix boundary".into());
        }
    }
    let mut normalized = memory.to_vec();
    if unrelocate(&mut normalized, rva, &relocations, delta) != 0 { return Err("A relocation crosses the prefix boundary".into()); }
    Ok(if normalized == expected { PrefixState::Matches } else { PrefixState::Differs })
}

fn target_prefix(process: HANDLE, address: u64, path: &str) -> (PrefixState, String) {
    let result = (|| {
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { VirtualQueryEx(process, address as *const _, &mut info, std::mem::size_of_val(&info)) } == 0 { return Err("Target memory could not be queried".into()); }
        let rva = address.checked_sub(info.AllocationBase as u64).and_then(|v| u32::try_from(v).ok()).ok_or("Target RVA is invalid")?;
        let (memory, bad) = read_process_memory(process, address as usize, 64);
        if !bad.is_empty() { return Err("Target prefix is partially unreadable".into()); }
        let mut file = File::open(path).map_err(|e| e.to_string())?;
        let mut header = vec![0; 4096];
        file.read_exact(&mut header).map_err(|e| e.to_string())?;
        let preferred = PeImage::parse(&header)?.image_base;
        compare_prefix(&mut file, &memory, rva, (info.AllocationBase as u64).wrapping_sub(preferred))
    })();
    match result {
        Ok(PrefixState::Matches) => (PrefixState::Matches, "The first 64 target bytes match the file after relocation normalization".into()),
        Ok(PrefixState::Differs) => (PrefixState::Differs, "The first 64 target bytes DIFFER from the file after relocation normalization".into()),
        _ => (PrefixState::NotChecked, format!("Target prefix not checked: {}", result.err().unwrap_or_else(|| "unsupported target".into()))),
    }
}

pub fn scan(processes: &[(u32, String)], cache: &mut SignatureCache, dirs: &KnownDirs) -> ScanReport {
    cache.begin_scan();
    let started = Instant::now();
    let mut findings = Vec::new();
    let mut coverage = Coverage { total: processes.len(), ..Default::default() };
    let windows = crate::winutil::windows_directory().unwrap_or_else(|| r"C:\Windows".into());
    let mut references = Vec::new();
    for path in [format!(r"{windows}\System32\ntdll.dll"), format!(r"{windows}\SysWOW64\ntdll.dll")] {
        if !std::path::Path::new(&path).exists() { continue; }
        match reference(path, cache) {
            Ok(reference) => references.push(reference),
            Err(error) => findings.push(Finding::new(integrity_monitor::SWEEP_MODULE, Severity::High, "ntdll reference", "Signed reference unavailable").detail(error)),
        }
    }
    let devices = dos_devices();
    let (mut modified, mut native, mut wow64) = (0, 0, 0);
    for (pid, name) in processes {
        if matches!(*pid, 0 | 4) || *pid == std::process::id() { coverage.excluded += 1; continue; }
        let Ok((path, Some(created))) = crate::process_inventory::image_path(*pid) else { coverage.unreadable += 1; continue; };
        if system::is_credential_store(&path) { coverage.excluded += 1; continue; }
        let identity = ProcessIdentity { pid: *pid, creation_time: created };
        let modules = match system::process_modules(&identity) { Ok(modules) => modules, Err(_) => { coverage.unreadable += 1; continue; } };
        let mut handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, *pid) };
        if handle.is_null() { handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, *pid) }; }
        if handle.is_null() { coverage.unreadable += 1; continue; }
        let process = OwnedHandle(handle);
        let mut partial = false;
        let mut checked = false;
        let mut any_change = false;
        let subject = format!("pid {pid} {name}");
        let mut signatures: HashMap<String, Option<SignatureInfo>> = HashMap::new();
        let mut groups: HashMap<(String, Severity, String), (Finding, Vec<String>)> = HashMap::new();
        for module in modules.iter().filter(|m| m.name.eq_ignore_ascii_case("ntdll.dll")) {
            let (header, bad) = read_process_memory(process.0, module.base_address, 4096);
            let Ok(remote) = PeImage::parse_mapped(&header) else { partial = true; continue; };
            if !bad.is_empty() { partial = true; continue; }
            let Some(reference) = references.iter().find(|r| PeImage::parse(&r.bytes).is_ok_and(|p| p.identity == remote.identity)) else { partial = true; continue; };
            let pe = PeImage::parse(&reference.bytes).expect("validated reference");
            let Ok((relocations, unknown)) = pe.relocations() else { partial = true; continue; };
            if unknown != 0 { partial = true; continue; }
            let Ok((overrides, unsupported)) = pe.function_overrides() else { partial = true; continue; };
            if unsupported != 0 { partial = true; }
            let exports = pe.exports().unwrap_or_default();
            if pe.is_64 { native += 1; } else { wow64 += 1; }
            checked = true;
            let mut undecoded = 0;
            for section in pe.executable_sections() {
                let Ok(expected) = pe.section_bytes(section) else { partial = true; continue; };
                let base = module.base_address;
                let (mut memory, bad) = read_process_memory(process.0, base + section.virtual_address as usize, expected.len());
                partial |= !bad.is_empty();
                if unrelocate(&mut memory, section.virtual_address, &relocations, (base as u64).wrapping_sub(pe.image_base)) != 0 { partial = true; }
                for (at, length) in bad {
                    let end = (at + length).min(memory.len());
                    if at < end { memory[at..end].copy_from_slice(&expected[at..end]); }
                }
                for site in overrides.iter().filter(|site| site.site_rva >= section.virtual_address) {
                    let at = (site.site_rva - section.virtual_address) as usize;
                    let Some(bytes) = memory.get(at..at.saturating_add(4)) else { continue; };
                    let target = i64::from(site.site_rva) + 4 + i64::from(i32::from_le_bytes(bytes.try_into().unwrap()));
                    let original = expected.get(at..at + 4).map(|b| i64::from(site.site_rva) + 4 + i64::from(i32::from_le_bytes(b.try_into().unwrap())));
                    if original == Some(target) || target == i64::from(site.original_rva) || site.targets.iter().any(|r| i64::from(*r) == target)
                        || appended_image_target(process.0, base, pe.identity.size_of_image, target) {
                        memory[at..at + 4].copy_from_slice(&expected[at..at + 4]);
                    }
                }
                for run in diff_runs(expected, &memory, 8).into_iter().take(256) {
                    any_change = true;
                    let rva = section.virtual_address + run.start as u32;
                    let entry = exports.iter().rev().find(|e| e.rva >= section.virtual_address && e.rva <= rva && rva - e.rva < 16);
                    let entry_rva = entry.map_or(rva, |e| e.rva);
                    let function = export_label(&exports, rva);
                    let target = memory.get((entry_rva - section.virtual_address) as usize..)
                        .and_then(|code| decode_for_arch(code, base as u64 + u64::from(entry_rva), pe.is_64))
                        .and_then(|jump| resolve(process.0, jump, pe.is_64));
                    let Some(target) = target else {
                        undecoded += 1;
                        if undecoded <= 8 {
                            let mut finding = Finding::new(integrity_monitor::SWEEP_MODULE, Severity::Medium, &subject, format!("ntdll code differs at {function} (not a recognisable jump)"))
                                .detail(format!("Compared with signed {} using the process's actual module base", reference.path))
                                .bytes(u64::from(rva), hex(&expected[run.start..run.end.min(run.start + 32)]), hex(&memory[run.start..run.end.min(run.start + 32)]));
                            finding.limitations.push("A code difference is not proof of malware; legitimate instrumentation can also modify code".into());
                            findings.push(finding);
                        }
                        continue;
                    };
                    let owner = hook_owner(process.0, target, &devices);
                    let (class, signature, evidence) = match &owner {
                        HookOwner::Image(file) => {
                            let signature = signatures.entry(file.to_lowercase()).or_insert_with(|| cache.get(file)).clone();
                            (Some(classify_path(file, dirs)), signature, target_prefix(process.0, target, file))
                        }
                        _ => (None, None, (PrefixState::NotChecked, "No file-backed target prefix is available".into())),
                    };
                    let (mut severity, label, reason) = grade_hook_owner(&owner, Some(&path), class, signature.as_ref());
                    if evidence.0 == PrefixState::Differs { severity = Severity::High; }
                    let key = (label.clone(), severity, evidence.1.clone());
                    let group = groups.entry(key).or_insert_with(|| {
                        let mut finding = Finding::new(integrity_monitor::SWEEP_MODULE, severity, &subject, format!("ntdll functions redirected into {label}"))
                            .detail(format!("{reason}. {}. First target 0x{target:X}.", evidence.1))
                            .bytes(u64::from(rva), hex(&expected[run.start..run.end.min(run.start + 32)]), hex(&memory[run.start..run.end.min(run.start + 32)]));
                        finding.confidence = Confidence::DirectObservation;
                        finding.limitations.push("Only a 64-byte prefix of each resolved target was sampled; matching bytes and signatures do not establish that the whole process is safe".into());
                        (finding, Vec::new())
                    });
                    if group.1.len() < 24 { group.1.push(function); }
                }
            }
        }
        if any_change { modified += 1; }
        for (_, (mut finding, functions)) in groups { finding.detail.push_str(&format!(" Functions: {}", functions.join(", "))); findings.push(finding); }
        if !checked { coverage.unsupported += 1; }
        else if partial { coverage.partial += 1; }
        else { coverage.checked += 1; }
    }
    let compared = coverage.checked + coverage.partial;
    let summary = format!("ntdll sweep: {compared} processes compared, {modified} modified; {} complete, {} partial, {} not readable, {} excluded (including lsass), {} unsupported; {native} native and {wow64} WOW64 images", coverage.checked, coverage.partial, coverage.unreadable, coverage.excluded, coverage.unsupported);
    findings.push(Finding::new(integrity_monitor::SWEEP_MODULE, Severity::Info, "process snapshot", "ntdll sweep summary").detail(&summary));
    sort_findings(&mut findings);
    ScanReport { coverage: Some(coverage), kind: integrity_monitor::SWEEP_KIND.into(), scanned_unix: now_unix(), duration_ms: started.elapsed().as_millis(), summary, findings }
}

fn export_label(exports: &[Export], rva: u32) -> String {
    exports.iter().rev().find(|e| e.rva <= rva).map_or_else(|| format!("RVA 0x{rva:X}"), |e| format!("{}+0x{:X}", e.name, rva - e.rva))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn x86_absolute_indirect_jumps_are_not_decoded_as_rip_relative() {
        let code = [0xFF, 0x25, 0x78, 0x56, 0x34, 0x12];
        assert_eq!(decode_for_arch(&code, 0x70000000, false), Some(HookJump::Indirect(0x12345678)));
        assert_ne!(decode_for_arch(&code, 0x70000000, true), Some(HookJump::Indirect(0x12345678)));
        assert_eq!(decode_for_arch(&[0xB8, 1, 2, 3, 4, 0xFF, 0xE0], 0, false), Some(HookJump::Direct(0x04030201)));
    }

    #[test]
    fn target_prefix_detects_changes_and_normalizes_loader_relocations() {
        let root = crate::storage::tests::scratch_dir("target-prefix");
        std::fs::create_dir_all(&root).unwrap();
        let bytes = crate::pe::tests::sample_pe();
        let pe = PeImage::parse(&bytes).unwrap();
        let section = pe.executable_sections().next().unwrap();
        let mut memory = pe.section_bytes(section).unwrap().to_vec();
        let path = root.join("fixture.dll");
        std::fs::write(&path, bytes.clone()).unwrap();
        let mut file = File::open(&path).unwrap();
        assert_eq!(compare_prefix(&mut file, &memory, 0x1000, 0).unwrap(), PrefixState::Matches);
        memory[0] ^= 1;
        assert_eq!(compare_prefix(&mut file, &memory, 0x1000, 0).unwrap(), PrefixState::Differs);
        memory[0] ^= 1;
        let delta = 0x10000000;
        let address = u64::from_le_bytes(memory[0x10..0x18].try_into().unwrap()).wrapping_add(delta);
        memory[0x10..0x18].copy_from_slice(&address.to_le_bytes());
        assert_eq!(compare_prefix(&mut file, &memory, 0x1000, delta).unwrap(), PrefixState::Matches);
        assert!(compare_prefix(&mut file, &memory[0x11..0x12], 0x1011, delta).is_err());
        drop(file);
        std::fs::remove_dir_all(root).unwrap();
    }
}
