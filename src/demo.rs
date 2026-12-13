//! Demo mode (`--demo`): the dashboard runs on made-up processes, services,
//! drivers, startup entries, connections and findings, for screenshots and
//! walkthroughs. Nothing on the PC is listed or scanned for the tables, and
//! actions are refused, so no real process, service or file is ever touched.
//! The user, computer name and paths are invented; none come from this PC.

use crate::findings::{Coverage, Finding, ScanReport, Severity, sort_findings};
use crate::integrity_monitor::{self, IntegrityReport};
use crate::inventory::{
    AutorunInfo, ConnectionTraffic, FileDetails, ModuleInfo, NetworkConnection, ProcessDetails, ProcessIdentity, ProcessInfo,
    ProcessSnapshot, ServiceInfo, SystemInventory,
};
use crate::process_inventory::{self, PathClass, ProcessRecord, ProcessReport};
use crate::signature::{SignatureInfo, SignatureState};
use crate::startup_control::{Hive, RUN, RUN32, STARTUP_FOLDER, Switch};
use crate::winutil::now_unix;
use crate::{module_audit, persistence_audit};

/// Set to `1` (by `--demo`) to run the dashboard on demo data.
pub const ENV: &str = "NTSENTRY_DEMO";

pub fn enabled() -> bool {
    std::env::var_os(ENV).is_some_and(|v| v == "1")
}

const USER: &str = "DEMO-PC\\demo";
const SYSTEM: &str = "NT AUTHORITY\\SYSTEM";
const LOCAL_SERVICE: &str = "NT AUTHORITY\\LOCAL SERVICE";
const NETWORK_SERVICE: &str = "NT AUTHORITY\\NETWORK SERVICE";
const DWM: &str = "Window Manager\\DWM-1";
const MS: &str = "Microsoft Windows";
const MS_CORP: &str = "Microsoft Corporation";

/// Signature of a demo image.
#[derive(Clone, Copy)]
enum Sig {
    Valid(&'static str),
    Unsigned,
}

struct Proc {
    pid: u32,
    parent: u32,
    name: &'static str,
    path: &'static str,
    user: &'static str,
    session: u32,
    /// Typical CPU %, varied a little on each refresh.
    cpu: f64,
    memory_mb: f64,
    threads: u32,
    /// Seconds since this process started.
    age: u64,
    args: &'static str,
    sig: Sig,
    description: &'static str,
    company: &'static str,
    version: &'static str,
}

/// One row of the demo process table, kept positional so the table reads as one.
#[allow(clippy::too_many_arguments)]
const fn p(
    pid: u32,
    parent: u32,
    name: &'static str,
    path: &'static str,
    user: &'static str,
    cpu: f64,
    memory_mb: f64,
    threads: u32,
    age: u64,
) -> Proc {
    Proc {
        pid,
        parent,
        name,
        path,
        user,
        session: 0,
        cpu,
        memory_mb,
        threads,
        age,
        args: "",
        sig: Sig::Valid(MS),
        description: "",
        company: MS_CORP,
        version: "10.0.26100.2894",
    }
}

impl Proc {
    const fn session(mut self, session: u32) -> Self {
        self.session = session;
        self
    }
    const fn args(mut self, args: &'static str) -> Self {
        self.args = args;
        self
    }
    const fn sig(mut self, sig: Sig) -> Self {
        self.sig = sig;
        self
    }
    const fn about(mut self, description: &'static str, company: &'static str, version: &'static str) -> Self {
        self.description = description;
        self.company = company;
        self.version = version;
        self
    }
}

const BOOT: u64 = 6 * 3600 + 25 * 60;

fn processes() -> Vec<Proc> {
    let svchost = "C:\\Windows\\System32\\svchost.exe";
    let edge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
    let discord = "C:\\Users\\demo\\AppData\\Local\\Discord\\app-1.0.9183\\Discord.exe";
    vec![
        p(0, 0, "System Idle Process", "", SYSTEM, 0.0, 0.0, 16, BOOT),
        p(4, 0, "System", "", SYSTEM, 0.3, 0.1, 238, BOOT),
        p(148, 4, "Registry", "", SYSTEM, 0.0, 58.2, 4, BOOT),
        p(512, 4, "smss.exe", "C:\\Windows\\System32\\smss.exe", SYSTEM, 0.0, 1.1, 2, BOOT)
            .about("Windows Session Manager", MS_CORP, "10.0.26100.1"),
        p(704, 692, "csrss.exe", "C:\\Windows\\System32\\csrss.exe", SYSTEM, 0.0, 5.6, 12, BOOT - 2)
            .about("Client Server Runtime Process", MS_CORP, "10.0.26100.1"),
        p(788, 692, "wininit.exe", "C:\\Windows\\System32\\wininit.exe", SYSTEM, 0.0, 6.8, 3, BOOT - 2)
            .about("Windows Start-Up Application", MS_CORP, "10.0.26100.1"),
        p(812, 796, "csrss.exe", "C:\\Windows\\System32\\csrss.exe", SYSTEM, 0.1, 6.9, 14, BOOT - 2)
            .session(1)
            .about("Client Server Runtime Process", MS_CORP, "10.0.26100.1"),
        p(896, 788, "services.exe", "C:\\Windows\\System32\\services.exe", SYSTEM, 0.0, 11.4, 8, BOOT - 3)
            .about("Services and Controller app", MS_CORP, "10.0.26100.2894"),
        p(912, 788, "lsass.exe", "C:\\Windows\\System32\\lsass.exe", SYSTEM, 0.0, 24.7, 11, BOOT - 3)
            .about("Local Security Authority Process", MS_CORP, "10.0.26100.2894"),
        p(1004, 796, "winlogon.exe", "C:\\Windows\\System32\\winlogon.exe", SYSTEM, 0.0, 12.1, 5, BOOT - 2)
            .session(1)
            .about("Windows Logon Application", MS_CORP, "10.0.26100.2894"),
        p(1100, 896, "svchost.exe", svchost, SYSTEM, 0.1, 31.8, 22, BOOT - 4)
            .args(" -k DcomLaunch -p")
            .about("Host Process for Windows Services", MS_CORP, "10.0.26100.1882"),
        p(1188, 896, "svchost.exe", svchost, NETWORK_SERVICE, 0.0, 14.6, 13, BOOT - 4)
            .args(" -k RPCSS -p")
            .about("Host Process for Windows Services", MS_CORP, "10.0.26100.1882"),
        p(1364, 896, "svchost.exe", svchost, SYSTEM, 0.2, 52.3, 41, BOOT - 4)
            .args(" -k netsvcs -p")
            .about("Host Process for Windows Services", MS_CORP, "10.0.26100.1882"),
        p(1420, 896, "svchost.exe", svchost, LOCAL_SERVICE, 0.0, 18.9, 17, BOOT - 4)
            .args(" -k LocalServiceNetworkRestricted -p")
            .about("Host Process for Windows Services", MS_CORP, "10.0.26100.1882"),
        p(1592, 1004, "dwm.exe", "C:\\Windows\\System32\\dwm.exe", DWM, 1.4, 96.5, 19, BOOT - 2)
            .session(1)
            .about("Desktop Window Manager", MS_CORP, "10.0.26100.2894"),
        p(2210, 896, "spoolsv.exe", "C:\\Windows\\System32\\spoolsv.exe", SYSTEM, 0.0, 9.3, 9, BOOT - 6)
            .about("Spooler SubSystem App", MS_CORP, "10.0.26100.2894"),
        p(
            2480,
            896,
            "MsMpEng.exe",
            "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25010.11-0\\MsMpEng.exe",
            SYSTEM,
            0.6,
            212.4,
            38,
            BOOT - 7,
        )
        .about("Antimalware Service Executable", MS_CORP, "4.18.25010.11"),
        p(2650, 896, "edgeupdate.exe", "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe", SYSTEM, 0.0, 3.4, 4, BOOT - 9)
            .sig(Sig::Valid(MS_CORP))
            .about("Microsoft Edge Update", MS_CORP, "1.3.195.43"),
        p(2904, 896, "steamservice.exe", "C:\\Program Files (x86)\\Common Files\\Steam\\steamservice.exe", SYSTEM, 0.0, 4.2, 6, BOOT - 9)
            .sig(Sig::Valid("Valve Corp."))
            .about("Steam Client Service", "Valve Corporation", "10.85.93.17"),
        p(3120, 1100, "SearchHost.exe", "C:\\Windows\\SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\SearchHost.exe", USER, 0.0, 88.1, 34, BOOT - 40)
            .session(1)
            .about("Search host", MS_CORP, "2125.18100.0.0"),
        p(3384, 1100, "RuntimeBroker.exe", "C:\\Windows\\System32\\RuntimeBroker.exe", USER, 0.0, 7.7, 5, BOOT - 41)
            .session(1)
            .about("Runtime Broker", MS_CORP, "10.0.26100.2894"),
        p(4012, 3988, "explorer.exe", "C:\\Windows\\explorer.exe", USER, 0.4, 142.6, 87, BOOT - 30)
            .session(1)
            .about("Windows Explorer", MS_CORP, "10.0.26100.2894"),
        p(4380, 4012, "msedge.exe", edge, USER, 1.8, 186.3, 52, 5 * 3600)
            .session(1)
            .sig(Sig::Valid(MS_CORP))
            .about("Microsoft Edge", MS_CORP, "131.0.2903.112"),
        p(4416, 4380, "msedge.exe", edge, USER, 0.1, 22.0, 9, 5 * 3600)
            .session(1)
            .args(" --type=gpu-process")
            .sig(Sig::Valid(MS_CORP))
            .about("Microsoft Edge", MS_CORP, "131.0.2903.112"),
        p(4452, 4380, "msedge.exe", edge, USER, 0.0, 31.4, 11, 5 * 3600)
            .session(1)
            .args(" --type=utility --utility-sub-type=network.mojom.NetworkService")
            .sig(Sig::Valid(MS_CORP))
            .about("Microsoft Edge", MS_CORP, "131.0.2903.112"),
        p(4630, 4380, "msedge.exe", edge, USER, 2.6, 244.9, 21, 2 * 3600)
            .session(1)
            .args(" --type=renderer")
            .sig(Sig::Valid(MS_CORP))
            .about("Microsoft Edge", MS_CORP, "131.0.2903.112"),
        p(4702, 4380, "msedge.exe", edge, USER, 0.3, 97.2, 18, 3100)
            .session(1)
            .args(" --type=renderer")
            .sig(Sig::Valid(MS_CORP))
            .about("Microsoft Edge", MS_CORP, "131.0.2903.112"),
        p(5120, 4012, "notepad.exe", "C:\\Windows\\System32\\notepad.exe", USER, 0.0, 14.5, 7, 4100)
            .session(1)
            .about("Notepad", MS_CORP, "11.2410.21.0"),
        p(
            5244,
            4012,
            "mspaint.exe",
            "C:\\Program Files\\WindowsApps\\Microsoft.Paint_11.2410.28.0_x64__8wekyb3d8bbwe\\PaintApp\\mspaint.exe",
            USER,
            0.0,
            61.0,
            16,
            2700,
        )
        .session(1)
        .sig(Sig::Valid(MS_CORP))
        .about("Paint", MS_CORP, "11.2410.28.0"),
        p(
            5390,
            1100,
            "CalculatorApp.exe",
            "C:\\Program Files\\WindowsApps\\Microsoft.WindowsCalculator_11.2411.1.0_x64__8wekyb3d8bbwe\\CalculatorApp.exe",
            USER,
            0.0,
            38.6,
            19,
            1500,
        )
        .session(1)
        .sig(Sig::Valid(MS_CORP))
        .about("Calculator", MS_CORP, "11.2411.1.0"),
        p(5602, 4012, "Spotify.exe", "C:\\Users\\demo\\AppData\\Roaming\\Spotify\\Spotify.exe", USER, 0.9, 168.2, 44, 5 * 3600 + 900)
            .session(1)
            .sig(Sig::Valid("Spotify AB"))
            .about("Spotify", "Spotify Ltd", "1.2.52.442"),
        p(5730, 4012, "Discord.exe", discord, USER, 0.4, 121.7, 39, 6 * 3600)
            .session(1)
            .sig(Sig::Valid("Discord Inc."))
            .about("Discord", "Discord Inc.", "1.0.9183"),
        p(5786, 5730, "Discord.exe", discord, USER, 0.7, 203.5, 27, 6 * 3600)
            .session(1)
            .args(" --type=renderer")
            .sig(Sig::Valid("Discord Inc."))
            .about("Discord", "Discord Inc.", "1.0.9183"),
        p(5904, 4012, "steam.exe", "C:\\Program Files (x86)\\Steam\\steam.exe", USER, 0.2, 96.0, 71, 6 * 3600)
            .session(1)
            .sig(Sig::Valid("Valve Corp."))
            .about("Steam", "Valve Corporation", "10.85.93.17"),
        p(6120, 4012, "Code.exe", "C:\\Users\\demo\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe", USER, 1.1, 274.3, 33, 3 * 3600)
            .session(1)
            .sig(Sig::Valid(MS_CORP))
            .about("Visual Studio Code", MS_CORP, "1.96.2"),
        p(6388, 4012, "vlc.exe", "C:\\Program Files\\VideoLAN\\VLC\\vlc.exe", USER, 3.2, 58.4, 24, 1900)
            .session(1)
            .sig(Sig::Valid("VideoLAN"))
            .about("VLC media player", "VideoLAN", "3.0.21"),
        p(6544, 4012, "obs64.exe", "C:\\Program Files\\obs-studio\\bin\\64bit\\obs64.exe", USER, 4.8, 312.9, 58, 2400)
            .session(1)
            .sig(Sig::Valid("OBS Project"))
            .about("OBS Studio", "OBS Project", "31.0.1"),
        p(6900, 4012, "WINWORD.EXE", "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", USER, 0.2, 187.0, 41, 1300)
            .session(1)
            .sig(Sig::Valid(MS_CORP))
            .about("Microsoft Word", MS_CORP, "16.0.18227.20162"),
        p(7010, 4012, "7zFM.exe", "C:\\Program Files\\7-Zip\\7zFM.exe", USER, 0.0, 9.8, 4, 900)
            .session(1)
            .sig(Sig::Unsigned)
            .about("7-Zip File Manager", "Igor Pavlov", "24.09"),
        p(7480, 6900, "powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", USER, 0.1, 64.3, 13, 1250)
            .session(1)
            .args(" -NoProfile -WindowStyle Hidden -EncodedCommand JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=")
            .about("Windows PowerShell", MS_CORP, "10.0.26100.1882"),
        p(7788, 4380, "tool_helper.exe", "C:\\Users\\demo\\Downloads\\tool_helper.exe", USER, 0.5, 18.6, 6, 1100)
            .session(1)
            .sig(Sig::Unsigned)
            .about("Tool Helper", "", "1.0.0.0"),
        p(8012, 4012, "ntsentry.exe", "C:\\Tools\\NtSentry\\ntsentry.exe", USER, 0.6, 72.1, 14, 600)
            .session(1)
            .sig(Sig::Unsigned)
            .about("NtSentry AIO Process Viewer V3", "", "3.0.0"),
    ]
}

/// FILETIME ticks for `age` seconds before now.
fn filetime(age: u64) -> u64 {
    (now_unix().saturating_sub(age) + 11_644_473_600) * 10_000_000
}

fn command_line(p: &Proc) -> String {
    if p.path.is_empty() {
        String::new()
    } else if p.args.is_empty() {
        format!("\"{}\"", p.path)
    } else {
        format!("\"{}\"{}", p.path, p.args)
    }
}

/// Repeatable jitter so the live view moves between refreshes.
fn jitter(tick: u64, pid: u32) -> f64 {
    let mut x = tick.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(pid as u64 * 1_442_695_040_888_963_407);
    x ^= x >> 33;
    (x % 1000) as f64 / 1000.0
}

/// The live process list, as the Processes tab refresh would return it.
pub fn snapshot(tick: u64) -> ProcessSnapshot {
    let list = processes();
    let processes: Vec<ProcessInfo> = list
        .iter()
        .map(|p| {
            let wobble = jitter(tick, p.pid);
            let cpu = if p.cpu == 0.0 { if wobble > 0.93 { 0.1 } else { 0.0 } } else { (p.cpu * (0.6 + 0.8 * wobble)).max(0.0) };
            let memory = p.memory_mb * (0.99 + 0.02 * wobble);
            ProcessInfo {
                identity: ProcessIdentity { pid: p.pid, creation_time: if p.pid == 0 { 0 } else { filetime(p.age) } },
                parent_pid: p.parent,
                name: p.name.into(),
                path: p.path.into(),
                cpu_percent: (cpu * 10.0).round() / 10.0,
                memory_bytes: (memory * 1024.0 * 1024.0) as u64,
                thread_count: p.threads,
                session_id: p.session,
                priority_class: 0x20,
                is_critical: matches!(p.name, "System" | "smss.exe" | "csrss.exe" | "wininit.exe" | "services.exe" | "lsass.exe"),
                accessible: true,
                user: p.user.into(),
                command_line: command_line(p),
            }
        })
        .collect();
    let used: f64 = processes.iter().map(|p| p.cpu_percent).sum();
    let thread_count = processes.iter().map(|p| p.thread_count).sum();
    let total = 32u64 * 1024 * 1024 * 1024;
    ProcessSnapshot {
        cpu_percent: used.min(100.0),
        memory_total_bytes: total,
        memory_available_bytes: total - (11_800 + (jitter(tick, 1) * 200.0) as u64) * 1024 * 1024,
        process_count: processes.len() as u32,
        thread_count,
        processes,
    }
}

fn signature(sig: Sig) -> SignatureInfo {
    match sig {
        Sig::Valid(signer) => SignatureInfo { state: SignatureState::Valid, signer: signer.into(), via_catalog: signer == MS, status_code: 0 },
        Sig::Unsigned => SignatureInfo { state: SignatureState::Unsigned, signer: String::new(), via_catalog: false, status_code: 0x800B_0100u32 as i32 },
    }
}

fn path_class(path: &str) -> Option<PathClass> {
    let lower = path.to_lowercase();
    Some(if path.is_empty() {
        return None;
    } else if lower.starts_with("c:\\windows\\") {
        PathClass::Windows
    } else if lower.starts_with("c:\\program files") {
        PathClass::ProgramFiles
    } else if lower.contains("\\downloads\\") || lower.contains("\\temp\\") {
        PathClass::TempOrDownloads
    } else if lower.starts_with("c:\\users\\") || lower.starts_with("c:\\programdata\\") {
        PathClass::UserWritable
    } else {
        PathClass::Other
    })
}

/// The process scan: signatures, locations and parent checks for the demo processes.
pub fn process_report() -> ProcessReport {
    let list = processes();
    let pid_of = |name: &str| list.iter().find(|p| p.name == name).map(|p| p.pid).unwrap_or(0);
    let subject = |name: &str| format!("pid {} {name}", pid_of(name));
    let process_module = process_inventory::MODULE;
    let mut findings = vec![
        Finding::new(process_module, Severity::High, subject("tool_helper.exe"), "Unsigned image running from a temp/download folder")
            .detail("C:\\Users\\demo\\Downloads\\tool_helper.exe")
            .file("C:\\Users\\demo\\Downloads\\tool_helper.exe"),
        Finding::new(process_module, Severity::High, subject("powershell.exe"), "Office application winword.exe started powershell.exe").detail(
            "Parent: pid 6900 WINWORD.EXE (C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE). Child: \
             C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe. The parent started before the child, so it is the real parent.",
        ),
        Finding::new(process_module, Severity::Low, subject("7zFM.exe"), "Unsigned image").detail("C:\\Program Files\\7-Zip\\7zFM.exe"),
        Finding::new(process_module, Severity::Low, subject("ntsentry.exe"), "Unsigned image").detail("C:\\Tools\\NtSentry\\ntsentry.exe"),
    ];
    let processes: Vec<ProcessRecord> = list
        .iter()
        .map(|p| {
            let worst = findings.iter().filter(|f| f.pid() == Some(p.pid)).map(|f| f.severity).max();
            ProcessRecord {
                pid: p.pid,
                parent_pid: p.parent,
                name: p.name.into(),
                path: (!p.path.is_empty()).then(|| p.path.to_string()),
                path_error: p.path.is_empty().then(|| "Not a file-backed process".to_string()),
                path_class: path_class(p.path),
                signature: (!p.path.is_empty()).then(|| signature(p.sig)),
                created_filetime: (p.pid != 0).then(|| filetime(p.age)),
                max_severity: worst,
            }
        })
        .collect();
    findings.push(Finding::new(process_module, Severity::Info, "process snapshot", "Process inventory summary").detail(format!(
        "{} processes, 0 without an accessible image path (run as administrator for more), 31 signature results reused.",
        processes.len()
    )));
    sort_findings(&mut findings);
    ProcessReport { scanned_unix: now_unix(), duration_ms: 412, processes, findings, inaccessible: 0, signature_cache_hits: 31 }
}

pub fn integrity_report() -> IntegrityReport {
    let path = "C:\\Windows\\System32\\ntdll.dll";
    let sha = "9f2c61d4be0a7e8335c1a0f4d27b6e90c8a5f13e7d4b2a6c90e1f3b85d7a4c21";
    let base = 0x7FFA_3C3E_0000u64;
    let sig = SignatureInfo { state: SignatureState::Valid, signer: MS.into(), via_catalog: true, status_code: 0 };
    let sections = vec![".text".to_string(), "RT".to_string(), ".rdata".to_string()];
    let summary = Finding::new(integrity_monitor::MODULE, Severity::Info, "ntdll.dll", "Integrity scan summary").detail(format!(
        "{path} sha256 {sha}; signature: {}; loaded {path} at 0x{base:X}; sections: {}; disk-vs-memory runs: 0; deviations from baseline: 0.",
        sig.summary(),
        sections.join(", ")
    ));
    IntegrityReport {
        scanned_unix: now_unix(),
        duration_ms: 38,
        ntdll_path: path.into(),
        file_size: 2_514_400,
        file_sha256: sha.into(),
        signature: Some(sig),
        loaded_base: Some(base),
        baseline_captured_unix: Some(now_unix() - 3 * 86_400),
        sections_checked: sections,
        disk_vs_memory_runs: 0,
        baseline_deviation_runs: 0,
        findings: vec![summary],
    }
}

fn report(kind: &str, summary: String, mut findings: Vec<Finding>) -> ScanReport {
    sort_findings(&mut findings);
    ScanReport { kind: kind.into(), scanned_unix: now_unix(), duration_ms: 950, summary, findings, coverage: None }
}

pub fn sweep_report() -> ScanReport {
    let m = integrity_monitor::SWEEP_MODULE;
    let coverage = Coverage { total: 48, checked: 40, partial: 1, unreadable: 4, excluded: 3, unsupported: 0 };
    let summary = "ntdll sweep: 41 processes compared, 3 modified; 40 complete, 1 partial, 4 not readable, 3 excluded (including lsass), 0 unsupported; 39 native and 2 WOW64 images".to_string();
    let sampled = "Only a 64-byte prefix of each resolved target was sampled; matching bytes and signatures do not establish that the whole process is safe";
    let redirect = |pid: u32, name: &str, severity: Severity, label: &str, detail: String| {
        let mut finding = Finding::new(m, severity, format!("pid {pid} {name}"), format!("ntdll functions redirected into {label}"))
            .detail(detail)
            .bytes(0x9F1A0, "4C8BD1B8280000".into(), "E9DB7B0A800000".into());
        finding.limitations.push(sampled.into());
        finding
    };
    let mut report = report(
        integrity_monitor::SWEEP_KIND,
        summary.clone(),
        vec![
            redirect(4380, "msedge.exe", Severity::Low, "msedge.dll", "into C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\131.0.2903.86\\msedge.dll (Microsoft Corporation, valid signature on disk; target memory has not been verified). Sampled target prefix matches the signed file. First target 0x7FF9A1C24410. Functions: NtMapViewOfSection, NtOpenFile, NtCreateFile, NtOpenProcess".into()),
            redirect(5786, "Discord.exe", Severity::Low, "Discord.exe", "into the process's own image C:\\Users\\demo\\AppData\\Local\\Discord\\app-1.0.9183\\Discord.exe (Discord Inc., valid signature on disk; target memory has not been verified). Self-instrumentation is common in browsers and Electron apps. Sampled target prefix matches the signed file. First target 0x7FF6D2018830. Functions: NtMapViewOfSection, NtCreateFile".into()),
            redirect(7788, "tool_helper.exe", Severity::Medium, "unbacked memory", "into executable memory that is not backed by any file. No file-backed target prefix is available. First target 0x1F4A0010000. Functions: NtQuerySystemInformation, NtReadVirtualMemory, NtOpenProcess".into()),
            Finding::new(m, Severity::Info, "process snapshot", "ntdll sweep summary").detail(summary),
        ],
    );
    report.coverage = Some(coverage);
    report
}

pub fn module_report() -> ScanReport {
    report(module_audit::KIND, "Modules: 1,486 modules in 33 signed processes (4 not readable), 0 finding(s)".into(), Vec::new())
}

pub fn persistence_report() -> ScanReport {
    let m = persistence_audit::MODULE;
    let inv = inventory(0);
    let findings = vec![
        Finding::new(m, Severity::High, "startup HelperUpdate (HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)", "Startup entry runs from a temp/download folder")
            .detail("C:\\Users\\demo\\Downloads\\tool_helper.exe")
            .file("C:\\Users\\demo\\Downloads\\tool_helper.exe"),
        Finding::new(m, Severity::Medium, "startup SyncAgent (HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)", "Startup entry runs script host powershell.exe")
            .detail("powershell.exe -NoProfile -WindowStyle Hidden -File C:\\Users\\demo\\AppData\\Roaming\\SyncAgent\\sync.ps1"),
        Finding::new(m, Severity::Low, "service 7zHelperSvc", "Service points to a missing file")
            .detail("C:\\Program Files\\Old Tools\\7zhelper.exe (command: \"C:\\Program Files\\Old Tools\\7zhelper.exe\" /service)"),
    ];
    let summary = format!(
        "Persistence: {} entries ({} services, {} drivers, {} startup), {} finding(s). Drivers: {} registered, 152 kernel modules loaded, code integrity on.",
        inv.services.len() + inv.drivers.len() + inv.startup.len(),
        inv.services.len(),
        inv.drivers.len(),
        inv.startup.len(),
        findings.len(),
        inv.drivers.len()
    );
    report(persistence_audit::KIND, summary, findings)
}

fn service(name: &str, display: &str, pid: u32, start: &str, path: &str, service_type: u32) -> ServiceInfo {
    ServiceInfo {
        name: name.into(),
        display_name: display.into(),
        pid,
        state: if pid != 0 || (service_type & 0x0B != 0 && !matches!(name, "rtwlane" | "HDAudBus")) { "Running".into() } else { "Stopped".into() },
        start_type: start.into(),
        binary_path: path.into(),
        service_type,
    }
}

fn startup(location: &str, name: &str, command: &str, hive: Hive, group: &'static str, disabled: bool) -> AutorunInfo {
    AutorunInfo {
        location: location.into(),
        name: name.into(),
        command: command.into(),
        switch: Some(Switch { hive, group, value: name.into() }),
        disabled,
    }
}

/// Services, drivers, startup entries and connections.
pub fn inventory(tick: u64) -> SystemInventory {
    let own = 0x10;
    let shared = 0x20;
    let kernel = 0x1;
    let fs = 0x2;
    let host = |group: &str| format!("C:\\Windows\\System32\\svchost.exe -k {group} -p");
    let services = vec![
        service("AudioSrv", "Windows Audio", 1420, "Automatic", &host("LocalServiceNetworkRestricted"), shared),
        service("BFE", "Base Filtering Engine", 1420, "Automatic", &host("LocalServiceNoNetworkFirewall"), shared),
        service("BITS", "Background Intelligent Transfer Service", 0, "Manual", &host("netsvcs"), shared),
        service("CryptSvc", "Cryptographic Services", 1188, "Automatic", &host("NetworkService"), shared),
        service("Dhcp", "DHCP Client", 1420, "Automatic", &host("LocalServiceNetworkRestricted"), shared),
        service("Dnscache", "DNS Client", 1188, "Automatic", &host("NetworkService"), shared),
        service("edgeupdate", "Microsoft Edge Update Service (edgeupdate)", 2650, "Automatic", "\"C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe\" /svc", own),
        service("EventLog", "Windows Event Log", 1420, "Automatic", &host("LocalServiceNetworkRestricted"), shared),
        service("LanmanWorkstation", "Workstation", 1188, "Automatic", &host("NetworkService"), shared),
        service("mpssvc", "Windows Defender Firewall", 1420, "Automatic", &host("LocalServiceNoNetworkFirewall"), shared),
        service("RpcSs", "Remote Procedure Call (RPC)", 1188, "Automatic", &host("rpcss"), shared),
        service("Schedule", "Task Scheduler", 1364, "Automatic", &host("netsvcs"), shared),
        service("Spooler", "Print Spooler", 2210, "Automatic", "C:\\Windows\\System32\\spoolsv.exe", own),
        service("Steam Client Service", "Steam Client Service", 2904, "Manual", "\"C:\\Program Files (x86)\\Common Files\\Steam\\steamservice.exe\" /RunAsService", own),
        service("Themes", "Themes", 1364, "Automatic", &host("netsvcs"), shared),
        service("W32Time", "Windows Time", 0, "Manual", &host("LocalService"), shared),
        service("WinDefend", "Microsoft Defender Antivirus Service", 2480, "Automatic", "\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25010.11-0\\MsMpEng.exe\"", own),
        service("WSearch", "Windows Search", 0, "Automatic", "C:\\Windows\\System32\\SearchIndexer.exe /Embedding", own),
        service("wuauserv", "Windows Update", 0, "Manual", &host("netsvcs"), shared),
        service("7zHelperSvc", "7-Zip Helper (old)", 0, "Manual", "\"C:\\Program Files\\Old Tools\\7zhelper.exe\" /service", own),
    ];
    let driver = |name: &str, display: &str, file: &str, start: &str, kind: u32| {
        service(name, display, 0, start, &format!("C:\\Windows\\System32\\drivers\\{file}"), kind)
    };
    let drivers = vec![
        driver("ACPI", "Microsoft ACPI Driver", "ACPI.sys", "Boot", kernel),
        driver("amdgpio2", "AMD GPIO Controller", "amdgpio2.sys", "Manual", kernel),
        driver("disk", "Disk Driver", "disk.sys", "Boot", kernel),
        driver("HDAudBus", "Microsoft UAA Bus Driver for High Definition Audio", "HDAudBus.sys", "Manual", kernel),
        driver("Ndis", "NDIS System Driver", "ndis.sys", "Boot", kernel),
        driver("NTFS", "NTFS", "Ntfs.sys", "Manual", fs),
        driver("stornvme", "Standard NVM Express Driver", "stornvme.sys", "Boot", kernel),
        driver("Tcpip", "TCP/IP Protocol Driver", "tcpip.sys", "Boot", kernel),
        driver("USBXHCI", "USB xHCI Compliant Host Controller", "USBXHCI.SYS", "Manual", kernel),
        driver("volmgr", "Volume Manager Driver", "volmgr.sys", "Boot", kernel),
        driver("WdFilter", "Microsoft Defender Antivirus Mini-Filter Driver", "wd\\WdFilter.sys", "Boot", fs),
        driver("rtwlane", "Realtek Wireless LAN Driver", "rtwlane.sys", "Manual", kernel),
    ];
    let hkcu_run = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    let hklm_run = "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (64-bit)";
    let hklm_run32 = "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (32-bit)";
    let startup = vec![
        startup(hkcu_run, "Discord", "C:\\Users\\demo\\AppData\\Local\\Discord\\Update.exe --processStart Discord.exe", Hive::CurrentUser, RUN, false),
        startup(hkcu_run, "HelperUpdate", "\"C:\\Users\\demo\\Downloads\\tool_helper.exe\" --silent", Hive::CurrentUser, RUN, false),
        startup(hkcu_run, "Spotify", "\"C:\\Users\\demo\\AppData\\Roaming\\Spotify\\Spotify.exe\" --autostart --minimized", Hive::CurrentUser, RUN, true),
        startup(hkcu_run, "Steam", "\"C:\\Program Files (x86)\\Steam\\steam.exe\" -silent", Hive::CurrentUser, RUN, false),
        startup(
            hkcu_run,
            "SyncAgent",
            "powershell.exe -NoProfile -WindowStyle Hidden -File C:\\Users\\demo\\AppData\\Roaming\\SyncAgent\\sync.ps1",
            Hive::CurrentUser,
            RUN,
            false,
        ),
        startup(hklm_run, "SecurityHealth", "%windir%\\system32\\SecurityHealthSystray.exe", Hive::LocalMachine, RUN, false),
        startup(hklm_run32, "VLC Updater", "\"C:\\Program Files\\VideoLAN\\VLC\\vlc-cache-gen.exe\"", Hive::LocalMachine, RUN32, true),
        startup(
            "C:\\Users\\demo\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            "OBS Studio.lnk",
            "C:\\Users\\demo\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\OBS Studio.lnk",
            Hive::CurrentUser,
            STARTUP_FOLDER,
            false,
        ),
    ];
    SystemInventory {
        collected_unix: now_unix(),
        services,
        drivers,
        startup,
        connections: connections(tick),
        errors: Vec::new(),
    }
}

/// Open connections, with traffic that changes on each refresh.
pub fn connections(tick: u64) -> Vec<NetworkConnection> {
    let rows: [(&str, &str, &str, &str, u32, f64); 16] = [
        ("TCP", "0.0.0.0:135", "", "Listening", 1188, 0.0),
        ("TCP", "0.0.0.0:445", "", "Listening", 4, 0.0),
        ("TCP", "0.0.0.0:49664", "", "Listening", 912, 0.0),
        ("TCP", "0.0.0.0:49665", "", "Listening", 788, 0.0),
        ("TCP", "0.0.0.0:27036", "", "Listening", 5904, 0.0),
        ("TCP", "192.168.1.42:52114", "13.107.246.45:443", "Established", 4452, 48_000.0),
        ("TCP", "192.168.1.42:52130", "142.250.72.110:443", "Established", 4452, 220_000.0),
        ("TCP", "192.168.1.42:52188", "35.186.224.25:443", "Established", 5602, 160_000.0),
        ("TCP", "192.168.1.42:52201", "162.159.135.234:443", "Established", 5730, 9_000.0),
        ("TCP", "192.168.1.42:52240", "155.133.248.39:27037", "Established", 5904, 2_400.0),
        ("TCP", "192.168.1.42:52266", "20.42.65.92:443", "Established", 6120, 1_200.0),
        ("TCP", "192.168.1.42:52301", "203.0.113.45:8443", "Established", 7788, 31_000.0),
        ("TCP", "192.168.1.42:52318", "13.107.4.50:443", "Time wait", 0, 0.0),
        ("UDP", "0.0.0.0:5353", "", "", 1188, 0.0),
        ("UDP", "0.0.0.0:5355", "", "", 1188, 0.0),
        ("UDP", "192.168.1.42:137", "", "", 4, 0.0),
    ];
    rows.iter()
        .map(|&(protocol, local, remote, state, pid, rate)| NetworkConnection {
            protocol: protocol.into(),
            local_address: local.into(),
            remote_address: remote.into(),
            state: state.into(),
            pid,
            traffic: (rate > 0.0).then(|| {
                let w = jitter(tick, pid);
                ConnectionTraffic {
                    down_per_sec: rate * (0.4 + 1.2 * w),
                    up_per_sec: rate * 0.08 * (0.5 + w),
                    total_down: (rate * 900.0) as u64 + tick * rate as u64,
                    total_up: (rate * 70.0) as u64 + tick * (rate * 0.08) as u64,
                }
            }),
        })
        .collect()
}

/// Modules and file details for the details pane.
pub fn process_details(identity: ProcessIdentity, path: &str) -> ProcessDetails {
    let list = processes();
    let Some(p) = list.iter().find(|p| p.pid == identity.pid) else {
        return ProcessDetails { pid: identity.pid, modules: Err("Process not found".into()), file: Err("Process not found".into()) };
    };
    if path.is_empty() {
        return ProcessDetails { pid: p.pid, modules: Err("Not a file-backed process".into()), file: Err("No image path".into()) };
    }
    let exe = ModuleInfo { name: p.name.into(), path: p.path.into(), base_address: 0x7FF6_4A20_0000, size_bytes: 1_843_200 };
    let mut modules = vec![exe];
    let system = [
        ("ntdll.dll", 0x7FFA_3C3E_0000usize, 2_514_944u32),
        ("KERNEL32.DLL", 0x7FFA_3AA0_0000, 811_008),
        ("KERNELBASE.dll", 0x7FFA_39B0_0000, 3_964_928),
        ("USER32.dll", 0x7FFA_3B10_0000, 1_847_296),
        ("win32u.dll", 0x7FFA_39A8_0000, 155_648),
        ("GDI32.dll", 0x7FFA_3A6D_0000, 180_224),
        ("ADVAPI32.dll", 0x7FFA_3A9C_0000, 724_992),
        ("msvcrt.dll", 0x7FFA_3A62_0000, 692_224),
        ("sechost.dll", 0x7FFA_3BC9_0000, 688_128),
        ("RPCRT4.dll", 0x7FFA_3BD5_0000, 1_134_592),
        ("combase.dll", 0x7FFA_3A1F_0000, 3_633_152),
        ("ucrtbase.dll", 0x7FFA_3970_0000, 1_294_336),
    ];
    for (name, base, size) in system {
        modules.push(ModuleInfo { name: name.into(), path: format!("C:\\Windows\\System32\\{name}"), base_address: base, size_bytes: size });
    }
    let file = FileDetails {
        path: p.path.into(),
        size_bytes: 1_843_200 + p.pid as u64 * 977,
        modified_unix_seconds: Some(now_unix() - 21 * 86_400 - p.pid as u64 * 61),
        description: p.description.into(),
        company: p.company.into(),
        file_version: p.version.into(),
        product_name: p.description.into(),
    };
    ProcessDetails { pid: p.pid, modules: Ok(modules), file: Ok(file) }
}

pub const REFUSED: &str = "Demo mode: nothing was changed. Process, startup and service actions only work on real data.";
