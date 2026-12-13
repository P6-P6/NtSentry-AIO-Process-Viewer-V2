//! Background threads. The UI sends commands and drains [`Event`]s; nothing slow
//! runs on the render thread.
//!
//! * The scan thread runs the tamper scans (seconds each) and logs them.
//! * The live thread refreshes CPU/memory and the inventories, and loads details
//!   for a selected process, so it never waits behind a scan.
//! * The icon thread reads row icons, which can touch hundreds of files, some on
//!   slow drives, so it never holds up the live refresh.

use crate::file_icon::{IconImage, small_icon};
use crate::findings::{Finding, ScanReport, Severity};
use crate::integrity_monitor::{self, CaptureOutcome, IntegrityReport};
use crate::inventory::{
    self, AutorunInfo, Monitor, NetworkConnection, ProcessDetails, ProcessIdentity, ProcessSnapshot, ServiceInfo, SystemInventory,
    TrafficMeter,
};
use crate::service_control::ServiceOp;
use crate::process_inventory::{self, KnownDirs, ProcessInventory, ProcessReport};
use crate::signature::SignatureCache;
use crate::{module_audit, persistence_audit};
use crate::storage::DataDir;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

#[derive(Clone, Debug)]
pub enum Command {
    #[cfg(test)]
    PanicForTest,
    ScanIntegrity { compare_memory: bool },
    ScanProcesses,
    /// ntdll in every readable process against this process's copy.
    SweepNtdll,
    /// Unsigned DLLs in signed processes.
    ScanModules,
    /// Services, drivers and startup entries.
    ScanPersistence,
    CaptureBaseline,
    ArchiveBaseline,
}

#[derive(Clone, Debug)]
pub enum LiveCommand {
    RefreshProcesses,
    RefreshConnections,
    CollectInventory,
    ProcessDetails { identity: ProcessIdentity, path: String },
    Act(Action),
}

/// A user-confirmed change. Each one re-checks its target first.
#[derive(Clone, Debug)]
pub enum Action {
    End { identity: ProcessIdentity, name: String },
    Suspend { identity: ProcessIdentity, name: String },
    Resume { identity: ProcessIdentity, name: String },
    /// End the process, then move its file into quarantine.
    Quarantine { identity: ProcessIdentity, name: String, path: String, signature: String },
    Restore { entry: Box<crate::quarantine::QuarantineEntry> },
    /// Turn a startup entry off or on for future sign-ins.
    SetStartup { entry: AutorunInfo, disable: bool },
    /// Stop, disable, enable or quarantine a service or driver.
    Service { target: ServiceInfo, op: ServiceOp },
    ReviewRecovery,
}

#[derive(Debug)]
pub enum Event {
    Started(&'static str),
    Integrity(IntegrityReport),
    Processes(ProcessReport),
    /// Persistence, module and ntdll-sweep results.
    Report(ScanReport),
    BaselineCaptured(Result<CaptureOutcome, String>),
    BaselineArchived(Result<String, String>),
    /// A log write failed; findings are still shown.
    LogError(String),
    /// A scan command finished.
    Finished,
    ScanFailed(String),
    Live(Result<ProcessSnapshot, String>),
    Inventory(SystemInventory),
    /// The connection list alone, refreshed often for its traffic figures.
    Connections(Result<Vec<NetworkConnection>, String>),
    ProcessDetails(ProcessDetails),
    /// Loaded icons, as (command they were requested for, icon).
    Icons(Vec<(String, Option<IconImage>)>),
    ActionDone { ok: bool, message: String },
}

pub struct Worker {
    scans: Sender<Command>,
    live: Sender<LiveCommand>,
    icons: Sender<Vec<String>>,
    actions: Sender<Action>,
    pub events: Receiver<Event>,
}

impl Worker {
    /// `notify` is called after every event, e.g. to wake the UI with `request_repaint`.
    /// The threads end when the `Worker` is dropped (their command channels close).
    pub fn spawn(data: DataDir, notify: impl Fn() + Send + Sync + 'static) -> Self {
        let notify: Arc<dyn Fn() + Send + Sync> = Arc::new(notify);
        let (scans, scan_inbox) = channel::<Command>();
        let (live, live_inbox) = channel::<LiveCommand>();
        let (icons, icon_inbox) = channel::<Vec<String>>();
        let (actions, action_inbox) = channel::<Action>();
        let (outbox, events) = channel::<Event>();
        let (scan_out, scan_notify) = (outbox.clone(), notify.clone());
        let (icon_out, icon_notify) = (outbox.clone(), notify.clone());
        let live_data = data.clone();
        let demo = crate::demo::enabled();
        let action_data = data.clone();
        let (action_out, action_notify) = (outbox.clone(), notify.clone());
        std::thread::Builder::new().name("ntsentry-actions".into()).spawn(move || {
            while let Ok(action) = action_inbox.recv() {
                if demo {
                    // Demo mode never reaches the protected helper or the real log.
                    let message = crate::demo::REFUSED.to_string();
                    if action_out.send(Event::ActionDone { ok: false, message }).is_err() { break; }
                    action_notify();
                    continue;
                }
                let (ok, message, subject) = perform(&action_data, action);
                let entry = Finding::new("actions", if ok { Severity::Info } else { Severity::Low }, subject, message.clone());
                if let Err(error) = action_data.append_log("action", &[entry]) { let _ = action_out.send(Event::LogError(error)); }
                if action_out.send(Event::ActionDone { ok, message }).is_err() { break; }
                action_notify();
            }
        }).expect("spawn action thread");
        std::thread::Builder::new()
            .name("ntsentry-scan".into())
            .spawn(move || if demo { run_demo_scans(scan_inbox, scan_out, scan_notify) } else { run_scans(data, scan_inbox, scan_out, scan_notify) })
            .expect("spawn scan thread");
        std::thread::Builder::new()
            .name("ntsentry-live".into())
            .spawn(move || if demo { run_demo_live(live_inbox, outbox, notify) } else { run_live(live_data, live_inbox, outbox, notify) })
            .expect("spawn live thread");
        std::thread::Builder::new()
            .name("ntsentry-icons".into())
            .spawn(move || run_icons(icon_inbox, icon_out, icon_notify))
            .expect("spawn icon thread");
        Worker { scans, live, icons, actions, events }
    }

    pub fn send(&self, command: Command) -> bool {
        self.scans.send(command).is_ok()
    }

    pub fn send_live(&self, command: LiveCommand) -> bool {
        match command { LiveCommand::Act(action) => self.actions.send(action).is_ok(), other => self.live.send(other).is_ok() }
    }

    /// Requests icons for these commands; each arrives in an [`Event::Icons`].
    pub fn send_icons(&self, commands: Vec<String>) -> bool {
        self.icons.send(commands).is_ok()
    }
}

/// Icons sent per event, so a long list appears progressively.
const ICON_BATCH: usize = 32;

fn run_icons(inbox: Receiver<Vec<String>>, outbox: Sender<Event>, notify: Arc<dyn Fn() + Send + Sync>) {
    // Many commands share a file, such as every service hosted by svchost.exe.
    let mut by_file: HashMap<Option<String>, Option<IconImage>> = HashMap::new();
    while let Ok(commands) = inbox.recv() {
        for batch in commands.chunks(ICON_BATCH) {
            let icons = batch
                .iter()
                .map(|command| {
                    let file = inventory::command_target(command);
                    (command.clone(), by_file.entry(file).or_insert_with_key(|f| small_icon(f.as_deref())).clone())
                })
                .collect();
            if outbox.send(Event::Icons(icons)).is_err() {
                return;
            }
            notify();
        }
    }
}

fn run_scans(data: DataDir, inbox: Receiver<Command>, outbox: Sender<Event>, notify: Arc<dyn Fn() + Send + Sync>) {
    let mut inventory = ProcessInventory::new();
    let mut cache = SignatureCache::new();
    let dirs = KnownDirs::detect();
    let send = |event: Event| {
        let ok = outbox.send(event).is_ok();
        notify();
        ok
    };
    let log = |scan: &str, findings: &[Finding]| {
        if let Err(e) = data.append_log(scan, findings) {
            send(Event::LogError(e));
        }
    };
    while let Ok(command) = inbox.recv() {
        let outcome = catch_scan(|| match command {
            #[cfg(test)]
            Command::PanicForTest => panic!("injected scan failure"),
            Command::ScanIntegrity { compare_memory } => {
                send(Event::Started("Scanning ntdll.dll integrity"));
                let report = integrity_monitor::scan(&data, compare_memory);
                log("integrity", &report.findings);
                Event::Integrity(report)
            }
            Command::ScanProcesses => {
                send(Event::Started("Scanning processes"));
                let report = inventory.scan(&mut cache);
                log("processes", &report.findings);
                Event::Processes(report)
            }
            Command::SweepNtdll => {
                send(Event::Started("Comparing ntdll across processes"));
                let report = match process_inventory::list_processes() {
                    Ok(list) => {
                        let list: Vec<(u32, String)> = list.into_iter().map(|p| (p.pid, p.name)).collect();
                        integrity_monitor::sweep_processes(&list, &mut cache, &dirs)
                    }
                    Err(e) => error_report(integrity_monitor::SWEEP_KIND, integrity_monitor::SWEEP_MODULE, e),
                };
                log(&report.kind, &report.findings);
                Event::Report(report)
            }
            Command::ScanModules => {
                send(Event::Started("Checking loaded modules"));
                let processes = inventory.scan(&mut cache).processes;
                let report = module_audit::scan(&processes, &mut cache, &dirs);
                log(&report.kind, &report.findings);
                Event::Report(report)
            }
            Command::ScanPersistence => {
                send(Event::Started("Checking services, drivers and startup entries"));
                let report = persistence_audit::scan(&inventory::collect(), &mut cache, &dirs);
                log(&report.kind, &report.findings);
                Event::Report(report)
            }
            Command::CaptureBaseline => {
                send(Event::Started("Capturing ntdll baseline"));
                let outcome = integrity_monitor::capture_baseline(&data);
                match &outcome {
                    Ok(o) => log("baseline_capture", &o.findings),
                    Err(e) => log(
                        "baseline_capture",
                        &[Finding::new(integrity_monitor::MODULE, Severity::Info, "baseline", "Baseline capture refused")
                            .detail(e.clone())],
                    ),
                }
                Event::BaselineCaptured(outcome)
            }
            Command::ArchiveBaseline => {
                send(Event::Started("Archiving baseline"));
                Event::BaselineArchived(data.archive_baseline().map(|p| p.display().to_string()))
            }
        });
        let event = match outcome {
            Ok(event) => event,
            Err(error) => {
                // Discard scan state that might have been partly updated.
                inventory = ProcessInventory::new();
                cache = SignatureCache::new();
                Event::ScanFailed(error)
            }
        };
        if !send(event) || !send(Event::Finished) {
            break;
        }
    }
}

fn catch_scan<T>(scan: impl FnOnce() -> T) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(scan)).map_err(|payload| {
        let reason = payload.downcast_ref::<String>().map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied()).unwrap_or("unknown panic");
        format!("Scan aborted after an internal error: {reason}. The scan worker is ready for another request")
    })
}

fn error_report(kind: &str, module: &str, error: String) -> ScanReport {
    ScanReport {
        coverage: None,
        kind: kind.into(),
        scanned_unix: crate::winutil::now_unix(),
        duration_ms: 0,
        summary: format!("{kind}: failed"),
        findings: vec![Finding::new(module, Severity::High, "scan", "Scan could not run").detail(error)],
    }
}

/// Performs one action; returns (succeeded, message, subject for the log).
fn perform(data: &DataDir, action: Action) -> (bool, String, String) {
    use crate::system::{resume_process, suspend_process, terminate_process};
    let subject = |identity: &ProcessIdentity, name: &str| format!("pid {} {name}", identity.pid);
    match action {
        Action::End { identity, name } => match terminate_process(&identity) {
            Ok(()) => (true, format!("Ended {name} (pid {})", identity.pid), subject(&identity, &name)),
            Err(e) => (false, format!("Could not end {name}: {e}"), subject(&identity, &name)),
        },
        Action::Suspend { identity, name } => match suspend_process(&identity) {
            Ok(n) => (true, format!("Suspended {name} (pid {}, {n} threads)", identity.pid), subject(&identity, &name)),
            Err(e) => (false, format!("Could not suspend {name}: {e}"), subject(&identity, &name)),
        },
        Action::Resume { identity, name } => match resume_process(&identity) {
            Ok(n) => (true, format!("Resumed {name} (pid {}, {n} threads)", identity.pid), subject(&identity, &name)),
            Err(e) => (false, format!("Could not resume {name}: {e}"), subject(&identity, &name)),
        },
        Action::Quarantine { identity, name, path, signature: _ } => {
            let who = subject(&identity, &name);
            let result = crate::winutil::sha256_file(&path).and_then(|sha256|
                crate::broker::request(crate::broker::Operation::QuarantineProcess { identity, path, sha256 }));
            match result {
                Ok(message) => (true, message, who),
                Err(error) => (false, error, who),
            }
        }
        Action::Restore { entry } => match if entry.protected {
            crate::broker::request(crate::broker::Operation::Restore { id: entry.id.clone(), sha256: entry.sha256.clone() })
        } else if crate::system::is_elevated() {
            Err("Legacy user-writable quarantine is never restored with administrator rights. Run unelevated to restore legacy entries".into())
        } else { crate::quarantine::restore(data, &entry) } {
            Ok(path) => (true, format!("Restored {path} from quarantine"), format!("quarantine {}", entry.id)),
            Err(e) => (false, format!("Could not restore quarantine entry {}: {e}", entry.id), format!("quarantine {}", entry.id)),
        },
        Action::SetStartup { entry, disable } => {
            let who = persistence_audit::subject(persistence_audit::EntryKind::Startup, &entry.name, &entry.location);
            let (done, verb) = if disable { ("Disabled", "disable") } else { ("Enabled", "enable") };
            match crate::startup_control::set_disabled(&entry, disable) {
                Ok(()) => (true, format!("{done} {} at startup; this applies from the next sign-in", entry.name), who),
                Err(e) => (false, format!("Could not {verb} {}: {e}", entry.name), who),
            }
        }
        Action::Service { target, op } => {
            let kind = if target.is_driver() { persistence_audit::EntryKind::Driver } else { persistence_audit::EntryKind::Service };
            let who = persistence_audit::subject(kind, &target.name, "");
            match crate::broker::request(crate::broker::Operation::Service { target: target.clone(), op }) {
                Ok(message) => (true, message, who),
                Err(e) => (false, format!("{}: {e}", target.name), who),
            }
        }
        Action::ReviewRecovery => match crate::broker::request(crate::broker::Operation::ReviewRecovery) {
            Ok(message) => (true, message, "recovery review".into()),
            Err(error) => (false, error, "recovery review".into()),
        },
    }
}

fn run_live(data: DataDir, inbox: Receiver<LiveCommand>, outbox: Sender<Event>, notify: Arc<dyn Fn() + Send + Sync>) {
    let mut monitor = Monitor::new();
    // The first sample only establishes CPU baselines.
    let _ = monitor.refresh();
    let mut traffic = TrafficMeter::new();
    while let Ok(command) = inbox.recv() {
        let event = match command {
            LiveCommand::RefreshProcesses => Event::Live(monitor.refresh()),
            LiveCommand::RefreshConnections => Event::Connections(traffic.list()),
            LiveCommand::CollectInventory => Event::Inventory(inventory::collect_metered(&mut traffic)),
            LiveCommand::ProcessDetails { identity, path } => {
                Event::ProcessDetails(inventory::process_details(identity, &path))
            }
            LiveCommand::Act(action) => {
                let (ok, message, subject) = perform(&data, action);
                let severity = if ok { Severity::Info } else { Severity::Low };
                let entry = Finding::new("actions", severity, subject, message.clone());
                if let Err(e) = data.append_log("action", &[entry]) {
                    let _ = outbox.send(Event::LogError(e));
                }
                Event::ActionDone { ok, message }
            }
        };
        if outbox.send(event).is_err() {
            break;
        }
        notify();
    }
}

/// Demo mode: the same commands, answered with made-up data from [`crate::demo`].
/// Nothing is scanned, logged or changed.
fn run_demo_scans(inbox: Receiver<Command>, outbox: Sender<Event>, notify: Arc<dyn Fn() + Send + Sync>) {
    use crate::demo;
    let send = |event: Event| {
        let ok = outbox.send(event).is_ok();
        notify();
        ok
    };
    while let Ok(command) = inbox.recv() {
        let event = match command {
            Command::ScanIntegrity { .. } => Event::Integrity(demo::integrity_report()),
            Command::ScanProcesses => Event::Processes(demo::process_report()),
            Command::SweepNtdll => Event::Report(demo::sweep_report()),
            Command::ScanModules => Event::Report(demo::module_report()),
            Command::ScanPersistence => Event::Report(demo::persistence_report()),
            Command::CaptureBaseline => Event::BaselineCaptured(Err(demo::REFUSED.into())),
            Command::ArchiveBaseline => Event::BaselineArchived(Err(demo::REFUSED.into())),
            #[cfg(test)]
            Command::PanicForTest => Event::ScanFailed(demo::REFUSED.into()),
        };
        if !send(event) || !send(Event::Finished) {
            break;
        }
    }
}

fn run_demo_live(inbox: Receiver<LiveCommand>, outbox: Sender<Event>, notify: Arc<dyn Fn() + Send + Sync>) {
    use crate::demo;
    let mut tick = 0u64;
    while let Ok(command) = inbox.recv() {
        tick += 1;
        let event = match command {
            LiveCommand::RefreshProcesses => Event::Live(Ok(demo::snapshot(tick))),
            LiveCommand::RefreshConnections => Event::Connections(Ok(demo::connections(tick))),
            LiveCommand::CollectInventory => Event::Inventory(demo::inventory(tick)),
            LiveCommand::ProcessDetails { identity, path } => Event::ProcessDetails(demo::process_details(identity, &path)),
            LiveCommand::Act(_) => Event::ActionDone { ok: false, message: demo::REFUSED.into() },
        };
        if outbox.send(event).is_err() {
            break;
        }
        notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panicking_scan_finishes_and_the_next_command_still_runs() {
        let (tx, commands) = channel();
        let (out, events) = channel();
        let root = crate::storage::tests::scratch_dir("worker-panic");
        let worker = std::thread::spawn(move || run_scans(DataDir::at(root), commands, out, Arc::new(|| {})));
        tx.send(Command::PanicForTest).unwrap();
        tx.send(Command::ArchiveBaseline).unwrap();
        drop(tx);
        let events: Vec<Event> = events.into_iter().collect();
        worker.join().unwrap();
        assert!(matches!(&events[0], Event::ScanFailed(message) if message.contains("injected scan failure")));
        assert!(matches!(events[1], Event::Finished));
        assert!(matches!(events[2], Event::Started(_)));
        assert!(matches!(events[3], Event::BaselineArchived(Err(_))));
        assert!(matches!(events[4], Event::Finished));
        assert_eq!(events.len(), 5);
    }
}
