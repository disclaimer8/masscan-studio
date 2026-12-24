use slint::{ComponentHandle, Model, ModelNotify, ModelRc, ModelTracker};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    path::PathBuf,
    rc::Rc,
    time::{Duration, Instant},
};
use studio_app::{Action, Controller, Update};
use studio_protocol::{Backend, Job, Status};
use studio_table::{Change, Table};
#[cfg(all(test, debug_assertions))]
mod layout_tests;
#[cfg(target_os = "macos")]
mod macos_dialog_menu;
#[cfg(target_os = "macos")]
mod macos_keyboard;
#[cfg(test)]
mod network_tests;
mod network_ui;
#[cfg(test)]
mod performance_tests;
mod smoke_feth;
mod smoke_history;
mod smoke_network;
mod smoke_session;
mod smoke_single;
mod table_controls;
mod ui_bench;
slint::include_modules!();

struct Rows {
    // Observations and table rows share stable append-only positions. The host
    // index points into both; clear_view resets all three on a scan change.
    observations: RefCell<Vec<studio_store::SavedRow>>,
    host_rows: RefCell<HashMap<u32, Vec<usize>>>,
    hosts: RefCell<HashMap<String, studio_inspection::HostInfo>>,
    table: RefCell<Table>,
    keys: RefCell<HashMap<(u32, u16), u64>>,
    notify: ModelNotify,
    summary_dirty: Cell<bool>,
    simulation: Cell<bool>,
    archived: Cell<bool>,
}
impl Default for Rows {
    fn default() -> Self {
        Self {
            observations: RefCell::new(Vec::new()),
            host_rows: RefCell::new(HashMap::new()),
            hosts: RefCell::new(HashMap::new()),
            table: RefCell::new(Table::new(0)),
            keys: RefCell::new(HashMap::new()),
            notify: ModelNotify::default(),
            summary_dirty: Cell::new(true),
            simulation: Cell::new(false),
            archived: Cell::new(false),
        }
    }
}
impl Model for Rows {
    type Data = ResultRow;
    fn row_count(&self) -> usize {
        self.table.borrow().view.len()
    }
    fn row_data(&self, index: usize) -> Option<ResultRow> {
        let t = self.table.borrow();
        let r = t.row(index)?;
        Some(ResultRow {
            ip: r.cells[0].clone().into(),
            hostname: r.cells[1].clone().into(),
            port: r.cells[2].clone().into(),
            protocol: r.cells[3].clone().into(),
            service: r.cells[4].clone().into(),
            device: r.cells[5].clone().into(),
            discovered: r.cells[6].clone().into(),
            evidence: r.evidence.clone().into(),
            chosen: t.selected.contains(&r.id),
        })
    }
    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
impl Rows {
    /// Invalidate both the rendered model and its summary after a table mutation.
    fn changed(&self) {
        self.summary_dirty.set(true);
        self.notify.reset();
    }
    fn add(&self, rows: Vec<studio_store::SavedRow>) {
        let mut changes = Vec::with_capacity(rows.len());
        let mut keys = self.keys.borrow_mut();
        let mut observations = self.observations.borrow_mut();
        let mut host_rows = self.host_rows.borrow_mut();
        let hosts = self.hosts.borrow();
        for saved in rows {
            let r = &saved.row;
            let Ok(ip) = r.ip.parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            let key = (u32::from(ip), r.port);
            let exists = keys.get(&key).copied();
            let id = exists.unwrap_or(keys.len() as u64);
            if exists.is_none() {
                keys.insert(key, id);
                host_rows.entry(key.0).or_default().push(id as usize);
            }
            let mut row =
                studio_table::Row::observation(id, ip, r.port, r.open, self.simulation.get());
            row.cells[6] = saved
                .discovered_at
                .clone()
                .unwrap_or_else(|| "Unknown (older history)".into());
            if let Some(info) = hosts.get(&r.ip) {
                row.cells[1] = if info.dns_state == studio_inspection::CheckState::Pending {
                    "Looking up…".into()
                } else {
                    info.hostname.clone().unwrap_or_else(|| {
                        match info.dns_state {
                            studio_inspection::CheckState::NotFound => "No hostname",
                            studio_inspection::CheckState::Failed => "Lookup failed",
                            _ => "Not resolved",
                        }
                        .into()
                    })
                };
                if let Some(legacy) = info.legacy.get(&r.port) {
                    row.cells[5] = legacy.device_hint.clone();
                }
                if let Some(service) = info.service(r.port) {
                    row.cells[4] = service.summary();
                    row.service = row.cells[4].clone();
                    if let Some(hint) = service.device_hint() {
                        row.cells[5] = hint;
                    }
                }
                row.evidence = format!(
                    "{}\n\n{}",
                    if self.simulation.get() {
                        "Simulation · no network evidence"
                    } else {
                        "Saved scan observation"
                    },
                    info.evidence(r.port)
                );
            }
            row.refresh_search();
            if exists.is_some() {
                observations[id as usize] = saved;
            } else {
                observations.push(saved);
            }
            changes.push(if exists.is_some() {
                Change::Update(row)
            } else {
                Change::Append(row)
            });
        }
        if changes.is_empty() {
            return;
        }
        self.table.borrow_mut().apply(changes);
        self.changed();
    }
    fn enrich(&self, values: Vec<studio_inspection::HostInfo>) {
        let ips: std::collections::HashSet<_> = values
            .iter()
            .filter_map(|h| h.ip.parse::<std::net::Ipv4Addr>().ok().map(u32::from))
            .collect();
        {
            let mut hosts = self.hosts.borrow_mut();
            for h in values {
                hosts.insert(h.ip.clone(), h);
            }
        }
        let rows = {
            let observations = self.observations.borrow();
            let host_rows = self.host_rows.borrow();
            ips.iter()
                .filter_map(|ip| host_rows.get(ip))
                .flatten()
                .map(|&index| observations[index].clone())
                .collect()
        };
        self.add(rows);
    }
    fn export_rows(&self) -> Vec<studio_inspection::ExportRow> {
        let table = self.table.borrow();
        let hosts = self.hosts.borrow();
        let observations = self.observations.borrow();
        table
            .view
            .iter()
            .filter_map(|i| {
                let row = &table.rows[*i];
                let saved = observations.get(*i)?;
                let host = hosts.get(&saved.row.ip);
                Some(studio_inspection::ExportRow {
                    ip: row.cells[0].clone(),
                    port: row.port,
                    open: saved.row.open,
                    hostname: host.and_then(|h| h.hostname.clone()),
                    service: row.cells[4].clone(),
                    device_hint: row.cells[5].clone(),
                    discovered_at: saved.discovered_at.clone(),
                    source: if self.simulation.get() {
                        "Simulation"
                    } else if self.archived.get() {
                        "Archived history"
                    } else {
                        "rmasscan"
                    }
                    .into(),
                    inspection: host.and_then(|h| h.service(row.port)).cloned(),
                    inspection_checked_at: host
                        .and_then(|h| h.inspection.as_ref())
                        .map(|i| i.checked_at.clone()),
                })
            })
            .collect()
    }
    fn summary(&self, ui: &MainWindow) {
        if !self.summary_dirty.replace(false) {
            return;
        }
        let t = self.table.borrow();
        ui.set_summary(
            format!(
                "{} of {} saved results · all runs",
                t.view.len(),
                t.rows.len()
            )
            .into(),
        );
        ui.set_selection_count(t.selected.len() as i32);
        let visible = t
            .view
            .iter()
            .filter(|&&i| t.selected.contains(&t.rows[i].id))
            .count();
        let hidden = t.selected.len() - visible;
        ui.set_selection_label(
            if hidden == 0 {
                format!("{} selected", t.selected.len())
            } else {
                format!("{} selected · {hidden} hidden", t.selected.len())
            }
            .into(),
        );
        let active = t
            .focused
            .and_then(|id| t.view.iter().position(|&i| t.rows[i].id == id));
        ui.set_active_row(active.map(|i| i as i32).unwrap_or(-1));
        drop(t);
        if let Some(i) = active
            && let Some(r) = self.row_data(i)
        {
            ui.set_details(r);
        }
    }
}
fn draft(ui: &MainWindow) -> Result<Job, String> {
    Ok(Job {
        targets: ui.get_job_targets().to_string(),
        ports: ui.get_job_ports().to_string(),
        exclusions: ui.get_job_exclusions().to_string(),
        seed: ui.get_job_seed().to_string(),
        rate: ui
            .get_job_rate()
            .parse()
            .map_err(|_| "Rate must be an integer")?,
        backend: network_ui::backend(ui.get_backend_index())?,
        wait_secs: ui
            .get_job_wait()
            .parse()
            .map_err(|_| "Wait must be an integer")?,
        retries: ui
            .get_job_retries()
            .parse()
            .map_err(|_| "Retries must be an integer")?,
    })
}
fn data_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("STUDIO_DATA_DIR") {
        return p.into();
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join("Library/Application Support/Masscan Studio Rust")
    }
    #[cfg(windows)]
    {
        PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("Masscan Studio")
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/share")
            })
            .join("masscan-studio")
    }
}
fn action(app: &RefCell<Controller>, ui: &MainWindow, a: Action) {
    if let Err(e) = app.borrow().send(a) {
        ui.set_action_notice(e.into());
    }
}
fn process_active(status: &Status) -> bool {
    matches!(
        status,
        Status::Starting | Status::Preparing | Status::Scanning | Status::Saving
    )
}
fn repeat_job(saved: &studio_store::SavedScan) -> Result<Job, String> {
    saved.job.validate()?;
    Ok(saved.job.clone())
}
fn fill_settings(ui: &MainWindow, job: &Job) {
    ui.set_job_targets(job.targets.clone().into());
    ui.set_job_ports(job.ports.clone().into());
    ui.set_job_exclusions(job.exclusions.clone().into());
    ui.set_job_rate(job.rate.to_string().into());
    ui.set_job_wait(job.wait_secs.to_string().into());
    ui.set_job_retries(job.retries.to_string().into());
    ui.set_job_seed(job.seed.clone().into());
    ui.set_backend_index(network_ui::backend_index(job.backend));
    network_ui::settings_changed(ui);
}
fn history_label(s: &studio_store::SavedScan) -> String {
    let kind = match s.job.backend {
        Backend::Simulation => "Simulation",
        Backend::MacFeth => "feth",
        Backend::MacNetwork => "Mac network",
        Backend::MacPhysical => "Mac network",
        Backend::LinuxPhysical => "Linux network",
        Backend::WindowsPhysical => "Windows network",
        Backend::Archived => "Archived history",
    };
    format!(
        "{} · {:?} · {} · {}",
        s.name.as_deref().unwrap_or(kind),
        s.status,
        s.created_at.as_deref().unwrap_or("Unknown date"),
        &studio_protocol::id_text(s.scan)[..8]
    )
}
fn history_target(ui: &MainWindow, s: &studio_store::SavedScan) {
    ui.set_history_name(s.name.clone().unwrap_or_default().into());
    let preview = |value: &str| {
        let mut text: String = value.chars().take(160).collect();
        if text.len() < value.len() {
            text.push('…');
        }
        text
    };
    ui.set_history_description(
        format!(
            "{}\nTargets: {}\nTCP ports: {}",
            history_label(s),
            preview(&s.job.targets),
            preview(&s.job.ports)
        )
        .into(),
    );
    ui.set_history_can_repeat(repeat_job(s).is_ok());
    ui.set_history_confirm_delete(false);
    ui.set_history_feedback("".into());
}
fn clear_view(rows: &Rows, ui: &MainWindow) {
    *rows.table.borrow_mut() = Table::new(0);
    rows.keys.borrow_mut().clear();
    rows.observations.borrow_mut().clear();
    rows.host_rows.borrow_mut().clear();
    rows.hosts.borrow_mut().clear();
    rows.changed();
    ui.set_filter_query("".into());
    ui.set_sort_column(-1);
    ui.set_sort_descending(false);
    ui.set_event_label("".into());
    ui.set_details(ResultRow::default());
    ui.set_inspector_details(ResultRow::default());
    ui.set_inspector_open(false);
}
#[derive(Debug)]
struct SmokeFeth {
    out_dir: PathBuf,
    stage: Option<smoke_feth::Stage>,
}
/// Parses `--smoke-feth`: `Ok(None)` without the flag, an error unless this is macOS and both
/// `STUDIO_DATA_DIR` and `STUDIO_SMOKE_OUT` are set.
fn smoke_feth_config(
    args: &[String],
    env: impl Fn(&str) -> Option<std::ffi::OsString>,
    macos: bool,
) -> Result<Option<SmokeFeth>, String> {
    let stages = args
        .iter()
        .filter_map(|a| a.strip_prefix("--smoke-feth-stage="))
        .collect::<Vec<_>>();
    let standard = args.iter().any(|a| a == "--smoke-feth");
    if stages.len() > 1 || (standard && !stages.is_empty()) {
        return Err("Choose exactly one feth smoke mode".into());
    }
    let stage = stages
        .first()
        .map(|s| smoke_feth::Stage::parse(s))
        .transpose()?;
    if !standard && stage.is_none() {
        return Ok(None);
    }
    if args.iter().any(|a| {
        matches!(
            a.as_str(),
            "--smoke" | "--smoke-pause" | "--smoke-stop-race"
        )
    }) {
        return Err("--smoke-feth cannot be combined with another smoke mode".into());
    }
    if !macos {
        return Err("--smoke-feth drives the Mac feth profile and runs on macOS only".into());
    }
    if env("STUDIO_DATA_DIR").is_none_or(|v| v.is_empty()) {
        return Err("--smoke-feth needs STUDIO_DATA_DIR (a private data directory)".into());
    }
    let Some(out) = env("STUDIO_SMOKE_OUT").filter(|v| !v.is_empty()) else {
        return Err("--smoke-feth needs STUDIO_SMOKE_OUT (the directory for smoke.json)".into());
    };
    Ok(Some(SmokeFeth {
        out_dir: out.into(),
        stage,
    }))
}
/// The chronicle directory must exist and be writable before an administrator dialog is spent on a run.
fn check_smoke_out(dir: &std::path::Path) -> Result<(), String> {
    if !dir.is_dir() {
        return Err(format!(
            "STUDIO_SMOKE_OUT {} is not a directory",
            dir.display()
        ));
    }
    let probe = dir.join(".smoke-feth-write-test");
    std::fs::write(&probe, b"").map_err(|e| format!("STUDIO_SMOKE_OUT is not writable: {e}"))?;
    let _ = std::fs::remove_file(probe);
    Ok(())
}
fn save_screenshot(ui: &MainWindow) {
    if let Some(p) = std::env::var_os("STUDIO_SCREENSHOT")
        && let Ok(pixels) = ui.window().take_snapshot()
    {
        let _ = image::save_buffer(
            p,
            pixels.as_bytes(),
            pixels.width(),
            pixels.height(),
            image::ColorType::Rgba8,
        );
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bench = ui_bench::requested(&std::env::args().collect::<Vec<_>>())?;
    let mut history_driver = smoke_history::Driver::prepare(&std::env::args().collect::<Vec<_>>())?;
    let history_active = history_driver.is_some();
    let smoke = std::env::args().any(|s| s == "--smoke");
    let pause_smoke = std::env::args().any(|s| s == "--smoke-pause");
    let stop_smoke = std::env::args().any(|s| s == "--smoke-stop-race");
    let session_smoke = smoke_session::validate(
        &std::env::args().collect::<Vec<_>>(),
        std::env::var_os("STUDIO_DATA_DIR").map(PathBuf::from),
        std::env::var_os("STUDIO_SMOKE_OUT").map(PathBuf::from),
        cfg!(target_os = "macos"),
    )?;
    if let Some(out) = &session_smoke {
        check_smoke_out(out)?;
    }
    // Refused before any controller exists: no data directory is touched, no runner is started.
    let feth = smoke_feth_config(
        &std::env::args().collect::<Vec<_>>(),
        |k| std::env::var_os(k),
        cfg!(target_os = "macos"),
    )?;
    if let Some(f) = &feth {
        check_smoke_out(&f.out_dir)?;
    }
    if std::env::var_os("SLINT_BACKEND").is_none() {
        slint::BackendSelector::new()
            .backend_name("winit".into())
            .select()?;
    }
    // Before any controller or data directory exists.
    if bench {
        return ui_bench::run();
    }
    let runner = std::env::current_exe()?
        .with_file_name(format!("studio-runner{}", std::env::consts::EXE_SUFFIX));
    let network_driver = Rc::new(RefCell::new(
        smoke_network::case(&std::env::args().collect::<Vec<_>>())?
            .map(|case| smoke_network::Driver::prepare(case, &runner))
            .transpose()?,
    ));
    let network_active = network_driver.borrow().is_some();
    let single_driver = Rc::new(RefCell::new(
        if smoke_single::requested(&std::env::args().collect::<Vec<_>>())? {
            Some(smoke_single::Driver::prepare(&runner)?)
        } else {
            None
        },
    ));
    let single_active = single_driver.borrow().is_some();
    let app = Rc::new(RefCell::new(Controller::open(data_dir(), runner)?));
    let ui = MainWindow::new()?;
    #[cfg(target_os = "macos")]
    macos_keyboard::connect(ui.window());
    ui.set_mac_feth_open(studio_protocol::raw_profile_enabled(Backend::MacFeth));
    let network_open = studio_protocol::raw_profile_enabled(Backend::MacNetwork);
    ui.set_mac_network_open(network_open);
    ui.set_mac_network_supported(cfg!(target_os = "macos"));
    ui.set_linux_network_open(studio_protocol::raw_profile_enabled(Backend::LinuxPhysical));
    ui.set_windows_network_open(studio_protocol::raw_profile_enabled(
        Backend::WindowsPhysical,
    ));
    ui.set_network_profile_hint(
        network_ui::profile_hint(cfg!(target_os = "macos"), network_open).into(),
    );
    if let Some(backend) =
        Backend::native_physical().filter(|b| studio_protocol::raw_profile_enabled(*b))
    {
        ui.set_backend_index(network_ui::backend_index(backend));
        ui.set_job_targets("".into());
        ui.set_job_rate("100".into());
    }
    ui.set_authorization_available(cfg!(any(target_os = "macos", target_os = "linux", windows)));
    ui.set_process_view(true);
    ui.set_job_seed(
        (u32::from_ne_bytes(studio_protocol::new_id()?[..4].try_into().unwrap()).max(1))
            .to_string()
            .into(),
    );
    let rows = Rc::new(Rows::default());
    let history = Rc::new(RefCell::new(Vec::<studio_store::SavedScan>::new()));
    let history_edit = Rc::new(RefCell::new(None::<studio_store::SavedScan>));
    let profiles = Rc::new(RefCell::new(Vec::<studio_store::SavedProfile>::new()));
    let coverage = Rc::new(RefCell::new(None::<studio_inspection::ExportCoverage>));
    ui.set_rows(ModelRc::from(rows.clone()));
    rows.summary(&ui);
    let w = ui.as_weak();
    ui.on_check_settings(move || {
        if let Some(ui) = w.upgrade() {
            match draft(&ui).and_then(|j| network_ui::preview(&j)) {
                Ok(preview) => {
                    ui.set_job_valid(true);
                    ui.set_job_preview(preview.into());
                    ui.set_job_feedback(
                        if ui.get_backend_index() == 2 {
                            "Settings validated. Check network for route and interface details; scanning availability is shown above."
                        } else { "Settings validated. Access is checked when the scan starts." }.into(),
                    );
                }
                Err(e) => {
                    ui.set_job_valid(false);
                    ui.set_job_feedback(e.into());
                }
            }
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_draft_changed(move || {
        if let Some(ui) = w.upgrade() {
            action(&a, &ui, network_ui::changed_draft(&ui));
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_check_network(move || {
        if let Some(ui) = w.upgrade() {
            match draft(&ui) {
                Ok(job) => action(&a, &ui, Action::CheckNetwork(job)),
                Err(e) => ui.set_job_feedback(e.into()),
            }
        }
    });
    let w = ui.as_weak();
    ui.on_regenerate_seed(move || {
        if let Some(ui) = w.upgrade()
            && let Ok(id) = studio_protocol::new_id()
        {
            ui.set_job_seed(
                u32::from_ne_bytes(id[..4].try_into().unwrap())
                    .max(1)
                    .to_string()
                    .into(),
            );
            ui.invoke_settings_edited();
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_run_process_test(move || {
        if let Some(ui) = w.upgrade() {
            match draft(&ui) {
                Ok(job) => {
                    action(&a, &ui, Action::Start(job));
                    ui.set_settings_open(false);
                }
                Err(e) => ui.set_job_feedback(e.into()),
            }
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_pause_scan(move || {
        if let Some(ui) = w.upgrade() {
            action(&a, &ui, Action::Pause);
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_stop_scan(move || {
        if let Some(ui) = w.upgrade() {
            match a.borrow().send(Action::Stop) {
                Ok(()) => ui.set_process_stopping(true),
                Err(e) => ui.set_action_notice(e.into()),
            }
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_resume_scan(move || {
        if let Some(ui) = w.upgrade() {
            action(&a, &ui, Action::Resume);
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_lock_session(move || {
        if let Some(ui) = w.upgrade() {
            match network_ui::session_action(&ui) {
                Ok(request) => action(&a, &ui, request),
                Err(e) => ui.set_action_notice(e.into()),
            }
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_check_setup(move || {
        if let Some(ui) = w.upgrade() {
            match a.borrow().send(Action::CheckSetup) {
                Ok(()) => {
                    ui.set_setup_busy(true);
                    ui.set_setup_ready(false);
                    ui.set_setup_installable(false);
                    ui.set_setup_detail("Checking the bundled scanner helper…".into());
                }
                Err(e) => ui.set_setup_detail(e.into()),
            }
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_install_runner(move || {
        if let Some(ui) = w.upgrade() {
            match a.borrow().send(Action::InstallRunner) {
                Ok(()) => {
                    ui.set_setup_busy(true);
                    ui.set_setup_installable(false);
                    ui.set_setup_detail("Waiting for system installation permission…".into());
                }
                Err(e) => ui.set_setup_detail(e.into()),
            }
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_cancel_setup(move || {
        if let Some(ui) = w.upgrade() {
            action(&a, &ui, Action::CancelSetup);
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    let h = history.clone();
    let edit = history_edit.clone();
    ui.on_select_history(move |i| {
        if let (Some(ui), Some(s)) = (w.upgrade(), h.borrow().get(i as usize)) {
            if ui.get_process_active() || ui.get_history_busy() || ui.get_history_confirm_delete() {
                return;
            }
            match a.borrow().send(Action::Select(s.scan)) {
                Ok(()) => {
                    history_target(&ui, s);
                    if s.job.backend != Backend::Archived {
                        fill_settings(&ui, &s.job);
                    }
                    *edit.borrow_mut() = Some(s.clone());
                }
                Err(e) => ui.set_history_feedback(e.into()),
            }
        }
    });
    let w = ui.as_weak();
    let h = history.clone();
    let edit = history_edit.clone();
    ui.on_manage_history(move || {
        if let Some(ui) = w.upgrade() {
            if ui.get_process_active() || ui.get_history_busy() {
                return;
            }
            if let Some(s) = h.borrow().get(ui.get_history_index() as usize) {
                history_target(&ui, s);
                *edit.borrow_mut() = Some(s.clone());
                ui.set_history_open(true);
            }
        }
    });
    for deleting in [false, true] {
        let w = ui.as_weak();
        let a = app.clone();
        let edit = history_edit.clone();
        let callback = move || {
            let Some(ui) = w.upgrade() else { return };
            if ui.get_history_busy() || ui.get_process_active() {
                return;
            }
            if deleting && !ui.get_history_confirm_delete() {
                return;
            }
            let Some(s) = edit.borrow().clone() else {
                return;
            };
            let command = if deleting {
                Action::DeleteScan(s.scan)
            } else {
                Action::RenameScan {
                    id: s.scan,
                    name: ui.get_history_name().to_string(),
                }
            };
            match a.borrow().send(command) {
                Ok(()) => ui.set_history_busy(true),
                Err(e) => ui.set_history_feedback(e.into()),
            }
        };
        if deleting {
            ui.on_delete_history(callback);
        } else {
            ui.on_rename_history(callback);
        }
    }
    let w = ui.as_weak();
    let edit = history_edit.clone();
    ui.on_repeat_history(move || {
        let Some(ui) = w.upgrade() else { return };
        if ui.get_history_busy() || ui.get_process_active() || ui.get_history_confirm_delete() {
            return;
        }
        let Some(s) = edit.borrow().clone() else {
            return;
        };
        match repeat_job(&s) {
            Ok(job) => {
                fill_settings(&ui, &job);
                ui.invoke_settings_edited();
                ui.set_profile_index(-1);
                ui.set_profile_name("".into());
                ui.set_profile_loaded(false);
                ui.set_confirm_profile_delete(false);
                ui.set_profile_feedback(
                    "Repeated settings. The original scan is unchanged.".into(),
                );
                ui.set_history_open(false);
                ui.set_settings_open(true);
            }
            Err(e) => ui.set_history_feedback(e.into()),
        }
    });
    let w = ui.as_weak();
    let p = profiles.clone();
    ui.on_load_profile(move |i| {
        if let (Some(ui), Some(profile)) = (w.upgrade(), p.borrow().get(i as usize)) {
            fill_settings(&ui, &profile.job);
            ui.set_profile_name(profile.name.clone().into());
            ui.set_profile_loaded(true);
            ui.set_confirm_profile_delete(false);
            ui.invoke_settings_edited();
            ui.set_profile_feedback(
                format!("Loaded {}. Check settings before starting.", profile.name).into(),
            );
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    let p = profiles.clone();
    ui.on_save_profile(move |update| {
        if let Some(ui) = w.upgrade() {
            if ui.get_profile_busy() {
                return;
            }
            let id = if update {
                if !ui.get_profile_loaded() {
                    return;
                }
                let profiles = p.borrow();
                let Some(profile) = profiles.get(ui.get_profile_index() as usize) else {
                    return;
                };
                Some(profile.id)
            } else {
                None
            };
            let result = draft(&ui).and_then(|job| {
                a.borrow().send(Action::SaveProfile {
                    id,
                    name: ui.get_profile_name().to_string(),
                    job,
                })
            });
            match result {
                Ok(()) => ui.set_profile_busy(true),
                Err(e) => ui.set_profile_feedback(e.into()),
            }
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    let p = profiles.clone();
    ui.on_delete_profile(move || {
        if let Some(ui) = w.upgrade() {
            if ui.get_profile_busy() {
                return;
            }
            if let Some(profile) = p.borrow().get(ui.get_profile_index() as usize) {
                match a.borrow().send(Action::DeleteProfile(profile.id)) {
                    Ok(()) => ui.set_profile_busy(true),
                    Err(e) => ui.set_profile_feedback(e.into()),
                }
            }
        }
    });
    table_controls::connect(&ui, rows.clone());
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_row_action(move |mut row, kind| {
        if let Some(ui) = w.upgrade() {
            match kind.as_str() {
                "dns" => action(
                    &a,
                    &ui,
                    Action::LookupHosts {
                        ips: vec![row.ip.to_string()],
                        refresh: true,
                    },
                ),
                "nmap" => action(&a, &ui, Action::InspectHost(row.ip.to_string())),
                "http" | "https" => {
                    if let (Ok(ip), Ok(port)) = (
                        row.ip.parse::<std::net::Ipv4Addr>(),
                        row.port.parse::<u16>(),
                    ) {
                        row.evidence =
                            format!("{}\n\nAddress: {}://{}:{}/", row.evidence, kind, ip, port)
                                .into();
                    }
                }
                _ => {}
            }
            ui.set_inspector_details(row);
            ui.set_inspector_open(true);
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    ui.on_cancel_inspection(move || {
        if let Some(ui) = w.upgrade() {
            action(&a, &ui, Action::CancelInspection);
        }
    });
    let w = ui.as_weak();
    let a = app.clone();
    let r = rows.clone();
    ui.on_resolve_names(move || {
        if let Some(ui) = w.upgrade() {
            let t = r.table.borrow();
            let ips: std::collections::BTreeSet<_> = t
                .view
                .iter()
                .map(|i| &t.rows[*i])
                .filter(|row| t.selected.is_empty() || t.selected.contains(&row.id))
                .map(|row| row.cells[0].clone())
                .collect();
            action(
                &a,
                &ui,
                Action::LookupHosts {
                    ips: ips.into_iter().collect(),
                    refresh: false,
                },
            );
        }
    });
    let w = ui.as_weak();
    let r = rows.clone();
    let c = coverage.clone();
    ui.on_export_rows(move |format| {
        if let Some(ui) = w.upgrade() {
            if ui.get_exporting() {
                return;
            }
            let snapshot = r.export_rows();
            let scan_coverage = c.borrow().clone();
            if snapshot.is_empty() && scan_coverage.is_none() {
                ui.set_action_notice("No visible rows to export".into());
                return;
            }
            let json = format == "json";
            #[cfg(target_os = "macos")]
            if let Err(error) = macos_dialog_menu::install() {
                ui.set_action_notice(format!("Cannot open export dialog: {error}").into());
                return;
            }
            ui.set_exporting(true);
            let dialog = rfd::AsyncFileDialog::new()
                .set_file_name(if json {
                    "masscan-results.json"
                } else {
                    "masscan-results.csv"
                })
                .add_filter(
                    if json { "JSON" } else { "CSV" },
                    &[if json { "json" } else { "csv" }],
                )
                .save_file();
            let w = w.clone();
            std::thread::spawn(move || {
                let result = if let Some(file) = pollster::block_on(dialog) {
                    studio_inspection::write_export_with_coverage(
                        file.path(),
                        &snapshot,
                        scan_coverage.as_ref(),
                        json,
                    )
                    .map(|_| {
                        format!(
                            "Exported {} visible rows{}",
                            snapshot.len(),
                            if scan_coverage.is_some() {
                                " and whole-scan coverage"
                            } else {
                                ""
                            }
                        )
                    })
                } else {
                    Ok("Export cancelled".into())
                };
                let _ = w.upgrade_in_event_loop(move |ui| {
                    #[cfg(target_os = "macos")]
                    macos_dialog_menu::remove();
                    ui.set_exporting(false);
                    ui.set_action_notice(
                        result
                            .unwrap_or_else(|e| format!("Export failed: {e}"))
                            .into(),
                    );
                });
            });
        }
    });
    let timer = slint::Timer::default();
    let w = ui.as_weak();
    let a = app.clone();
    let m = rows.clone();
    let h = history.clone();
    let p = profiles.clone();
    let edit = history_edit.clone();
    let started = Instant::now();
    let success = Rc::new(Cell::new(false));
    let ok = success.clone();
    let phase = Rc::new(Cell::new(0));
    let phase2 = phase.clone();
    let driver = feth.as_ref().map(|f| {
        Rc::new(RefCell::new(match f.stage {
            Some(stage) => smoke_feth::Driver::for_stage(stage, Instant::now()),
            None => smoke_feth::Driver::new(smoke_feth::Plan::feth(), Instant::now()),
        }))
    });
    let feth_out = feth.map(|f| f.out_dir);
    let outcome = Rc::new(RefCell::new(None::<(bool, String)>));
    let finished = outcome.clone();
    let driver_active = driver.is_some();
    let session_active = session_smoke.is_some();
    let mut session_driver = session_smoke.map(smoke_session::Driver::new);
    let native = network_driver.clone();
    let single = single_driver.clone();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(50),
        move || {
            let Some(ui) = w.upgrade() else { return };
            let updates = a.borrow_mut().poll();
            if let Some(driver) = &mut history_driver { driver.observe(&updates); }
            if let Some(driver) = native.borrow_mut().as_mut() { driver.observe(&updates); }
            if let Some(driver) = single.borrow_mut().as_mut() { driver.observe(&updates); }
            if let Some(driver) = &mut session_driver { driver.observe(&updates); }
            // The `--smoke-feth` driver sees every update first, in order, and answers with the steps a user's
            // clicks would have produced; they run through `action` below, the same path as the buttons.
            let mut feth_steps = Vec::new();
            if let Some(d) = &driver {
                let mut d = d.borrow_mut();
                for u in &updates {
                    feth_steps.extend(d.step(Some(u), Instant::now(), smoke_feth::utc_now()));
                }
                feth_steps.extend(d.step(None, Instant::now(), smoke_feth::utc_now()));
            }
            if stop_smoke
                && phase2.get() == 0
                && updates
                    .iter()
                    .any(|u| matches!(u, Update::State(Status::Scanning, _)))
            {
                // A Stop click concurrent with an already queued Started event.
                phase2.set(1);
                ui.invoke_stop_scan();
            }
            for update in updates {
                match update {
                    Update::NetworkReadiness(value) => network_ui::readiness(&ui, value.as_ref()),
                    Update::NetworkCoverage(value) => {
                        *coverage.borrow_mut() = network_ui::coverage(&ui, value.as_deref());
                    }
                    Update::HistoryResult(result) => {
                        ui.set_history_busy(false);
                        if result.is_ok() {
                            ui.set_history_confirm_delete(false);
                            if let Some(target) = edit.borrow_mut().as_mut() {
                                if let Some(saved) =
                                    h.borrow().iter().find(|s| s.scan == target.scan)
                                {
                                    *target = saved.clone();
                                    history_target(&ui, saved);
                                } else {
                                    ui.set_history_open(false);
                                }
                            }
                        }
                        let text = result.unwrap_or_else(|e| format!("History change failed: {e}"));
                        ui.set_history_feedback(text.clone().into());
                        ui.set_action_notice(text.into());
                    }
                    Update::Clear => {
                        *coverage.borrow_mut() = network_ui::coverage(&ui, None);
                        clear_view(&m, &ui);
                        m.simulation.set(false);
                        m.archived.set(false);
                        ui.set_inspection_available(false);
                        ui.set_can_resume(false);
                        ui.set_scan_backend_label("No scan selected".into());
                    }
                    Update::ProfileResult(result) => {
                        ui.set_profile_busy(false);
                        ui.set_confirm_profile_delete(false);
                        ui.set_profile_feedback(
                            result
                                .unwrap_or_else(|e| format!("Profile change failed: {e}"))
                                .into(),
                        );
                    }
                    Update::Profiles(values, selected) => {
                        ui.set_profile_labels(ModelRc::new(slint::VecModel::from(
                            values
                                .iter()
                                .map(|p| slint::SharedString::from(p.name.as_str()))
                                .collect::<Vec<_>>(),
                        )));
                        ui.set_profile_index(
                            values
                                .iter()
                                .position(|p| Some(p.id) == selected)
                                .map(|i| i as i32)
                                .unwrap_or(-1),
                        );
                        ui.set_profile_loaded(selected.is_some());
                        *p.borrow_mut() = values;
                    }
                    Update::Reset(data, backend) => {
                        *coverage.borrow_mut() = network_ui::coverage(&ui, None);
                        ui.set_inspection_available(backend != Backend::Simulation);
                        m.simulation.set(backend == Backend::Simulation);
                        m.archived.set(backend == Backend::Archived);
                        ui.set_scan_backend_label(
                            if backend == Backend::Simulation {
                                "Simulation · no packets"
                            } else if backend == Backend::Archived {
                                "Archived history"
                            } else if backend.is_network() {
                                match backend {
                                    Backend::LinuxPhysical => "Linux network · raw packets",
                                    Backend::WindowsPhysical => "Windows network · raw packets",
                                    _ => "Mac network · raw packets",
                                }
                            } else {
                                "feth lab · raw packets"
                            }
                            .into(),
                        );
                        clear_view(&m, &ui);
                        m.add(data);
                    }
                    Update::Rows(data) => m.add(data),
                    Update::Hosts(values) => {
                        m.enrich(values);
                        if ui.get_inspector_open() {
                            let previous = ui.get_inspector_details();
                            let table = m.table.borrow();
                            if let Some(row) = table.rows.iter().find(|r| {
                                r.cells[0] == previous.ip.as_str()
                                    && r.cells[2] == previous.port.as_str()
                            }) {
                                ui.set_inspector_details(ResultRow {
                                    ip: row.cells[0].clone().into(),
                                    hostname: row.cells[1].clone().into(),
                                    port: row.cells[2].clone().into(),
                                    protocol: row.cells[3].clone().into(),
                                    service: row.cells[4].clone().into(),
                                    device: row.cells[5].clone().into(),
                                    discovered: row.cells[6].clone().into(),
                                    evidence: row.evidence.clone().into(),
                                    chosen: table.selected.contains(&row.id),
                                });
                            }
                        }
                    }
                    Update::Progress(sent, received) => ui.set_event_label(
                        format!(
                            "{} · latest run: sent {sent} · received {received}",
                            if m.simulation.get() {
                                "Simulation"
                            } else {
                                "TCP scan"
                            }
                        )
                        .into(),
                    ),
                    Update::Setup { busy, ready, installable, detail } => {
                        ui.set_setup_busy(busy);
                        ui.set_setup_ready(ready);
                        ui.set_setup_installable(installable);
                        ui.set_setup_detail(detail.into());
                    }
                    Update::Notice(text) => ui.set_action_notice(text.into()),
                    Update::History(data, selected) => {
                        ui.set_history_labels(ModelRc::new(slint::VecModel::from(
                            data.iter()
                                .map(|s| slint::SharedString::from(history_label(s)))
                                .collect::<Vec<_>>(),
                        )));
                        ui.set_history_index(
                            data.iter()
                                .position(|s| Some(s.scan) == selected)
                                .map(|i| i as i32)
                                .unwrap_or(-1),
                        );
                        *h.borrow_mut() = data;
                    }
                    Update::Authorization {
                        busy,
                        authorized,
                        detail,
                    } => {
                        ui.set_authorizing(busy);
                        ui.set_authorized(authorized);
                        ui.set_process_active(busy);
                        ui.set_process_stopping(false);
                        ui.set_process_status(if busy { "Authorizing" } else { "Ready" }.into());
                        ui.set_action_notice(detail.into());
                    }
                    Update::State(status, detail) => {
                        eprintln!("Studio: {status:?}: {detail}");
                        ui.set_process_preparing(status == Status::Preparing);
                        ui.set_process_status(if status == Status::Preparing { "Preparing network".into() } else { format!("{status:?}").into() });
                        ui.set_action_notice(detail.into());
                        ui.set_process_active(process_active(&status));
                        ui.set_can_resume(status == Status::Paused && !m.archived.get());
                        if !process_active(&status) {
                            ui.set_process_stopping(false);
                        }
                        if pause_smoke {
                            if status == Status::Scanning && phase2.get() == 0 {
                                phase2.set(1);
                                action(&a, &ui, Action::Pause);
                            } else if status == Status::Paused && phase2.get() == 1 {
                                phase2.set(2);
                                action(&a, &ui, Action::Resume);
                            } else if status == Status::Scanning && phase2.get() == 2 {
                                phase2.set(3);
                                ui.invoke_stop_scan();
                            } else if status == Status::Stopped && phase2.get() == 3 {
                                ok.set(true);
                            }
                        }
                        if smoke && status == Status::Completed {
                            ok.set(true);
                        }
                        if stop_smoke && status == Status::Stopped {
                            ok.set(true);
                        }
                    }
                }
            }
            m.summary(&ui);
            if let Some(driver) = &mut history_driver {
                let result = driver.tick(&ui, &m, &h.borrow(), coverage.borrow().as_ref());
                if !matches!(result, Ok(false)) {
                    let result = match driver.finish(&result) { Ok(()) => result, Err(e) => Err(e) };
                    *finished.borrow_mut() = Some(match result { Ok(_) => (true, String::new()), Err(e) => (false, e) });
                    history_driver = None;
                    let _ = slint::quit_event_loop();
                }
            }
            if let Some(driver) = single.borrow_mut().as_mut() {
                match driver.tick(&ui, m.as_ref()) {
                    Ok(false) => {},
                    result => {
                        *finished.borrow_mut() = Some(match result { Ok(_) => (true,String::new()), Err(e) => (false,e) });
                        let _ = slint::quit_event_loop();
                    }
                }
            }
            if let Some(driver) = native.borrow_mut().as_mut() {
                match driver.tick(&ui, m.row_count()) {
                    Ok(false) => {},
                    result => {
                        *finished.borrow_mut() = Some(match result { Ok(_) => (true,String::new()), Err(e) => (false,e) });
                        let _ = slint::quit_event_loop();
                    }
                }
            }
            if let Some(driver) = &mut session_driver {
                let result = driver.tick(&ui, m.row_count(), &h.borrow());
                if !matches!(result, Ok(false)) {
                    let result = match driver.finish(&result) { Ok(()) => result, Err(e) => Err(e) };
                    *finished.borrow_mut() = Some(match result { Ok(_) => (true, String::new()), Err(e) => (false, e) });
                    let _ = slint::quit_event_loop();
                }
            }
            let mut feth_steps = std::collections::VecDeque::from(feth_steps);
            while let Some(step) = feth_steps.pop_front() {
                match step {
                    smoke_feth::Step::GuardReady => {
                        if let Some(dir) = &feth_out {
                            let marker = serde_json::json!({"schema":1,"pid":std::process::id(),"utc":smoke_feth::utc_now()});
                            if let Err(e) = std::fs::write(dir.join("guard-ready.json"), marker.to_string())
                                && let Some(d) = &driver {
                                feth_steps.extend(d.borrow_mut().abort(format!("cannot write guard marker: {e}"), Instant::now(), smoke_feth::utc_now()));
                            }
                        }
                    }
                    // Start goes through the settings form and the Start button's callback, Stop through the Stop
                    // button; the rest are the controller actions the other buttons send.
                    smoke_feth::Step::Send(Action::Start(job)) => {
                        fill_settings(&ui, &job);
                        if draft(&ui).as_ref() == Ok(&job) {
                            ui.invoke_run_process_test();
                        } else if let Some(d) = &driver {
                            let reason =
                                "the settings form does not reproduce the planned job".to_string();
                            feth_steps.extend(d.borrow_mut().abort(
                                reason,
                                Instant::now(),
                                smoke_feth::utc_now(),
                            ));
                        }
                    }
                    smoke_feth::Step::Send(Action::Stop) => ui.invoke_stop_scan(),
                    smoke_feth::Step::Send(next) => action(&a, &ui, next),
                    smoke_feth::Step::Quit { ok, reason } => {
                        let written = match (&driver, &feth_out) {
                            (Some(d), Some(dir)) => {
                                serde_json::to_string_pretty(d.borrow().chronicle())
                                    .map_err(|e| e.to_string())
                                    .and_then(|text| {
                                        std::fs::write(dir.join("smoke.json"), text)
                                            .map_err(|e| format!("cannot write smoke.json: {e}"))
                                    })
                            }
                            _ => Ok(()),
                        };
                        save_screenshot(&ui);
                        *finished.borrow_mut() = Some(match written {
                            Ok(()) => (ok, reason),
                            Err(e) => (false, e),
                        });
                        let _ = slint::quit_event_loop();
                    }
                }
            }
            if (smoke || pause_smoke || stop_smoke)
                && (ok.get() || started.elapsed() > Duration::from_secs(25))
            {
                if let Some(p) = std::env::var_os("STUDIO_SCREENSHOT")
                    && let Ok(pixels) = ui.window().take_snapshot()
                {
                    let _ = image::save_buffer(
                        p,
                        pixels.as_bytes(),
                        pixels.width(),
                        pixels.height(),
                        image::ColorType::Rgba8,
                    );
                }
                let _ = slint::quit_event_loop();
            }
        },
    );
    if driver_active {
        ui.set_backend_index(0);
    }
    if smoke || pause_smoke || stop_smoke {
        ui.set_backend_index(1);
        if stop_smoke {
            // Exercise the native minimum-size layout in one packaged smoke.
            ui.window().set_size(slint::LogicalSize::new(820., 540.));
        }
        let mut job = Job::example(Backend::Simulation);
        if pause_smoke {
            job.rate = 4;
            job.ports = "8000-8031".into();
        }
        app.borrow().send(Action::Start(job))?;
    }
    ui.run()?;
    timer.stop();
    if driver_active || session_active || network_active || single_active || history_active {
        match outcome.borrow().as_ref() {
            Some((true, _)) => {}
            Some((false, reason)) => return Err(format!("UI acceptance failed: {reason}").into()),
            None => return Err("UI acceptance: the window closed before the run finished".into()),
        }
    }
    if (smoke || pause_smoke || stop_smoke) && !success.get() {
        return Err("UI smoke did not complete the expected lifecycle".into());
    }
    if network_active || single_active {
        // Destroy all callbacks holding Controller clones before recording joined.
        drop(timer);
        drop(ui);
        let controller = Rc::try_unwrap(app)
            .map_err(|_| "GUI callbacks still own the Controller")?
            .into_inner();
        drop(controller);
        if network_active {
            network_driver
                .borrow_mut()
                .take()
                .ok_or("Missing native GUI driver")?
                .finish()?;
        }
        if single_active {
            single_driver
                .borrow_mut()
                .take()
                .ok_or("Missing single-target GUI driver")?
                .finish()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn physical_profile_round_trip_keeps_legacy_backend_indices_and_emits_no_user_edit() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        let edits = Rc::new(Cell::new(0));
        let count = edits.clone();
        ui.on_settings_edited(move || count.set(count.get() + 1));
        let path = std::env::temp_dir().join(format!(
            "studio-ui-profiles-{}",
            studio_protocol::id_text(studio_protocol::new_id().unwrap())
        ));
        let mut store = studio_store::Store::open(&path).unwrap();
        for (backend, index) in [
            (Backend::MacFeth, 0),
            (Backend::Simulation, 1),
            (Backend::MacNetwork, 2),
        ] {
            let mut job = Job::example(backend);
            job.seed = u64::MAX.to_string();
            let saved = store
                .save_profile(None, &format!("Profile {index}"), &job)
                .unwrap();
            assert_eq!(saved.job, job);
            let job = store
                .profiles()
                .unwrap()
                .into_iter()
                .find(|p| p.id == saved.id)
                .unwrap()
                .job;
            fill_settings(&ui, &job);
            assert_eq!(ui.get_backend_index(), index);
            assert_eq!(draft(&ui).unwrap(), job);
        }
        assert_eq!(
            edits.get(),
            0,
            "restoring settings must not enqueue a draft edit after History coverage"
        );
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn physical_history_can_repeat_valid_settings_without_preparing_an_adapter() {
        let saved = studio_store::SavedScan {
            scan: [1; 16],
            attempt: [2; 16],
            job: Job::example(Backend::MacNetwork),
            status: Status::Stopped,
            checkpoint: None,
            network_report: None,
            name: None,
            created_at: None,
            detail: String::new(),
            next_index: None,
        };
        assert_eq!(repeat_job(&saved).unwrap(), saved.job);
    }
    #[test]
    fn stage_cli_rejects_unknown_conflicting_and_non_mac_stages() {
        let env = |_: &str| Some(std::ffi::OsString::from("/test"));
        for args in [
            vec!["--smoke-feth-stage=unknown"],
            vec!["--smoke-feth-stage=pause", "--smoke-feth"],
            vec!["--smoke-feth-stage=pause", "--smoke-feth-stage=resume"],
            vec!["--smoke-feth-stage=pause", "--smoke"],
        ] {
            let args = args.into_iter().map(String::from).collect::<Vec<_>>();
            assert!(smoke_feth_config(&args, env, true).is_err());
        }
        let args = vec!["--smoke-feth-stage=resume".into()];
        assert!(smoke_feth_config(&args, env, false).is_err());
        assert!(smoke_feth_config(&args, env, true).unwrap().is_some());
    }

    #[test]
    fn smoke_feth_requires_macos_data_dir_and_out_dir() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let env = |data: bool, out: bool| {
            move |k: &str| match k {
                "STUDIO_DATA_DIR" if data => Some("/d".into()),
                "STUDIO_SMOKE_OUT" if out => Some("/o".into()),
                _ => None,
            }
        };
        let flag = args(&["studio-ui", "--smoke-feth"]);
        assert!(
            smoke_feth_config(&args(&["studio-ui"]), env(false, false), false)
                .unwrap()
                .is_none()
        );
        let ok = smoke_feth_config(&flag, env(true, true), true)
            .unwrap()
            .unwrap();
        assert_eq!(ok.out_dir, PathBuf::from("/o"));
        assert!(
            smoke_feth_config(&flag, env(true, true), false)
                .unwrap_err()
                .contains("macOS")
        );
        assert!(
            smoke_feth_config(&flag, env(false, true), true)
                .unwrap_err()
                .contains("STUDIO_DATA_DIR")
        );
        assert!(
            smoke_feth_config(&flag, env(true, false), true)
                .unwrap_err()
                .contains("STUDIO_SMOKE_OUT")
        );
        let both = args(&["studio-ui", "--smoke-feth", "--smoke"]);
        assert!(smoke_feth_config(&both, env(true, true), true).is_err());
    }
    #[test]
    fn repeat_is_exact_configuration_without_checkpoint_or_archived_execution() {
        let mut saved = studio_store::SavedScan {
            scan: [1; 16],
            attempt: [2; 16],
            job: Job::example(Backend::Simulation),
            status: Status::Paused,
            checkpoint: Some(vec![1, 2, 3]),
            network_report: None,
            next_index: Some("42".into()),
            detail: "paused".into(),
            name: Some("Office".into()),
            created_at: None,
        };
        saved.job.seed = u64::MAX.to_string();
        assert_eq!(repeat_job(&saved).unwrap(), saved.job);
        assert_eq!(saved.checkpoint, Some(vec![1, 2, 3]));
        assert!(history_label(&saved).contains("Office"));
        assert!(history_label(&saved).contains("Unknown date"));
        saved.job.backend = Backend::Archived;
        assert!(repeat_job(&saved).is_err());
    }
    #[test]
    fn archived_ready_history_does_not_lock_the_ui_as_an_active_scan() {
        assert!(!process_active(&Status::Ready));
        for status in [
            Status::Starting,
            Status::Preparing,
            Status::Scanning,
            Status::Saving,
        ] {
            assert!(process_active(&status));
        }
    }
    #[test]
    fn export_uses_filtered_sorted_view_and_never_leaks_hidden_port_details() {
        let rows = Rows::default();
        rows.add(
            [("198.18.0.2", 80), ("198.18.0.2", 443), ("198.18.0.10", 80)]
                .into_iter()
                .map(|(ip, port)| studio_store::SavedRow {
                    row: studio_protocol::Row {
                        ip: ip.into(),
                        port,
                        open: true,
                    },
                    discovered_at: None,
                })
                .collect(),
        );
        let mut h = studio_inspection::HostInfo::new("198.18.0.2".into());
        h.hostname = Some("fixture.local".into());
        h.inspection = Some(studio_inspection::Inspection {
            ip: h.ip.clone(),
            ports: vec![80, 443],
            checked_at: "2026-10-26T00:00:00Z".into(),
            services: vec![
                studio_inspection::Service {
                    port: 80,
                    name: "http".into(),
                    ..Default::default()
                },
                studio_inspection::Service {
                    port: 443,
                    name: "secret-hidden-port".into(),
                    ..Default::default()
                },
            ],
        });
        rows.enrich(vec![h]);
        rows.table.borrow_mut().filter("80");
        rows.table.borrow_mut().sort(0, true);
        let snapshot = rows.export_rows();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot[0].ip, "198.18.0.10");
        assert_eq!(snapshot[1].hostname, Some("fixture.local".into()));
        let json = studio_inspection::json(&snapshot).unwrap();
        assert!(!json.contains("secret-hidden-port"));
        let export: serde_json::Value = serde_json::from_str(&json).unwrap();
        let exported_rows = export["rows"].as_array().unwrap();
        assert_eq!(exported_rows.len(), 2);
        assert!(exported_rows.iter().all(|row| row["port"] == 80));
        assert!(exported_rows[0]["inspection"].is_null());
        assert_eq!(exported_rows[1]["inspection"]["port"], 80);
        assert!(snapshot.iter().all(|r| r.discovered_at.is_none()));
        let coverage = studio_inspection::ExportCoverage {
            original_job: studio_inspection::ExportJob {
                ports: "80,443".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let physical = studio_inspection::json_with_coverage(&snapshot, Some(&coverage)).unwrap();
        assert!(!physical.contains("secret-hidden-port"));
        let physical: serde_json::Value = serde_json::from_str(&physical).unwrap();
        assert_eq!(physical["rows"].as_array().unwrap().len(), 2);
        assert!(
            physical["rows"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["port"] == 80)
        );
        assert_eq!(physical["coverage"]["original_job"]["ports"], "80,443");
    }
}
