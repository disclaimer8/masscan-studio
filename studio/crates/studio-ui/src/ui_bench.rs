//! `--bench`: the 100,000-row filter workload on the real window, result model and table callbacks.
//! It opens no controller, database, runner or socket, and never reads user history. It reports
//! numbers and does not judge them: a result is valid only for the machine and renderer it names.
use super::*;
use studio_table::{
    INITIAL_ROWS,
    benchmark::{Action as Step, Benchmark, Mode},
    producer::Producer,
};

const CLEANUP_CYCLES: usize = 5;

pub fn requested(args: &[String]) -> Result<bool, String> {
    if !args.iter().any(|a| a == "--bench") {
        return Ok(false);
    }
    if args.iter().any(|a| a.starts_with("--smoke")) {
        return Err("--bench cannot be combined with a smoke mode".into());
    }
    Ok(true)
}

/// Fill the product model as a loaded history does: table rows plus the per-endpoint indexes.
fn load(rows: &Rows) {
    *rows.table.borrow_mut() = Table::new(INITIAL_ROWS);
    {
        let table = rows.table.borrow();
        for row in &table.rows {
            index(rows, row);
        }
    }
    rows.changed();
}
fn index(rows: &Rows, row: &studio_table::Row) {
    rows.keys.borrow_mut().insert((row.ip, row.port), row.id);
    rows.host_rows
        .borrow_mut()
        .entry(row.ip)
        .or_default()
        .push(row.id as usize);
    rows.observations.borrow_mut().push(studio_store::SavedRow {
        row: studio_protocol::Row {
            ip: row.cells[0].clone(),
            port: row.port,
            open: true,
        },
        discovered_at: Some(row.cells[6].clone()),
    });
}
/// One stream batch: the same table merge and model reset as `Rows::add`.
fn apply(rows: &Rows, changes: Vec<Change>) {
    for change in &changes {
        if let Change::Append(row) = change {
            index(rows, row);
        }
    }
    rows.table.borrow_mut().apply(changes);
    rows.changed();
}

/// Resident memory of this process in KiB: (current, peak). Unavailable values stay null.
fn resident_kib() -> (Option<u64>, Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let field = |name: &str| {
            status.lines().find_map(|l| {
                l.strip_prefix(name)?
                    .split_whitespace()
                    .next()?
                    .parse()
                    .ok()
            })
        };
        (field("VmRSS:"), field("VmHWM:"))
    }
    #[cfg(target_os = "macos")]
    {
        let current = std::process::Command::new("/bin/ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok()?.trim().parse().ok());
        (current, None)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        (None, None)
    }
}

/// GL_RENDERER of the current context, so a software rasterizer is not mistaken for a GPU.
fn gl_renderer(api: &slint::GraphicsAPI) -> Option<String> {
    let slint::GraphicsAPI::NativeOpenGL { get_proc_address } = api else {
        return None;
    };
    const GL_RENDERER: u32 = 0x1F01;
    let get_string = get_proc_address(c"glGetString");
    if get_string.is_null() {
        return None;
    }
    // SAFETY: Slint calls the notifier with its GL context current, and the pointer it returned
    // is glGetString, whose signature is fixed by OpenGL. The result is a static C string or null.
    unsafe {
        let get_string: extern "system" fn(u32) -> *const std::ffi::c_char =
            std::mem::transmute(get_string);
        let name = get_string(GL_RENDERER);
        (!name.is_null()).then(|| {
            std::ffi::CStr::from_ptr(name)
                .to_string_lossy()
                .into_owned()
        })
    }
}

struct Run {
    // None until the first empty frame is on screen and the rows are loaded.
    benchmark: Option<Benchmark>,
    producer: Option<Producer>,
    frames: usize,
    renderer: Option<String>,
    memory: Vec<serde_json::Value>,
    result: Option<Result<(), String>>,
}
impl Run {
    fn memory(&mut self, phase: &str) {
        let (rss, peak) = resident_kib();
        self.memory
            .push(serde_json::json!({"phase": phase, "rss_kib": rss, "peak_kib": peak}));
    }
}

type Shared = (Rc<RefCell<Run>>, Rc<Rows>);
thread_local! {
    // Callbacks posted to the event loop must be Send, so they reach the run through this handle.
    static RUN: RefCell<Option<Shared>> = const { RefCell::new(None) };
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let ui = MainWindow::new()?;
    let rows = Rc::new(Rows {
        simulation: Cell::new(true),
        ..Rows::default()
    });
    ui.set_rows(ModelRc::from(rows.clone()));
    ui.set_scan_backend_label("Benchmark · synthetic".into());
    table_controls::connect(&ui, rows.clone());
    let run = Rc::new(RefCell::new(Run {
        benchmark: None,
        producer: None,
        frames: 0,
        renderer: None,
        memory: vec![],
        result: None,
    }));

    RUN.set(Some((run.clone(), rows.clone())));
    let r = run.clone();
    ui.window()
        .set_rendering_notifier(move |state, api| {
            if !matches!(state, slint::RenderingState::AfterRendering) {
                return;
            }
            let mut run = r.borrow_mut();
            run.frames += 1;
            if run.renderer.is_none() {
                run.renderer = gl_renderer(api);
            }
            // Queued behind the current redraw: it runs after the frame was submitted.
            if let Some(revision) = run.benchmark.as_mut().and_then(Benchmark::frame_ready) {
                let _ = slint::invoke_from_event_loop(move || {
                    RUN.with_borrow(|state| {
                        let Some((run, rows)) = state else { return };
                        let (visible, received) = {
                            let table = rows.table.borrow();
                            (table.view.len(), table.received)
                        };
                        if let Some(b) = run.borrow_mut().benchmark.as_mut() {
                            b.rendered(revision, visible, received);
                        }
                    });
                });
            }
        })
        .map_err(|e| {
            format!("--bench needs a renderer with frame notifications (winit-femtovg): {e}")
        })?;

    let timer = slint::Timer::default();
    let w = ui.as_weak();
    let r = run.clone();
    let m = rows.clone();
    // Same period and summary refresh as the application's own timer.
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(50),
        move || {
            let Some(ui) = w.upgrade() else { return };
            m.summary(&ui);
            let step = {
                let mut run = r.borrow_mut();
                if run.frames == 0 {
                    ui.window().request_redraw();
                    return;
                }
                if run.benchmark.is_none() {
                    run.memory("empty_window");
                    load(&m);
                    run.memory("loaded");
                    run.benchmark = Some(Benchmark::new(Mode::Bench));
                    return;
                }
                let drained = run
                    .producer
                    .as_ref()
                    .is_some_and(|p| p.stats.done.load(std::sync::atomic::Ordering::Relaxed));
                run.benchmark.as_mut().unwrap().next(drained)
            };
            match step {
                None => {}
                Some(Step::Filter(query)) => {
                    if let Some(b) = r.borrow_mut().benchmark.as_mut() {
                        b.begin_filter(query.clone());
                    }
                    // The search field's `edited` handler: filter, model reset, summary.
                    ui.invoke_filter(query.into());
                    ui.window().request_redraw();
                }
                Some(Step::StartStream) => {
                    let mut run = r.borrow_mut();
                    run.memory("idle_filters");
                    run.producer = Some(Producer::start(INITIAL_ROWS as u64, |changes, ack| {
                        slint::invoke_from_event_loop(move || {
                            RUN.with_borrow(|state| {
                                if let Some((_, rows)) = state {
                                    apply(rows, changes);
                                    let _ = ack.send(());
                                }
                            });
                        })
                        .is_ok()
                    }));
                }
                Some(Step::Finish) => {
                    // A slow machine may still have a queued batch: it must not reach the table that `finish` clears.
                    RUN.set(None);
                    let result = finish(&ui, &m, &mut r.borrow_mut());
                    r.borrow_mut().result = Some(result);
                    let _ = slint::quit_event_loop();
                }
            }
        },
    );
    let ran = ui.run();
    timer.stop();
    RUN.set(None);
    ran?;
    let result = run.borrow_mut().result.take();
    result
        .unwrap_or_else(|| Err("the window closed before the benchmark finished".into()))
        .map_err(Into::into)
}

fn finish(ui: &MainWindow, rows: &Rows, run: &mut Run) -> Result<(), String> {
    run.memory("stream_filters");
    let (total, received) = {
        let table = rows.table.borrow();
        (table.rows.len(), table.received)
    };
    let on_time = run.producer.as_ref().is_some_and(|p| {
        p.stats.report();
        p.stats.meets_target()
    });
    run.producer = None;
    for cycle in 1..=CLEANUP_CYCLES {
        clear_view(rows, ui);
        load(rows);
        run.memory(&format!("reloaded_{cycle}"));
    }
    clear_view(rows, ui);
    run.memory("cleared");
    let renderer = run.renderer.clone().unwrap_or_else(|| "unknown".into());
    let benchmark = run.benchmark.as_ref().unwrap();
    benchmark.report(&renderer, total, received, on_time);
    let complete = benchmark.evidence_complete(received);
    let size = ui.window().size();
    println!(
        "{}",
        serde_json::json!({
            "event": "ui_bench", "schema": 1,
            "commit": std::env::var("STUDIO_BENCH_COMMIT").ok(),
            "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
            "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            "cpus": std::thread::available_parallelism().ok().map(|n| n.get()),
            "slint_backend": std::env::var("SLINT_BACKEND").ok(),
            "gl_renderer": run.renderer,
            "window_px": [size.width, size.height],
            "initial_rows": INITIAL_ROWS, "memory": run.memory,
            "workload_complete": complete, "producer_on_time": on_time,
            "goals": {"filter_p95_ms": 100, "rss_mib": 512},
            "scope": "UI process with synthetic rows; no controller, database, runner or packets",
        })
    );
    if complete {
        Ok(())
    } else {
        Err("the benchmark workload is incomplete; its numbers are not comparable".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bench_is_explicit_and_exclusive() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(requested(&args(&["studio-ui"])), Ok(false));
        assert_eq!(requested(&args(&["studio-ui", "--bench"])), Ok(true));
        assert!(requested(&args(&["studio-ui", "--bench", "--smoke-pause"])).is_err());
    }

    #[test]
    fn synthetic_load_and_stream_keep_the_product_indexes_consistent() {
        let rows = Rows::default();
        load(&rows);
        let next = INITIAL_ROWS as u64;
        apply(
            &rows,
            vec![
                Change::Append(studio_table::Row::synthetic(next)),
                Change::Update(studio_table::Row::updated(0, 7)),
            ],
        );
        assert_eq!(rows.row_count(), INITIAL_ROWS + 1);
        assert_eq!(rows.table.borrow().received, 2);
        assert_eq!(rows.keys.borrow().len(), INITIAL_ROWS + 1);
        let exported = rows.export_rows();
        assert_eq!(exported.len(), INITIAL_ROWS + 1);
        let table = rows.table.borrow();
        assert_eq!(
            exported.last().unwrap().ip,
            table.rows.last().unwrap().cells[0]
        );
        assert_eq!(rows.row_data(0).unwrap().device, "updated-7");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn resident_memory_is_measured() {
        assert!(resident_kib().0.unwrap() > 1024);
    }
}
