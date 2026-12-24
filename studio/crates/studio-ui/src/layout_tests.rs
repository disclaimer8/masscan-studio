use super::*;
use i_slint_backend_testing::ElementHandle;

#[test]
fn header_controls_fit_minimum_width_in_idle_and_authorizing_states() {
    i_slint_backend_testing::init_no_event_loop();
    let ui = MainWindow::new().unwrap();
    ui.set_scan_backend_label("Simulation · no packets".into());
    ui.set_authorization_available(true);
    ui.show().unwrap();
    for width in [820., 950., 1099., 1100., 1160.] {
        ui.window().set_size(slint::LogicalSize::new(width, 540.));
        for authorizing in [false, true] {
            ui.set_authorizing(authorizing);
            let mut previous_right = 0.;
            for label in [
                "History…",
                "New scan",
                "Scanner setup",
                if authorizing {
                    "Cancel authorization"
                } else {
                    "Authorize"
                },
                "Theme: System",
            ] {
                let item = ElementHandle::find_by_accessible_label(&ui, label)
                    .next()
                    .expect(label);
                let pos = item.absolute_position();
                let size = item.size();
                assert!(
                    pos.x >= previous_right && pos.x + size.width <= width,
                    "{label} overlaps or clips at width={width}, authorizing={authorizing}: x={}, width={}, previous_right={previous_right}",
                    pos.x,
                    size.width
                );
                assert!(
                    pos.y >= 0. && pos.y + size.height <= 110.,
                    "{label} left the header"
                );
                previous_right = pos.x + size.width;
            }
            let mode = ElementHandle::find_by_accessible_label(&ui, "Simulation · no packets")
                .next()
                .unwrap();
            let history = ElementHandle::find_by_accessible_label(&ui, "History…")
                .next()
                .unwrap();
            let status = ElementHandle::find_by_accessible_label(&ui, "Ready")
                .next()
                .unwrap();
            let mode_right = mode.absolute_position().x + mode.size().width;
            assert!(status.absolute_position().x >= mode_right);
            assert!(status.absolute_position().x + status.size().width <= width);
            if width >= 1100. {
                assert!(history.absolute_position().x >= mode_right);
                assert!(status.absolute_position().x >= previous_right);
            } else {
                assert!(
                    history.absolute_position().y
                        >= mode.absolute_position().y + mode.size().height
                );
            }
        }
    }
}

#[test]
fn wait_and_retries_align_with_ports_and_rate_without_clipping() {
    i_slint_backend_testing::init_no_event_loop();
    let ui = MainWindow::new().unwrap();
    ui.set_settings_open(true);
    ui.show().unwrap();
    // The label text and its input share one accessible label.
    let bounds = |label: &str| {
        let items: Vec<_> = ElementHandle::find_by_accessible_label(&ui, label).collect();
        assert_eq!(items.len(), 2, "{label}");
        let edge = |f: fn(&ElementHandle) -> f32, pick: fn(f32, f32) -> f32| {
            items.iter().map(f).reduce(pick).unwrap()
        };
        (
            edge(|i| i.absolute_position().x, f32::min),
            edge(|i| i.absolute_position().y, f32::min),
            edge(|i| i.absolute_position().x + i.size().width, f32::max),
            edge(|i| i.absolute_position().y + i.size().height, f32::max),
        )
    };
    for (width, height) in [(820., 540.), (1160., 740.)] {
        ui.window().set_size(slint::LogicalSize::new(width, height));
        let ports = bounds("TCP ports");
        let rate = bounds("Rate · packets/s");
        let wait = bounds("Wait · seconds");
        let retries = bounds("Retries");
        let exclude = bounds("Exclude · optional");
        assert_eq!((wait.0, retries.0), (ports.0, rate.0), "columns at {width}");
        assert_eq!(
            (wait.1, wait.3),
            (retries.1, retries.3),
            "one row at {width}"
        );
        assert!(
            wait.1 >= ports.3 && wait.3 <= exclude.1,
            "rows overlap at {width}"
        );
        assert!(
            wait.2 <= retries.0 && retries.2 <= width,
            "clipped at {width}"
        );
    }
}

#[test]
fn typing_wait_and_retries_invalidates_checked_settings() {
    i_slint_backend_testing::init_no_event_loop();
    let ui = MainWindow::new().unwrap();
    ui.set_settings_open(true);
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(1160., 740.));
    for (label, expected) in [("Wait · seconds", "39"), ("Retries", "09")] {
        ui.set_job_valid(true);
        let entry = ElementHandle::find_by_accessible_label(&ui, label)
            .find(|e| {
                e.accessible_role() == Some(i_slint_backend_testing::AccessibleRole::TextInput)
            })
            .expect(label);
        let (pos, size) = (entry.absolute_position(), entry.size());
        let position =
            slint::LogicalPosition::new(pos.x + size.width - 2., pos.y + size.height / 2.);
        let button = slint::platform::PointerEventButton::Left;
        for event in [
            slint::platform::WindowEvent::PointerPressed { position, button },
            slint::platform::WindowEvent::PointerReleased { position, button },
            slint::platform::WindowEvent::KeyPressed { text: "9".into() },
            slint::platform::WindowEvent::KeyReleased { text: "9".into() },
        ] {
            ui.window().dispatch_event(event);
        }
        assert!(!ui.get_job_valid(), "{label} edit must require a new check");
        let value = if label == "Retries" {
            ui.get_job_retries()
        } else {
            ui.get_job_wait()
        };
        assert_eq!(value, expected);
    }
}

fn by_label(ui: &MainWindow, label: &str) -> ElementHandle {
    // A button's inner Text repeats its label; take the element that has the role.
    ElementHandle::find_by_accessible_label(ui, label)
        .find(|e| e.accessible_role() == Some(i_slint_backend_testing::AccessibleRole::Button))
        .expect(label)
}

#[test]
fn accessible_button_action_follows_the_enabled_state() {
    i_slint_backend_testing::init_no_event_loop();
    let ui = MainWindow::new().unwrap();
    let locks = Rc::new(Cell::new(0));
    let count = locks.clone();
    ui.on_lock_session(move || count.set(count.get() + 1));
    let names = Rc::new(Cell::new(0));
    let count = names.clone();
    ui.on_resolve_names(move || count.set(count.get() + 1));
    ui.set_authorization_available(true);
    ui.show().unwrap();

    let authorize = by_label(&ui, "Authorize");
    assert_eq!(authorize.accessible_enabled(), Some(true));
    authorize.invoke_accessible_default_action();
    assert_eq!(locks.get(), 1);

    let resolve = by_label(&ui, "Names");
    assert_eq!(resolve.accessible_enabled(), Some(false));
    resolve.invoke_accessible_default_action();
    assert_eq!(names.get(), 0, "a disabled button ran its action");
    ui.set_inspection_available(true);
    assert_eq!(resolve.accessible_enabled(), Some(true));
    resolve.invoke_accessible_default_action();
    assert_eq!(names.get(), 1);

    // The action also opens an in-app view, exactly as a click does.
    by_label(&ui, "New scan").invoke_accessible_default_action();
    assert!(ui.get_settings_open());
}

fn result_table() -> (MainWindow, Rc<Rows>) {
    i_slint_backend_testing::init_no_event_loop();
    let ui = MainWindow::new().unwrap();
    let rows = Rc::new(Rows::default());
    *rows.table.borrow_mut() = Table::new(5);
    ui.set_rows(ModelRc::from(rows.clone()));
    table_controls::connect(&ui, rows.clone());
    rows.changed();
    rows.summary(&ui);
    ui.show().unwrap();
    (ui, rows)
}

#[test]
fn accessible_menu_action_follows_the_enabled_state() {
    let (ui, _rows) = result_table();
    let actions = Rc::new(RefCell::new(Vec::new()));
    let log = actions.clone();
    ui.on_row_action(move |row, kind| log.borrow_mut().push(format!("{kind} {}", row.ip)));
    ui.invoke_choose(1, false, false);
    by_label(&ui, "Actions…").invoke_accessible_default_action();
    let dns = by_label(&ui, "Refresh hostname");
    assert_eq!(dns.accessible_enabled(), Some(false));
    dns.invoke_accessible_default_action();
    assert!(actions.borrow().is_empty(), "a disabled menu item ran");
    ui.set_inspection_available(true);
    assert_eq!(dns.accessible_enabled(), Some(true));
    dns.invoke_accessible_default_action();
    assert_eq!(*actions.borrow(), [format!("dns {}", ui.get_details().ip)]);
}

#[test]
fn accessible_sort_headers_announce_direction_and_sort() {
    let (ui, rows) = result_table();
    by_label(&ui, "Port, not sorted").invoke_accessible_default_action();
    assert_eq!((ui.get_sort_column(), ui.get_sort_descending()), (2, false));
    assert_eq!(rows.table.borrow().row(0).unwrap().port, 22);
    by_label(&ui, "Port, sorted ascending").invoke_accessible_default_action();
    assert_eq!(rows.table.borrow().row(0).unwrap().port, 8080);
    by_label(&ui, "Port, sorted descending");
    by_label(&ui, "IP address, not sorted");
}

#[test]
fn accessible_rows_expose_and_change_selection() {
    let (ui, rows) = result_table();
    let row = |index: usize| {
        let label = {
            let table = rows.table.borrow();
            let cells = &table.row(index).unwrap().cells;
            format!("{} {} {}", cells[0], cells[1], cells[2])
        };
        ElementHandle::find_by_accessible_label(&ui, &label)
            .next()
            .expect("row")
    };
    assert_eq!(row(2).accessible_item_selectable(), Some(true));
    assert_eq!(row(2).accessible_item_index(), Some(2));
    assert_eq!(row(2).accessible_item_selected(), Some(false));
    row(2).invoke_accessible_default_action();
    assert_eq!(row(2).accessible_item_selected(), Some(true));
    row(3).invoke_accessible_default_action();
    assert_eq!(row(2).accessible_item_selected(), Some(false));
    assert_eq!(ui.get_selection_count(), 1);
    assert_eq!(ui.get_active_row(), 3);
}

#[test]
fn accessible_clear_filter_button_clears_the_text() {
    let (ui, _rows) = result_table();
    ui.invoke_filter("https".into());
    by_label(&ui, "Clear filter text").invoke_accessible_default_action();
    assert_eq!(ui.get_filter_query(), "");
    assert_eq!(
        ElementHandle::find_by_accessible_label(&ui, "Results")
            .find_map(|e| e.accessible_item_count()),
        Some(5)
    );
}

#[test]
fn full_window_overlays_hide_the_controls_they_cover() {
    use slint::platform::{PointerEventButton::Left, WindowEvent};
    let (ui, _rows) = result_table();
    let header = by_label(&ui, "IP address, not sorted");
    let (at, size) = (header.absolute_position(), header.size());
    let position = slint::LogicalPosition::new(at.x + 20., at.y + size.height / 2.);
    let click = || {
        for event in [
            WindowEvent::PointerPressed {
                position,
                button: Left,
            },
            WindowEvent::PointerReleased {
                position,
                button: Left,
            },
        ] {
            ui.window().dispatch_event(event);
        }
    };
    // Hidden controls take no pointer input and are marked hidden for screen readers.
    type SetOpen = fn(&MainWindow, bool);
    let overlays: [(&str, SetOpen); 4] = [
        ("settings", MainWindow::set_settings_open),
        ("history", MainWindow::set_history_open),
        ("setup", MainWindow::set_setup_open),
        ("coverage", MainWindow::set_coverage_open),
    ];
    for (name, set_open) in overlays {
        set_open(&ui, true);
        click();
        assert_eq!(ui.get_sort_column(), -1, "{name} let a covered header sort");
        set_open(&ui, false);
    }
    click();
    assert_eq!(ui.get_sort_column(), 0);
}

#[test]
fn accessible_about_action_opens_the_popup() {
    let (ui, _rows) = result_table();
    let shown = || ElementHandle::find_by_element_type_name(&ui, "AboutSlint").count();
    assert_eq!(shown(), 0);
    by_label(&ui, "About Slint").invoke_accessible_default_action();
    assert_eq!(shown(), 1);
}
