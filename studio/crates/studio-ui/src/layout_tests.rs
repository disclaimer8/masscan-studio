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
