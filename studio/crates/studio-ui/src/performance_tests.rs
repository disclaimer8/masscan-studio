//! Offline measurements of the actual UI result model, without rendering or I/O.
use super::*;
use std::{hint::black_box, net::Ipv4Addr};

fn model() -> Rows {
    Rows::default()
}

fn observations(start: usize, count: usize) -> Vec<studio_store::SavedRow> {
    (start..start + count)
        .map(|i| studio_store::SavedRow {
            row: studio_protocol::Row {
                ip: Ipv4Addr::from(0xc612_0000 + (i / 10) as u32).to_string(),
                port: (i % 10 + 1) as u16,
                open: true,
            },
            discovered_at: Some("2026-11-14T00:00:00Z".into()),
        })
        .collect()
}

#[test]
fn enrichment_keeps_all_ports_and_latest_duplicate_observation() {
    let rows = model();
    rows.add(observations(0, 20));
    let mut updated = observations(0, 1).remove(0);
    updated.row.open = false;
    updated.discovered_at = Some("2026-11-14T01:00:00Z".into());
    rows.add(vec![updated.clone(), updated]);
    let mut info = studio_inspection::HostInfo::new("198.18.0.0".into());
    info.hostname = Some("first.example.invalid".into());
    info.dns_state = studio_inspection::CheckState::Complete;
    let mut latest = info.clone();
    latest.hostname = Some("latest.example.invalid".into());
    rows.enrich(vec![info, latest]);
    let exported = rows.export_rows();
    assert_eq!(exported.len(), 20);
    assert!(!exported[0].open);
    assert_eq!(
        exported[0].discovered_at.as_deref(),
        Some("2026-11-14T01:00:00Z")
    );
    assert!(
        exported[..10]
            .iter()
            .all(|r| r.hostname.as_deref() == Some("latest.example.invalid"))
    );
    assert!(exported[10..].iter().all(|r| r.hostname.is_none()));
    rows.table.borrow_mut().filter("latest.example.invalid");
    rows.table.borrow_mut().sort(2, true);
    assert_eq!(
        rows.export_rows()
            .iter()
            .map(|r| r.port)
            .collect::<Vec<_>>(),
        [10, 9, 8, 7, 6, 5, 4, 3, 2, 1]
    );
}

#[test]
fn clearing_history_discards_host_row_positions_before_new_results() {
    i_slint_backend_testing::init_no_event_loop();
    let ui = MainWindow::new().unwrap();
    let rows = model();
    rows.add(observations(0, 10));
    clear_view(&rows, &ui);
    rows.add(observations(10, 10));
    let mut info = studio_inspection::HostInfo::new("198.18.0.0".into());
    info.hostname = Some("new.example.invalid".into());
    rows.enrich(vec![info]);
    assert!(
        rows.export_rows()
            .iter()
            .all(|r| r.ip == "198.18.0.1" && r.hostname.is_none())
    );
    rows.add(observations(0, 1));
    let exported = rows.export_rows();
    assert_eq!(exported.len(), 11);
    assert_eq!(
        exported[10].hostname.as_deref(),
        Some("new.example.invalid")
    );
}

fn report(case: &str, round: usize, base: usize, rows: &Rows, mut times: Vec<f64>) -> f64 {
    let total: f64 = times.iter().sum();
    times.sort_by(f64::total_cmp);
    let p95 = times[(times.len() * 95).div_ceil(100) - 1];
    println!(
        "{}",
        serde_json::json!({
            "event": "model_performance", "case": case, "round": round,
            "base_rows": base, "rows": rows.table.borrow().rows.len(),
            "samples": times.len(), "p50_ms": times[times.len() / 2],
            "p95_ms": p95, "max_ms": times.last(), "total_ms": total,
            "scope": "result model CPU only; no rendering, database, DNS or packets"
        })
    );
    black_box(rows.table.borrow().view.len());
    p95
}

#[test]
#[ignore = "manual release performance measurement; no network or user history"]
fn result_model_performance() {
    if cfg!(debug_assertions) {
        panic!("run this measurement with --release");
    }
    let validate = std::env::var_os("STUDIO_PERF_VALIDATE").is_some();
    let mut budget_failures = Vec::new();
    for base in [10_000, 100_000] {
        for round in 0..3 {
            let rows = model();
            let initial = observations(0, base);
            let start = Instant::now();
            rows.add(initial);
            report(
                "load",
                round,
                base,
                &rows,
                vec![start.elapsed().as_secs_f64() * 1000.],
            );

            for (case, sorted) in [("append_plain", false), ("append_sorted", true)] {
                if sorted {
                    rows.table.borrow_mut().sort(0, true);
                }
                let mut times = Vec::new();
                for _ in 0..50 {
                    let offset = rows.table.borrow().rows.len();
                    let batch = observations(offset, 100);
                    let start = Instant::now();
                    rows.add(batch);
                    times.push(start.elapsed().as_secs_f64() * 1000.);
                }
                report(case, round, base, &rows, times);
            }

            drop(rows);
            // A fresh view measures ordinary DNS enrichment before any sort.
            let rows = model();
            rows.add(observations(0, base));
            for (case, sorted, first) in [("enrich_plain", false, 0), ("enrich_sorted", true, 100)]
            {
                if sorted {
                    rows.table.borrow_mut().sort(1, false);
                }
                let mut times = Vec::new();
                for host in first..first + 100 {
                    let mut info = studio_inspection::HostInfo::new(
                        Ipv4Addr::from(0xc612_0000 + host).to_string(),
                    );
                    info.hostname = Some(format!("host-{host}.example.invalid"));
                    info.dns_state = studio_inspection::CheckState::Complete;
                    let start = Instant::now();
                    rows.enrich(vec![info]);
                    times.push(start.elapsed().as_secs_f64() * 1000.);
                }
                let p95 = report(case, round, base, &rows, times);
                if validate && base == 100_000 && !sorted && p95 > 1.0 {
                    budget_failures.push(format!(
                        "{case} round {round}: p95 {p95:.3} ms exceeds 1 ms"
                    ));
                }
            }
            assert_eq!(rows.table.borrow().rows.len(), base);
            assert_eq!(
                rows.table.borrow().rows[0].cells[1],
                "host-0.example.invalid"
            );
            assert_eq!(
                rows.table.borrow().rows[1999].cells[1],
                "host-199.example.invalid"
            );
        }
    }
    assert!(budget_failures.is_empty(), "{}", budget_failures.join("\n"));
}
