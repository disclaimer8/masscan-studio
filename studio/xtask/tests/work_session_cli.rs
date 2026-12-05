#![cfg(target_os = "macos")]

#[test]
fn legacy_stage_cli_refuses_before_opening_sources_or_contacting_a_host() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args([
            "work-session",
            "stage",
            "/nonexistent/studio-tool",
            "/nonexistent/studio-runner",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("IPC build staging is disabled"), "{error}");
    assert!(error.contains("work-session replace"), "{error}");
}
