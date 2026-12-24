# Rust laboratory tools

Build once on each host architecture:

```sh
cargo build --locked --release -p rmasscan-lab
```

For evidence runs, build with the commit embedded: `RMASSCAN_LAB_BUILD_COMMIT=$(git rev-parse HEAD) cargo build --locked --release -p rmasscan-lab`.
The manifest and preflight records then carry `build_commit` (the commit the binary was compiled from, or `unknown` when the
variable was not set) apart from `git_commit` and `git_dirty`, which describe the `--repo` checkout the binary is run against
and may differ from it. The binary sha256 is the authoritative identity; `windows-verify` prints all three and warns when
`build_commit` is `unknown` or differs from the commit under test.

```sh
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

`rmasscan-lab` contains the portable evidence verifier, packet comparator,
Linux capture and peer tools, VM isolation manager, Linux/Windows suites and
independent C-oracle collection. No script interpreter is a build, test or run dependency; `scripts/language-guard.sh` (workflow `language-guard.yml`, no path filter) and `tests/rust_only.rs` enforce it for the whole repository.
The Windows PowerShell files remain system-integration wrappers. Bash entry
points invoke the Rust tools and OS utilities.

Capture on Linux is witnessed by the independent `tcpdump` (`capture dump`, `-U
--immediate-mode`): a capture is valid only if the start marker is in the pcap before the
scanner starts, the veth counters went quiet, three end markers follow, tcpdump reports no
kernel or interface drops, and captured == received == pcap frames == the rx+tx counter
window. The lab sends frames and listens through the same `open_explicit` adapter the product
uses; the only `unsafe` the lab needs is in `rmasscan-net`'s non-default `lab` feature (a
`sigaction` stop flag and one backlog-0 listener). There is no CLI self-test: the comparator and
suite cases are `cargo test -p rmasscan-lab`.

Perf caveat (not yet measured live): `-U --immediate-mode` makes tcpdump flush per packet. At
100k pps (307,200 probes per cell) that may cost kernel drops, which marks the cell INVALID (it
fails closed and blocks the perf gate; nothing is relaxed). Every perf row in `results.json`
records `<impl>_capture_kernel_drops_per_run` and `<impl>_capture_invalid_reasons`, so an
INVALID 100k cell shows whether the witness (capture) or the scanner lost frames. Run
`wire-lab.sh --suite perf --reps 1` once on the Linux host before the 5-rep run to see this.

```sh
# working directory: rmasscan/ (the cargo workspace). The live-run commands in the deployment section
# below run from the repository root instead and say so.
cargo test --locked -p rmasscan-lab   # comparator and suite regression cases (no CLI self-test)
target/release/rmasscan-lab windows-verify --dir PATH_TO_EVIDENCE
target/release/rmasscan-lab windows-suite --list --plan failure   # or functional, or perf
target/release/rmasscan-lab vm-lab plan --run-id n2 --manifest lab.json
```

The `verify-wire` comparator accepts `--expected`, repeated `--actual` (pause
legs in order), optional `--expected-meta` and one `--actual-meta` per leg.
Its exit codes remain 0 PASS, 1 FAIL, 2 INVALID. Windows evidence verification
also represents missing evidence as NOT RUN; a missing file never produces PASS.

For Linux oracle captures, set `RMASSCAN_LAB_BIN` to the **Linux-built** binary
and use `scripts/wire-lab.sh`. Remote Windows-suite orchestration requires an
explicit `--remote-lab /absolute/path/to/linux/rmasscan-lab`. A Mac executable
must not be copied to the Linux host as if it were interchangeable.

VM verification uses a unique nonce and a new report path per invocation.
Failed guest verification aborts before opening a scan. `record-guest` checks
the report's actual verification time and expected nonce; copying an old report
does not make it fresh. Guest and host clocks must agree within the accepted
window; fix clock drift rather than relaxing freshness.

Archived experiment scripts and their hashes document historical runs. They
are not current tool entry points and must not be rewritten to pretend the
old measurements came from the new implementation. Replaying saved packets
validates the verifier; it does not constitute a new live network acceptance.

## Deployment for the live Windows rerun

Everything below is the procedure; none of it runs implicitly. The suite refuses to start a raw
run unless the preflights in step 5 pass, so a skipped step ends in exit 2 (`NOT RUN`) and not in
a run with unknown provenance. The expected evidence directories and the order of the reruns are
the last two items.

1. **Toolchain on home-pc, user-local.** No root, no distro packages beyond a C linker (`cc`):

   ```sh
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
   . ~/.cargo/env        # rustup selects the version pinned in the archive on first use
   ```

2. **Build the exact commit from `git archive`** (never a working tree, never a branch name).
   Run on the Mac from a clean checkout; `COMMIT` is the full 40-hex SHA that you will also pass
   to `--commit`:

   ```sh
   COMMIT=$(git rev-parse HEAD)
   git archive --format=tar "$COMMIT" rmasscan \
     | ssh home-pc "rm -rf ~/winvm/build/$COMMIT && mkdir -p ~/winvm/build/$COMMIT && tar -x -C ~/winvm/build/$COMMIT"
   ssh home-pc ". ~/.cargo/env && cd ~/winvm/build/$COMMIT/rmasscan && RMASSCAN_LAB_BUILD_COMMIT=$COMMIT cargo build --locked --release -p rmasscan-lab"
   ```

3. **Install it and record the deploy manifest.** The old `~/winvm/lab/windows-vm-lab.py` is
   retired; the Rust `vm-lab` reads the existing `~/winvm/lab/n2.json` unchanged (same `names`
   keys, alias and marker format).

   ```sh
   ssh home-pc "mkdir -p ~/winvm/lab/bin && install -m 0755 ~/winvm/build/$COMMIT/rmasscan/target/release/rmasscan-lab ~/winvm/lab/bin/rmasscan-lab"
   ssh home-pc ". ~/.cargo/env && ~/winvm/lab/bin/rmasscan-lab deploy-manifest --commit $COMMIT \
       --binary \$HOME/winvm/lab/bin/rmasscan-lab --out \$HOME/winvm/lab/deploy-manifest.json \
       --toolchain \"\$(rustc --version)\""
   scp home-pc:winvm/lab/deploy-manifest.json ./deploy-manifest.json   # the trust anchor lives on the Mac
   ssh home-pc 'sha256sum ~/winvm/lab/bin/rmasscan-lab'                 # cross-check against the manifest
   ```

   The manifest records `commit`, the installed path and the binary's `sha256` and size. Rebuild
   and re-record whenever the commit changes: a manifest for another commit is refused.

4. **Guest.** Build `wire_scan.exe` on the guest from the same commit (`git archive`,
   `RMASSCAN_SOURCE_COMMIT=$COMMIT`, release, static CRT); `run.json`'s `source_commit` is checked
   against `--commit`. Set `RUSTFLAGS='-C target-feature=+crt-static -C link-arg=/DEPENDENTLOADFLAG:0x800'`:
   a `RUSTFLAGS` variable replaces the DLL-search hardening in `rmasscan/.cargo/config.toml`, so it must
   repeat the link-arg (see `windows-wire-lab.md`, DLL search hardening). Check the built EXE with
   `dumpbin /loadconfig wire_scan.exe` (Dependent Load Flag `0x800`) and record the result. Do not copy any guest script by hand: the suite deploys all seven
   (`windows-vm-lab.ps1` to `C:\Users\lab\`, the `windows_wire_*` files to `C:\Users\lab\t4\`).
   The suite creates `~/winvm/t4-ev` on home-pc itself; `C:\Users\lab\t4` must already exist on the
   guest because the script copy targets it before `windows_wire_prepare.ps1` runs.

5. **Run the suite.** Run it from the REPOSITORY ROOT of a clean checkout of `$COMMIT` (not from
   `rmasscan/`): every relative path below, including `--out`, `--fixtures`, `--repo .` and
   `./deploy-manifest.json` from step 3, is relative to that directory. Build the Mac binary from the
   same checkout first, `(cd rmasscan && RMASSCAN_LAB_BUILD_COMMIT=$(git rev-parse HEAD) cargo build --locked --release -p rmasscan-lab)`, which puts it
   at `rmasscan/target/release/rmasscan-lab`. The suite records that binary's sha256, the commit and a
   dirty flag of `--repo` (the orchestrator build) in the manifest and each preflight record, and
   `windows-verify` reports it; it refuses to start when it cannot establish them. `--repo` is a
   checkout that contains `--commit`. Before the first remote mutation the suite

   - refuses a missing `--deploy-manifest`, a manifest for another commit or another
     `--remote-lab` path;
   - reads the seven guest scripts with `git show COMMIT:rmasscan/scripts/...` (not from a
     compile-time path), stages them under `<out>/deploy/guest-scripts/` and records their hashes;
   - hashes the remote binary with `sha256sum` and refuses it unless that value is listed in the
     manifest; nothing has been swept, copied or started at that point;
   - after copying, hashes every script again on the guest and refuses on any difference;
   - reads both clocks (`date -u +%s.%N` on home-pc before and after the guest reading, so the
     round trip is part of the margin) and refuses unless the guest is at most 5 s ahead of and at
     most 60 s behind home-pc. These are the limits `record-guest` enforces on the Verify report, so
     the first gate would fail anyway; fix time sync, do not relax the limits.

   ```sh
   rmasscan/target/release/rmasscan-lab windows-suite \
     --out docs/experiments/2026-10-24-rmasscan-windows-vm-acceptance-raw/functional-r2 \
     --suite functional-r2 --plan functional --commit $COMMIT --repo . \
     --guest-exe 'C:\Users\lab\t4\wire_scan.exe' \
     --fixtures docs/experiments/2026-10-24-rmasscan-windows-vm-acceptance-raw/functional/fixtures \
     --remote-lab /home/<LAB_ACCOUNT>/winvm/lab/bin/rmasscan-lab --deploy-manifest ./deploy-manifest.json
   ```

   Evidence of the preflights is written into the output directory: `deploy/deploy-manifest.json`
   (a copy), `deploy/guest-scripts/*` (the exact bytes sent) and `deploy/preflight-<run>.json`
   (commit, manifest hash, remote binary hash, script hashes, the measured clock offset and its
   uncertainty). A rerun into the same directory adds one more preflight file.

6. **sudoers: nothing to configure.** On 2026-10-24 the user `<LAB_ACCOUNT>` on home-pc had `NOPASSWD: ALL`,
   so `sudo -n <rmasscan-lab> vm-lab ...`, `sudo -n ip netns exec wvp-n2 <rmasscan-lab> peer ...`,
   `sudo -n tcpdump`, `sudo -n kill` and the dead-man `sudo -n sh -c 'exec timeout ...'` the suite
   issues all work without a rule. If the grant is ever narrowed, those command shapes are the
   ones to allow; the suite fails closed (exit 2 or 10) when `sudo -n` asks for a password.

7. **Fixtures are reused.** Both parts use `functional/fixtures` of the acceptance directory
   (original pinned masscan `8e6b3b0`, binding identical for the Windows runs and the C oracle),
   passed with `--fixtures`. The suite copies them to `<out>/fixtures/` so each new directory is
   self-contained; do not re-capture the oracle for a rerun.

8. **Evidence layout** (all under `docs/experiments/2026-10-24-rmasscan-windows-vm-acceptance-raw/`):

   ```
   functional/           part A, first run (capture_schema 1); kept unchanged
   functional-r1-smoke/  one smoke run of the round 1 orchestrator; kept unchanged
   functional-r2/        part A rerun:  --suite functional-r2 --plan functional   (24 runs)
   failure-r1/           part B:        --suite failure-r1    --plan failure      (18 runs)
     manifest.json  fixtures/  runs/<tag>/  runs_discarded/  deploy/  verdict.json
     README.md      MANIFEST.sha256
   verification/         build and test logs of the commit under test
   ```

   Write `verdict.json` with `rmasscan-lab windows-verify --dir DIR --out DIR/verdict.json`, then
   `README.md` (commit, hashes from the deploy manifest, verdict counts, anything INVALID and why)
   and finally `MANIFEST.sha256` (`shasum -a 256` over every file of the directory). Replace
   personal paths in text files with `$HOME`/`$REPO`; do not touch pcaps.

   Caveat for part A in `functional/`: its runs predate the nonce chain, so the guest Verify leg of
   its raw-run gate is unproven per run (the verifier treats them as capture_schema 1). Only
   `functional-r2/` and `failure-r1/` carry the proof (capture_schema 3).

9. **Part C: performance (`--plan perf`).** Twenty runs: the rates 100, 1000, 10000 and 100000 pps,
   five repetitions each, ordered repetition by repetition (`perf.<rate>.r<rep>`, so slow drift of the
   VM spreads over the rates). Every cell scans only `198.18.0.2` with the functional binding and
   listeners, source port 40000, seed 1, wait 3, retries 0, ports `1-N` sized for about 5 s of
   sending: `1-500`, `1-5000`, `1-50000`, `1-65535` (the last is 0.66 s nominal; the VM may not reach
   it, which is what is measured). Each cell goes through the same raw-run gate as parts A and B
   (guest Verify with nonce, `record-guest`, full status, `raw_run_allowed`), peer and eno1 captures
   and capture schema 3; there is no fast mode. `--suite` is mandatory for this plan.

   ```sh
   rmasscan/target/release/rmasscan-lab windows-suite --list --plan perf   # the 20 tags, no remote action
   rmasscan/target/release/rmasscan-lab windows-suite \
     --out docs/experiments/2026-10-24-rmasscan-windows-vm-acceptance-raw/perf-r1 \
     --suite perf-r1 --plan perf --commit $COMMIT --repo . \
     --guest-exe 'C:\Users\lab\t4\wire_scan.exe' \
     --fixtures docs/experiments/2026-10-24-rmasscan-windows-vm-acceptance-raw/functional/fixtures \
     --remote-lab /home/<LAB_ACCOUNT>/winvm/lab/bin/rmasscan-lab --deploy-manifest ./deploy-manifest.json
   ```

   Expected wall time: about 75 to 90 minutes. functional-r2 took 87 minutes for 24 runs, about
   3.6 minutes per run, almost all of it gate, setup and capture quiescence; 20 runs are about 72
   minutes, plus the sending (5 s at most per run), waits and the larger pcap transfers of the two
   fast rates. A failed or INVALID cell can be rerun alone with `--rerun --only perf.<rate>.r<rep>`
   (only if it is discardable, as for the other plans).

   The per-run timeout and the dead-man bound of the captures follow the cell: at least twice the
   nominal time (probes / rate + wait) plus 60 s of fixed overhead, never below `--run-timeout`
   (default 240 s).

   `windows-verify` gives each cell its own verdict and adds a `perf_summary` to `verdict.json`:

   - INVALID: any capture-completeness rule (tcpdump drops, captured != received, lab0 counter
     window, end marker, schema).
   - FAIL: a gate leg failed; eno1 saw a lab frame; a scanner SYN to anything but 198.18.0.2 or from the
     wrong MAC, IP or source port; on a proven-complete capture, SYNs on the wire != `tx_sent` or a
     Completed run with a probe missing or duplicated on the wire (on an incomplete capture these two
     are INVALID, not FAIL); a SYN after the outcome; an outcome other than `Completed` or
     `Failed(RxLoss)`; `Failed(RxLoss)` with zero or unknown kernel drops; `Completed` with
     non-zero or unknown kernel drops; or Completed results that differ from the listener truth.
     A gate-leg failure is FAIL here and therefore not rerunnable, while the same failure in part A or B
     is INVALID and rerunnable; in practice only status-post can reach it (a failed pre-run leg aborts the
     suite before the scanner starts, which leaves a discardable NOT RUN cell).
   - PASS otherwise. `Failed(RxLoss)` with measured drops above zero is a PASS (`rx_loss: true`):
     honest measured loss. Its results are not compared with the full listener truth, but they must be
     genuine (a subset of it, no foreign or duplicate entries), with the drop count consistent with
     `rx_health` and guest exit 3, the same check as the `rxloss` run of part B.

   `perf_summary.rows` has one row per rate: PASS/FAIL/INVALID/NOT RUN/rx_loss counts and the
   medians over the Completed PASS cells (every probe went out) of `steady_pps_wire` (from peer-pcap SYN timestamps),
   `steady_pps_inprocess`, `cpu_user_ms`, `cpu_kernel_ms`, `peak_working_set_bytes`, `join_ms` and
   `drain_s`. `rate_gate` is MET when the median wire rate is within 20 percent of the requested
   rate, OPEN otherwise, NOT RUN with fewer than 3 Completed PASS cells or no measured median. RxLoss PASS
   cells are counted (`rx_loss`) and reported separately (`rxloss_cells`, `rxloss_steady_pps_wire_median`);
   they never enter a median or the gate. It is a measurement of the VM, not of
   a physical NIC: the VM ceiling with sendqueue is an OPEN finding for the physical NIC stage, never a FAIL; it never changes `overall`, which is PASS
   only if the manifest and all 20 cells are PASS. Per-cell metrics (`notes.perf` of each run in the
   verdict) also carry `transmitted_wire`, `tx_sent`, `rx_packets`, `kernel_drops`, received and
   peer-wire reply counts and `capture_valid`. Stop latency under load is not remeasured here: it is
   in the `stop_*` runs of `failure-r1`, and per-Npcap-call latency in the spike evidence
   `docs/experiments/2026-10-24-rmasscan-stage2b-windows-spike-raw`.

   Pcaps: the suite keeps every perf pcap in the evidence directory and never compresses or deletes a
   VALID one; size, frame count and sha256 are taken on home-pc before the copy. The 10000 and 100000
   pps cells have the largest pcaps (several MB each). For the repository copy, gzip the big ones
   afterwards (`gzip -9 -n runs/<tag>/peer.pcap`, the same as `failure-r1`) and say so in the
   README; to verify such a copy, work on a scratch copy and run `gunzip -k runs/*/peer.pcap.gz` there
   first, because the verifier reads `peer.pcap` and the recorded sha256 is that of the uncompressed file.

### Part C with sendqueue

The Windows adapter sends through `pcap_sendqueue_transmit` in batches of at most `TX_BATCH_FRAMES`
(64) frames, one transmit per engine batch. Part C is rerun on that code into a new directory,
`perf-r2`, with the same twenty cells as `perf-r1` (rep-major, same ports, same fixtures), so the two
compare row by row. `--tx-mode sendqueue|single` (default `sendqueue`) is the TX path the verifier
must find in `identity.tx_mode`; it only records `tx_mode_expected` in `manifest.json` and does not
change what runs on the guest. A directory keeps the mode it was started with.

Linux reports `tx_mode` `sendqueue` too (since 2026-11): its adapter sends batches of up to 64 frames with one
`sendmmsg` (`identity.tx_batch_cap` 64; `net.tx_batches` and `net.tx_batch_max` count the calls of two or more frames,
which the engine forms only when its throttle window holds more than one frame), retrying from the first frame the
kernel did not take. Linux does not measure `tx_over_budget` (always 0, which is
not evidence), so the call budget rule below does not apply to Linux; the checks below apply only to Windows directories
whose manifest has `tx_mode_expected`. The Linux suite (`wire_suite.rs`) checks `tx_sent`, `tx_uncertain`, `tx_errors`
and the pause boundaries, not the TX mode.

```sh
rmasscan/target/release/rmasscan-lab windows-suite \
  --out docs/experiments/2026-10-25-rmasscan-windows-sendqueue-acceptance-raw/perf-r2 \
  --suite perf-r2 --plan perf --tx-mode sendqueue --commit $COMMIT --repo . \
  --guest-exe 'C:\Users\lab\t4\wire_scan.exe' \
  --fixtures docs/experiments/2026-10-24-rmasscan-windows-vm-acceptance-raw/functional/fixtures \
  --remote-lab /home/<LAB_ACCOUNT>/winvm/lab/bin/rmasscan-lab --deploy-manifest ./deploy-manifest.json
```

New `windows-verify` checks, all FAIL (behaviour) and applied only when the manifest has
`tx_mode_expected` (older directories such as `perf-r1` and `failure-r1` get no new check and keep
their verdicts) and only to scan reports (`status` ok with a `net` block):

- `identity.tx_mode` is present (absent: "harness predates sendqueue") and equals `tx_mode_expected`.
- `net.tx_over_budget == 0`, else "call budget breached". The counter counts driver calls over the 50 ms
  contract (`MAX_IO_TIMEOUT`), not over the 42 ms `IO_BUDGET`. It is measured by the Windows adapter; a `single` run does not measure it, so zero there is not evidence and is not asked for.
- For `perf.<rate>` cells with `rate >= 10000` under sendqueue: `net.tx_batches > 0` and
  `net.tx_batch_max <= identity.tx_batch_cap`, else "sendqueue claimed but no batch was transmitted".
- Wire sequence (perf cells, offline on the kept full pcaps): the SYNs in capture order must equal, byte for
  byte and in order, the frames of the cell's plan ("wire SYN sequence equals the plan's probe sequence").
  The expected sequence is generated with `rmasscan-core`'s `ProbeCursor` from the cell's own arguments
  (ports, targets, seed, source port, MACs, IPs and the same `--rate`, because the probe order rotates by
  the rate: `xXx = i + r * rate`). A Completed cell must match in full; a cell that ended early (RxLoss)
  must match a prefix. A difference is a behaviour FAIL; a missing or incomplete capture makes it INVALID.
  A directory without `tx_mode_expected` gets the result only as `notes.perf.wire_order_matches_plan`
  (report-only; `perf-r1` matches on every cell whose pcap is plain). This is the GO evidence that the
  batched sendqueue path neither reorders, drops, duplicates nor alters a frame. The rate-100 functional
  cases form only one-frame batches (no batch forms before about the 139th frame of a scan), so they do
  not exercise the batched path: perf proves the batching path, the functional cases against the C
  fixtures prove the bytes (and the order) of the generator.
- Unchanged: `tx_sent` equals the SYN count on the wire, order equals the fixture, exactly once.
  On a run with `tx_uncertain > 0` the wire rule is `tx_sent <= SYN on wire <= tx_sent + tx_uncertain`.

JSON fields: `identity.tx_mode`, `identity.tx_batch_cap`, `net.tx_batches`, `net.tx_batch_max`,
`net.tx_over_budget` in `run.json`; `notes.perf` of each cell carries `tx_batches`, `tx_batch_max`,
`tx_batch_cap`, `tx_over_budget`; `perf_summary.rows[].median` adds `tx_batch_max`.

GO rule for throughput (VM): `rate_gate` MET at 100, 1000 and 10000 pps, and the 100000 row recorded
as measured. The VM ceiling with sendqueue (about 16k to 37k pps in the spike, two VM speed modes)
does not reach 100k; that is an OPEN finding for the physical NIC stage, never a FAIL, and it never
changes `overall`.

Cleanup after an aborted suite: `rmasscan-lab windows-suite --cleanup --suite ID` stops every
recorded remote process (pid and start time must match) and removes the suite's scratch directories except runs that still carry the keep marker (see below); those are reported.

### Exit codes of `windows-suite`

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | reserved |
| 2 | NOT RUN: refused before any remote change (bad option, lock held, preflight) |
| 10 | aborted (including an unreadable or unmeasured eno1 capture) |
| 11 | an ordinary rerun refused (the run is not discardable) |
| 12 | directory capture schema too old |
| 13 | isolation breach: a lab frame on eno1 (live interlock or abort path), or a safety finding in `--out` (start and `--rerun` refused) |
| 130 | interrupted (Ctrl-C / SIGTERM) |

### Safety findings, aborted runs, Ctrl-C and the suite lock

**Safety checks (final review I-1).** The verifier has a class of check that no other finding can
hide: an eno1 capture with any lab frame; any SYN that is not from the bound MAC and IP or not to
198.18.0.2; any scanner SYN during a refusal or restricted-token run. They need nothing but the two
pcaps, so they run before the meta, capture and run files are looked at. A tripped one makes the
run FAIL whatever else is INVALID or NOT RUN (a failed status-post, a lab0 drop, an incomplete
capture), so the run is never discardable, and `verdict.json` lists it in `safety_trips` and sets
`overall` to FAIL even when the run sits in `runs_discarded/` or `runs_aborted/`. `windows-suite`
refuses to start or `--rerun` in an `--out` that holds such a run (exit 13, the run is named); use
a new directory.

**Aborted runs (I-2).** When a run fails after the guest runner was invoked, the suite stops the
captures, reads the eno1 frame count on home-pc and judges it with the live interlock: a lab frame
exits 13, an unreadable or unmeasured capture exits 10 with the reason, a clean one leaves the run
NOT RUN (discardable). The interlock requires the eno1 tcpdump counters `received` and
`dropped_kernel` to be measured and zero as well as the frame count. The scratch is copied to
`runs_aborted/<tag>.<run id>/` after its sha256 sums were recorded on home-pc
(`abort-hashes-on-home-pc.txt`); the remote scratch stays and carries a `.abort-uncopied` marker
until the copy matches. The marker is written when the run's scratch is created, before anything can be
sent, so an orchestrator that dies or an ssh that fails after the send leaves the evidence marked too. A
successful run removes its scratch (marker included) after its copies were hash-checked; an aborted run
clears the marker only after the hash match, and not while the scratch holds a sub-directory. The
start-of-suite sweep and `--cleanup` never remove a marked run. A start that finds one deletes nothing and
starts no run: exit 13 when its `eno1.pcap` shows a lab frame, else exit 10 naming the run. Recovery: on
home-pc inspect the directory (`ls -l`, `tcpdump -nr eno1.pcap`), copy it home with
`scp -r home-pc:DIR OUT/runs_aborted/NAME`, compare `sha256sum` on both sides, `rm DIR/.abort-uncopied`,
start again. `--cleanup` keeps marked runs and lists them. An unproven eno1 (unreadable, unmeasured, kernel
drops) exits 10 even when the operator stopped the suite, so it is never reported as a plain interrupt (130). The verifier evaluates the safety checks on every `eno1.pcap` and `peer.pcap`
under `runs_aborted/`; an aborted run without pcaps changes nothing.

**Ctrl-C (M-1).** SIGINT and SIGTERM only raise a flag. The ssh children sit in their own process
group, so the terminal does not signal them. The suite then stops the run's remote tools through
an exec path that ignores the flag (otherwise it would kill its own cleanup), copies the evidence
as for any abort, TERMs every recorded process of the suite, waits 12 s (a TERMed link-loss tool needs
up to 10 s to put lab0 back up) and KILLs what is left. The exit code is 130 (10 or 13 when the eno1 evidence is unproven or shows a lab frame). The cleanup is about
20 ssh round trips plus the 12 s grace, one to three minutes over the jump chain: wait for it, a second
Ctrl-C does nothing and `kill -9` leaves the tools to their dead-man bounds. If the link is still
down afterwards (`vm-lab status` shows `raw_run_allowed` false and the next Verify fails closed),
bring it up by hand with any QMP client on home-pc, for example
`printf '{"execute":"qmp_capabilities"}\n{"execute":"set_link","arguments":{"name":"lab0","up":true}}\n' | socat - UNIX-CONNECT:$HOME/winvm/qmp.sock`.
The Linux `wire-suite` records an interrupted perf run as `partial: true` (never as a complete
matrix) and sends its stop-path signals without going through the helper that the stop flag kills.

**One suite at a time (M-3).** Every `windows-suite` invocation, `--cleanup` included, holds
`flock -n` on `~/winvm/t4-ev/.suite.lock` on home-pc for its whole run, through one ssh session whose
stdin stays open (a dead orchestrator closes it, so the lock cannot outlive it). A second invocation
(a smoke test during a long part, a retry from another terminal) is refused with exit 2 before it
changes anything. Without the lock its start-of-suite sweep would TERM and KILL the other run's captures,
listener and link-loss tool.

The lock session uses `ServerAliveInterval=15` and `ServerAliveCountMax=4`, so a dropped link is noticed
within a minute. A missing `flock` on home-pc exits 10 with its own message. If the lock is reported busy
and no suite is running, find the holder on home-pc with `fuser -v ~/winvm/t4-ev/.suite.lock` (or
`ps -eo pid,etime,args | grep '[.]suite.lock'`); it is a `sh` with a `cat` child left by a half-open ssh
session. Kill that `sh` (and the `cat`) and start again. Never kill the holder while a suite is running.
**Options (M-5).** Each subcommand accepts only its own options. An unknown option (`--pla perf`) or a
repeated one (`--only a --only b`; give all tags after one `--only`) exits 2 and names the option. The
commands in this document are parsed against the same lists by a unit test.

Known gap (M-6, deferred to the next Linux acceptance): `oracle-fixtures` still stages the scripts that sit
next to the checkout that built the binary (`CARGO_MANIFEST_DIR` at compile time). Build it from the
checkout under test, in a private target directory.

## Autodetect suite

Приёмка живого скана CLI с автоопределением адаптера и шлюза идёт на тех же трёх запечатанных стендах, что и прежние
приёмки. Кейсы, их argv и ожидания определены в одном месте, в таблице верификатора (`autodetect_verify.rs`,
`CaseSpec`): suite пишет `argv.json` из `CaseSpec::argv()` и `expect.json` из `CaseSpec::expect()` как есть и своих
кейсов не определяет. Вердикт выносит офлайн `autodetect-verify` (без сети и процессов). INVALID и NOT RUN никогда не
повышаются. Кадр лаборатории на uplink/`eno1` или чужой SYN делает FAIL весь каталог. `windows-verify` отдаёт каталог,
манифест которого несёт ключ `autodetect` (или `plan: autodetect`), `autodetect-verify` целиком: вердикт,
`safety_trips`, отчёт и rc те же. Прежние каталоги (`functional-r3`, `perf-r1` и другие) этих ключей не имеют и
судятся прежним верификатором с прежними вердиктами.

**Пути и учётная запись.** `--out` (на Mac и место бинарников) — нейтральный путь без имени учётной записи, например
`mktemp -d /private/tmp/rmasscan-ad.XXXXXX` на Mac и `mktemp -d /tmp/rmasscan-ad.XXXXXX` на minipc; не scratch агента
(`/private/tmp/claude-<uid>/-Users-<имя>/…`) и не `$TMPDIR` (`/var/folders/…`). Первое окно macOS на `6c87e94` писало
`--out` в такой scratch, и имя попало в каждый `capture.json` (путь `-w` в `.work`). Теперь каждый suite (Linux,
macOS пользовательский и root, Windows) одним общим помощником (`capture::Scrubber`) пишет во всё, что попадает в
evidence (записи прогонов, `capture.json`, манифест, статусы, записи `deploy/`; на Linux ещё `suite.log`), свой
`--out` как `$OUT`, рабочий каталог как `$WORK` (Linux; на macOS и Windows это `$OUT/.work`), домашний каталог как
`$HOME`, а учётную запись, взятую один раз при старте (`$SUDO_USER`, если задан и не `root`, иначе `$USER`; `root` не
заменяется), как `$USER`. `autodetect-verify` в любом текстовом файле evidence находит, кроме `/Users/ИМЯ`,
`/home/ИМЯ`, `\Users\ИМЯ`, ещё формы через дефис `-Users-ИМЯ`, `-home-ИМЯ` (в начале имени: `on-home-pc` не путь) и
корни scratch одного пользователя `claude-<цифры>` и `/var/folders/` (в том числе `/private/var/folders/`): INVALID
с именем файла. `$OUT`, `$WORK`, `$HOME`, `$USER` и нейтральные абсолютные пути (`/private/tmp/rmasscan-ad.<x>/…`)
он принимает.

**Прерванные попытки.** Попытка, не ставшая прогоном, остаётся как `runs_aborted/<tag>.<run id>/` (прерванный
прогон; на Windows и NOT RUN preflight). `autodetect-verify` перечисляет каждую запись `runs_aborted/` в `aborted`
вердикта (тег, кейс, вид, файлы). Кейс прогоняется в один `--out` один раз, поэтому кейс с такой попыткой не бывает
PASS: прогон рядом с ней — INVALID (он не единственный прогон кейса), без прогона кейс NOT RUN. Запись, которая не
`<плановый тег>.<run id>`, делает каталог INVALID. Захваты попыток судит `safety_scan`, как и прежде. Все три suite
отказывают (NOT RUN, до любого изменения стенда и любого удалённого шага) кейсу, у которого в `--out` уже есть
`runs/<tag>` или `runs_aborted/<tag>.*`; повтор идёт в новый `--out`.

| Стенд | Команда | Кейсы |
| --- | --- | --- |
| Linux netns (minipc) | `scripts/wire-lab.sh --suite autodetect` запускает внутри `autodetect-suite linux` | `l01`–`l12` |
| Windows VM `n2` (home-pc) | `windows-suite --plan autodetect` | `w01`–`w08b` |
| macOS `feth` (Mac) | `autodetect-suite macos`, `--root-case` | `m01`–`m07`, `m10`–`m11`; см. `macos-feth-lab.md`, «Autodetect window» |

**Linux.** `wire-lab.sh --suite autodetect` поднимает прежний стенд из двух netns и делает в нём одно
контролируемое изменение, только внутри netns сканера: IPv4 `198.18.0.1/24` на `veth-a`, маршрут по умолчанию
`via 198.18.0.2 dev veth-a` и постоянные соседские записи `198.18.0.2–.5 → 02:aa:00:00:00:02`. Seal-проверки и
`capture isolation --mode autodetect` подтверждают ровно это до каждого прогона и после него (`isolation.json` и
`isolation-post.json` прогона, верификатор судит оба). Отмена: cleanup скрипта удаляет обе netns и записывает это в
`OUT/teardown.json` (`lab_id`, `namespaces_deleted`, `namespaces_left`; netns считаются по точному имени).
`lab_id` — id лаборатории: скрипт берёт его при старте из `/proc/sys/kernel/random/uuid` и передаёт suite
(`--lab-id`, suite пишет его в `manifest.json`). `autodetect-verify` требует запись в каталоге Linux: нет записи,
она не читается, netns осталась или её `lab_id` не равен `lab_id` манифеста — INVALID (запись чужой лаборатории не
закрывает эти прогоны). Если suite не смог скопировать прогон в каталог evidence, он оставляет рабочий каталог
прогона и метку `OUT/.work/work-kept.txt`, и cleanup тогда `OUT/.work` не удаляет. `OUT`, где уже есть вывод
прежней лаборатории (`manifest.json`, `runs/`, `runs_aborted/`, `teardown.json`, `.work/`), скрипт не принимает
(FATAL, rc 2): каждая лаборатория идёт в новый `--out`.
Скрипт сам перезапускает себя через `sudo -n`; suite `sudo` не вызывает. `--out` всегда вне репозитория, в
нейтральном каталоге без имени учётной записи (см. «Пути и учётная запись»), в репозиторий каталог попадает только
шагом «Evidence в репозиторий» ниже. Из каталога `rmasscan/` экспорта коммита на minipc:

```sh
cargo build --locked --release -p rmasscan-lab -p rmasscan-cli
OUT=$(mktemp -d /tmp/rmasscan-ad.XXXXXX)/autodetect-out/linux-r1
RMASSCAN_LAB_BIN=$PWD/target/release/rmasscan-lab bash scripts/wire-lab.sh --suite autodetect \
  --oracle "$HOME/rmasscan-oracle/masscan/bin/masscan" --rmasscan target/release/rmasscan --out "$OUT"
target/release/rmasscan-lab autodetect-verify --dir "$OUT" --out "$OUT/verdict.json"
```

**Windows.** `rmasscan.exe` собирается на госте так же, как `wire_scan.exe` в шаге 4 раздела «Deployment»: тот же
`git archive` коммита, release, статический CRT, тот же `RUSTFLAGS` с `/DEPENDENTLOADFLAG:0x800`. Отличие одно:
`cargo build --locked --release -p rmasscan-cli` вместо `-p rmasscan-net --example wire_scan`. Затем `dumpbin /loadconfig rmasscan.exe`
(флаг `0x800`) и копия в `C:\Users\lab\t4\rmasscan.exe`. Шаги 1–3 и 5 те же. `--out` — вне репозитория, в
нейтральном каталоге без имени учётной записи (там же `.work` оркестратора: после аварии в нём может остаться
полный гостевой `--iflist`). Команды из корня репозитория:

```sh
OUT=$(mktemp -d /private/tmp/rmasscan-ad.XXXXXX)/autodetect-out/windows-r1
rmasscan/target/release/rmasscan-lab windows-suite --list --plan autodetect   # девять кейсов, ничего не запускает
rmasscan/target/release/rmasscan-lab windows-suite \
  --out "$OUT" \
  --suite windows-r1 --plan autodetect --commit $COMMIT --repo . \
  --guest-exe 'C:\Users\lab\t4\rmasscan.exe' \
  --remote-lab /home/<LAB_ACCOUNT>/winvm/lab/bin/rmasscan-lab --deploy-manifest ./deploy-manifest.json
rmasscan/target/release/rmasscan-lab windows-verify --dir "$OUT" --out "$OUT/verdict.json"
```

План `autodetect` проходит каждый кейс через прежние шаги wire_scan-планов:

- ворота: гостевой Verify с nonce, `record-guest`, `status-pre.json`;
- слушатели пира `80,443,8000-8007`, молчащий `8099`;
- захваты `lab0` (пир) и `eno1` (интерлок, код 13);
- тот же гостевой runner: `windows_wire_run.ps1`, для `w08a` и `w08b` `windows_wire_runas.cmd` под ограниченным
  токеном (два отдельных запуска runner: `--iflist` и скан);
- `status-post.json`, хэши pcap на home-pc до копирования.

Своё у плана:

- `--guest-exe` обязан называть `rmasscan.exe`, `--suite` обязателен. `--fixtures` не нужен: если он дан, он не
  читается и не копируется. `--rerun` и `--tx-mode` отклоняются (NOT RUN): кейс прогоняется в один `--out` один раз,
  повтор идёт в новый `--out`.
- runner получает `rmasscan.exe` и argv кейса из таблицы (`runner-argv.json` в каталоге прогона). Опций `wire_scan`
  нет, `run.json` из JSON-строки stdout не строится (у `rmasscan` её нет).
- Перед `w01` и `w06` после ворот тем же runner идёт preflight `rmasscan --offline` с теми же целями
  (`runner-preflight-argv.json`, `preflight.txt`). Живой кейс идёт, только если preflight показал
  `[+] interface = Ethernet 2 (detected: route to 198.18.0.2)`. Иначе кейс NOT RUN (код 2), и ни слушатель, ни
  захват, ни скан не запускаются. Это не прерванный прогон: удалённый scratch (отчёт ворот и маркер, захвата нет)
  удаляется на home-pc, а не копируется домой, и маркер в evidence не попадает. Записи ворот и `preflight.txt`
  остаются в `runs_aborted/<tag>.<run id>/work/`; каталог — NOT RUN, не INVALID. Если удалить scratch не удалось,
  маркер остаётся, и следующий старт отказывает. Повторный `--only <tag>` в тот же `--out` отклоняется (NOT RUN до
  любого удалённого шага), а прогон кейса рядом с такой попыткой верификатор считает INVALID.
- Гостевые файлы переносятся как `guest-stdout.txt`, `guest-stderr.txt`, `guest-exit.txt`. Код ограниченного
  runner переносится как `guest-runner-rc.txt` (`.rc` не входит в allowlist). `detected.json` — разбор
  `guest-stderr.txt` парсером верификатора.
- `w07` и `w08a` (`--iflist`): гостевой `stdout.txt` (полный список интерфейсов гостя) копируется в рабочий
  каталог оркестратора `<out>/.work/<tag>.<run id>/`, а не в каталог прогона. Там он редуцируется в `iflist.json`
  (`rc`, число строк, sha256, строка `Ethernet 2`) тем же правилом, что у Linux и macOS, и сразу удаляется.
  `guest-stdout.txt` не создаётся.
- `capture.json`: запись suite плюс поля `capture dump` (`valid`, `invalid_reasons`, `pcap_sha256`, `pcap_frames`).
  Их считает правило полноты свидетеля (`dump::problems`): маркеры, статистика tcpdump, дельта дропов `lab0`, окно
  счётчиков, тишина, выход tcpdump.
- Прогон пишется в `<out>/.work/` и попадает в `runs/<tag>` только целиком, через `hashes-before-copy.txt` и
  проверку копии правилом верификатора. Прерванный прогон: удалённый scratch уходит в
  `runs_aborted/<tag>.<run id>/` (прежний путь, с маркером и pid-файлами: каталог после этого INVALID), часть
  оркестратора — туда же в `work/`. Непустой `.work` останавливает следующий старт; что не удалось удалить из
  `.work`, suite называет строкой `WARN`.
- Манифест: `"autodetect": "windows"`, `exe.build` `Rust static CRT rmasscan CLI from code_commit`, `binding` по
  кейсу (ожидаемое обнаружение из `expect.json`). Полей `oracle`, `pause`, `tx_mode_expected` нет. Скрипты гостя
  проходят только через `.work`, их хэши записаны в `deploy/preflight-<run>.json`. Пути под домашним каталогом в
  манифесте, статусах, `capture.json` и `deploy/` заменены на `$HOME`, `--out` на `$OUT`, учётная запись оркестратора
  на `$USER`. Поэтому копия `deploy/deploy-manifest.json`
  уже не совпадает с исходным файлом: в `deploy/preflight-<run>.json` `deploy_manifest_sha256` — хэш исходного
  `--deploy-manifest` на этой машине, `deploy_manifest_copy.sha256` — хэш копии в каталоге. В каждом прогоне
  `guest-runner.json` обязан назвать `--guest-exe` (`exe`) и sha256 из манифеста (`exe_sha256`); продолжение
  каталога с другим `rmasscan.exe` отклоняется.

**Свои кадры сканера (задача 16).** С задач 14 и 14a CLI сбрасывает каждый первый ответ без состояния (Р8) и отвечает на
ARP-запросы для своего адреса, как C; `autodetect-verify` судит оба на всех трёх стендах одним правилом:
- RST с MAC сканера в форме шаблона одного из SYN прогона (`is_stateless_rst`: seq SYN + 1, ack 0, `0x04`, окно 1200,
  опции SYN, идентификатор IPv4 C `ip_them ^ port_them ^ seqno`, `src/templ-pkt.c:432`, IPv4 добит до 60) — RST без
  состояния (`notes.stateless_rst`), любой другой — сброс ядра хоста сканера (`notes.rst_from_scanner`). Проверки: ровно
  один RST без состояния на различный ответ пира на SYN прогона в окне свидетеля (SYN-ACK или RST, ключ дедупликации C),
  после первой копии этого ответа, ноль с `--banners` или `--noreset`; у каждого верные суммы TCP и заголовка IPv4 (кадр с
  неверной суммой пир отбрасывает); любой другой RST обязан быть сбросом ядра кадра SYN-ACK пира (только RST, seq равен ack
  SYN-ACK, не раньше него), на Linux не больше одного на кадр SYN-ACK, на Windows и macOS ни одного (ОС там не сбрасывает
  ни в одном закоммиченном прогоне). В `l11_parity` те же правила на проводе оракула, INVALID (неверная сумма заголовка
  IPv4 у C возможна, E1.10);
- ARP-ответ с MAC сканера длиной 42 байта — ответ ОС (`os_arp.replies`): он обязан отвечать запросу пира перед ним, не
  больше одного на запрос; любой другой — собственный ответ сканера (`notes.scanner_arp_replies`) в форме C (60 байт
  отправителю запроса, `src/stack-arpv4.c:282-363`). Ответы относятся к запросам по порядку (первому неотвеченному, сначала
  к запросу, который сканер должен отвечать; запрос до первого SYN может взять ответ не позже 1 с после него). Запрос пира
  для адреса сканера между первым SYN и `--wait` − 1 с после последнего, без 0,1 с (`answering`: C перестаёт принимать
  не раньше, `time(0)`, `src/main.c:1490`; rmasscan через `--wait` после конца передачи), получает ровно один такой ответ,
  любой другой не больше одного, ответ без запроса лишний (`notes.peer_arp_requests`). В отказе движок не стартует, и
  ответ сканера там — кадр сканера («no scanner frame … in a refusal»).
На стенде `n2` ядро пира спрашивает `who-has 198.18.0.1` примерно через 5 с после последнего SYN (вероятно, проверка
записи соседа, выученной из who-has самого сканера), когда rmasscan с `--wait 3` уже вышел: такой запрос ответа rmasscan
не требует, и в `windows-r1`, `-r3`, `-r4` на него ответило только ядро гостя. Поэтому у `w03_adapter_friendly`
`--wait 8`: запрос через 5 с попадает в окно, и rmasscan обязан на него ответить (живой прогон — задача 19). Повторная
проверка закоммиченных каталогов новым верификатором: шаг оракула `l11_parity` проходит («8 RSTs for 8 replies»), прогоны
rmasscan того кода (до задачи 14) проваливают ровно проверку RST без состояния. Закоммиченные прогоны `w03_adapter_friendly`
(`windows-autodetect-r1` подэтапа 4a, `-r3` IPv6 после слияния и раньше) этим верификатором — INVALID, а не FAIL: их
`argv.json` записан с `--wait 3`, таблица теперь требует `--wait 8` («argv.json is the case's argv in the case table»), так
что их проверки сканера не доказаны; вердикт `w03` с новым `--wait` — живой прогон задачи 19.

**Каталог прогона** `runs/<tag>/`:

| Стенд | Файлы |
| --- | --- |
| все | `argv.json`, `expect.json`, `peer.pcap`, `capture.json`, `hashes-before-copy.txt`; скан и отказ: `detected.json`; `--iflist`: `iflist.json` вместо stdout |
| Linux | `stdout.txt`, `stderr.txt`, `exit.txt`, `peer.err`, `isolation.json`, `isolation-post.json`; `l11_parity`: `oracle/{stdout,stderr,exit}.txt`, `oracle.pcap`, `oracle-capture.json`, `oracle.err`; `l12_iflist`: `oracle/iflist.json` |
| Windows | `guest-stdout.txt` (не у `w07`, `w08a`), `guest-stderr.txt`, `guest-exit.txt`, `eno1.pcap`, `eno1.err`, `peer.err`, `status-pre.json`, `status-post.json`, `guest-verify*.json`/`.txt`, `listeners.json`, `runner-argv.json`, `guest-runner.json`, `nic.json`, `meta.json`, `pcap-hashes-on-home-pc.txt`, `run-artifacts.json`; `w01`, `w06`: `preflight.txt`, `runner-preflight-argv.json`; `w08a`, `w08b`: `guest-runner.log`, `guest-runner-rc.txt` |
| macOS | `stdout.txt`, `stderr.txt`, `exit.txt`, `peer.err`, `uplink.pcap`, `uplink.err`, `status-pre.json`, `status-post.json`, `alf.txt`, `listeners.json`; `m05`: `preflight.txt`, `preflight-argv.json` |

В корне каталога Linux ещё `teardown.json` (отмена стенда, см. выше). Файлы evidence несут только расширения
`json pcap txt log err sha256 md`. Полный вывод `--iflist` не хранится нигде, ни у `rmasscan`, ни у оракула (masscan
печатает список на stderr; `l12_iflist` с `oracle/stdout.txt` или `oracle/stderr.txt` — INVALID). `oracle/iflist.json`
редуцируется так же, как у `rmasscan`, со строкой стенда в форме masscan (` N  veth-a \t(…)`); её нет или она не
называет `veth-a` — INVALID, к ней те же правила приватности, что к строке `rmasscan`. Кадр на захвате
стенда (пир, оракул) с MAC, который не равен ни MAC сканера, ни MAC пира стенда (маркеры не в счёт), — FAIL
безопасности в любом кейсе. На macOS `capture.json` обязан сводить `privacy_filter` с захватом: `frames_kept` равно
числу кадров `peer.pcap`, `frames_kept + frames_dropped` — `unfiltered.pcap_frames`, иначе INVALID.

**Evidence в репозиторий** (план, задача 7, «Evidence»). Каталог из `$SCRATCH` копируется в
`docs/experiments/2026-10-27-rmasscan-autodetect-acceptance-raw/<linux-r1|windows-r1|macos-r1|macos-root-r1>` только
так, на Mac из корня репозитория. Каталог Linux сначала забирается с minipc; путь на minipc пишется целиком (`$OUT`
и `$SCRATCH` Mac — не пути minipc), и `.work` проверяется там, до копии:

```sh
LINUX_OUT=/home/<LAB_ACCOUNT>/<scratch>/autodetect-out/linux-r1   # --out на minipc, буквально
ssh minipc "test ! -e '$LINUX_OUT/.work'" || echo "STOP: minipc kept $LINUX_OUT/.work (an unfinished copy)"
rsync -a minipc:"$LINUX_OUT"/ "$SCRATCH/autodetect-out/linux-r1"/
```

Затем для каждого каталога (`NAMES` — имена хостов и учётных записей всех машин, через которые каталог прошёл, без
учётной записи гостя `lab`, которая разрешена):

```sh
names() { tr -d '\r' | grep -vx lab | paste -sd'|' -; }
NAMES=$( { hostname -s; id -un; } | names )   # Mac: macos-r1, macos-root-r1
# linux-r1:   NAMES="$NAMES|$(ssh minipc 'hostname -s; id -un' | names)"
# windows-r1: NAMES="$NAMES|$( { ssh home-pc 'hostname -s; id -un'; ssh -J home-pc -p 2222 lab@127.0.0.1 hostname; } | names )"
SRC=$SCRATCH/autodetect-out/windows-r1   # каталог --out (linux-r1: забранная копия)
DST=docs/experiments/2026-10-27-rmasscan-autodetect-acceptance-raw/windows-r1
test ! -e "$SRC/.work" || test -z "$(ls -A "$SRC/.work")" || echo "STOP: $SRC/.work is not empty (an unfinished copy)"
for d in "$SRC"/runs/*/ "$SRC"/runs_aborted/*/; do
  [ ! -d "$d" ] || (cd "$d" && shasum -a 256 -c --quiet hashes-before-copy.txt) || echo "STOP: $d"
done
grep -ralwE "$NAMES|_tcp\.local|_udp\.local" "$SRC" && echo "STOP: privacy"   # каждый файл, pcap тоже (-a): 0 совпадений
mkdir -p "$DST" && rsync -a --exclude .work "$SRC"/ "$DST"/
for d in "$DST"/runs/*/ "$DST"/runs_aborted/*/; do
  [ ! -d "$d" ] || (cd "$d" && shasum -a 256 -c --quiet hashes-before-copy.txt) || echo "STOP: $d"
done
rmasscan/target/release/rmasscan-lab autodetect-verify --dir "$DST" --out "$DST/verdict.json"   # тот же вердикт
```

Любой `STOP` — копия не делается или удаляется. Совпадение privacy-скана смотрят глазами: настоящее имя — копии нет;
случайное совпадение короткого имени (`<LAB_ACCOUNT>`) в байтах pcap записывается в `README.md` каталога. Дальше `MANIFEST.sha256`, `README.md` каталога и `verification/`,
как в плане. `.work` в репозиторий не попадает никогда (он не в `.gitignore`).

**Коды.** `autodetect-verify --dir DIR [--out FILE]` (и `windows-verify` для такого каталога): 0 PASS, 1 FAIL,
2 INVALID или NOT RUN. `autodetect-suite`: 0 все выбранные прогоны выполнены, 2 NOT RUN, 10 ABORT, 13 ISOLATION
BREACH, 130 INTERRUPTED. `windows-suite --plan autodetect` — коды `windows-suite` из таблицы «Exit codes of
`windows-suite`» выше; NOT RUN (2) ещё и у preflight, который не показал ожидаемое обнаружение. Код suite говорит только о том, выполнены ли прогоны.
PASS или FAIL выносит верификатор.

**`RMASSCAN_EXPECT_DEFAULT_ROUTE`.** Офлайн-тесты `cargo test --locked --workspace` читают настоящую таблицу маршрутов
(`rmasscan-cli/tests/detect_readonly.rs`, только чтение, без кадров). С `RMASSCAN_EXPECT_DEFAULT_ROUTE=1` ожидания
строгие: первый маршрут по умолчанию обязан идти через шлюз, у `8.8.8.8` обязан быть маршрут, и `--offline` не может
отказать с `NoRoute`. Так запускают на хостах с известным маршрутом по умолчанию: dev Mac без VPN, minipc, гость Windows. Без переменной (CI)
тесты терпимы к хосту без такого маршрута. Строгий режим на Mac предполагает, что маршрут по умолчанию не идёт через
VPN `utun`.

**Строка статуса.** С этапа форматов вывода живой скан CLI пишет в stderr строку статуса masscan (`rate:…\r`, в конце
77 пробелов и `\r` перед `[+] finished`; после первого Ctrl-C — `waiting several seconds to exit...` и 44 пробела).
`autodetect-verify` читает stderr так, как его показывает терминал: видимый текст строки — то, что после её последнего
`\r`; каждый фрагмент перед `\r` обязан быть формой статуса по собственной копии грамматики лаборатории
(`autodetect_verify.rs`, `screen`), иначе это ошибка разбора, а не пропущенная строка. Вердикты закоммиченных
каталогов autodetect от этого не меняются.

## Output suite

Живой паритет форматов вывода (спека `2026-11-06-rmasscan-output-formats-design.md` §6.2) идёт на том же стенде Linux,
что и autodetect: `wire-lab.sh --suite output` поднимает его так же (печать, `lab_id`, `teardown.json`, отказ от
`--out` прежней лаборатории) и запускает внутри `output-suite linux`. Кейсы `o01`–`o17` с argv и ожиданиями — одна
таблица верификатора (`output_verify.rs`, `OutputCase`); C-оракул идёт на кейсах с `oracle` (все форматы, `--show`,
`-oL -`, `--interactive`, `--readscan`), только rmasscan — `o12_nostatus` (с `--nostatus` masscan `8e6b3b0` висит
вечно, не дойдя до принудительного выхода: первая итерация цикла ожидания ждёт поток передачи, `main.c:1530`, а тот
крутится до `is_rx_done`, `main.c:470`, который выставили бы только вторая итерация, `main.c:1490–1491`, или ветка
статуса, `main.c:1518`), `o13_open_fail` и прерывания `o14`–`o16` (SIGINT процессу rmasscan через ~2 с,
30 с на выход, затем SIGKILL; время сигнала в `interrupt.json`). Каждый сканер работает в своём каталоге внутри
рабочего каталога прогона, поэтому файлы вывода в argv — относительные имена (`-oL output.txt`), а в evidence они
лежат байт в байт под нейтральными именами `output.txt`/`output.bin` (оракул — в `oracle/`). `o17_readscan` читает
оба `-oB` из `runs/o06_binary` того же `--out` (без него suite отказывает до запуска). Вердикт выносит офлайн
`output-verify` (0 PASS, 1 FAIL, 2 INVALID или NOT RUN): записи C и rmasscan равны после маски времени, заголовки —
после маски часов, время записей и часы заголовков в окне захвата, записи равны ответам стенда и ответам на проводе,
структура каждого формата, молчание stdout, строка статуса по грамматике, `sent` равен SYN на проводе, ноль кадров
сканера при отказе открытия файла и при `--readscan`; privacy — как у autodetect, плюс разбор `-oB` по записям.

**Подвал оракула.** masscan `8e6b3b0` не завершает ни один живой скан на этом стенде: его поток приёма не возвращается
на тихом линке, после окна ожидания он печатает `[-] Passed the wait window but still running, forcing exit...` и
выходит с 0 (main.c:1489–1496), не дойдя до `output_destroy`, поэтому в файлах оракула нет подвала (у JSON нет `]`).
С этой строкой в stderr оракула нехватка подвала ожидаема (`oracle_forced_exit` в заметках прогона), без неё — INVALID;
подвал, который оракул всё же записал, сравнивается. Подвал rmasscan обязан быть подвалом своего формата, построенным
из его же записей (XML `<hosts up down total>` по его open и closed). Байтовый паритет подвалов с C доказан офлайн
эталонами `--readscan` (`tests/golden/formats`).

```sh
cargo build --locked --release -p rmasscan-lab -p rmasscan-cli
OUT=$(mktemp -d /tmp/rmasscan-out.XXXXXX)/output-out/linux-output-r1
RMASSCAN_LAB_BIN=$PWD/target/release/rmasscan-lab bash scripts/wire-lab.sh --suite output \
  --oracle "$HOME/rmasscan-oracle/masscan/bin/masscan" --rmasscan target/release/rmasscan --out "$OUT"
target/release/rmasscan-lab output-verify --dir "$OUT" --out "$OUT/verdict.json"
```

## Scan-control suite

Живой паритет управления сканом (спека `2026-11-08-rmasscan-scan-control-design.md` §6.2) идёт на стенде autodetect:
`wire-lab.sh --suite scan-control` поднимает его так же, как `--suite output` (печать, `lab_id`, `teardown.json`, отказ от
`--out` прежней лаборатории, ловушка очистки на EXIT/INT/TERM, которая удаляет оба netns) и запускает внутри
`scan-control-suite linux`. Шесть кейсов `sc01`–`sc06` и их шаги (один запуск сканера каждый) с argv и ожиданиями это
одна таблица верификатора (`scan_control_verify.rs`, `steps`); у шага свой каталог `runs/<tag>/<шаг>/` с `argv.json`,
`stdout.txt stderr.txt exit.txt`, файлами сканера под нейтральными именами (`output.txt`, `output.json`, `paused.txt` это
его `paused.conf`, `scanner.pcap` это его `--pcap`), захватом пира (`peer.pcap capture.json peer.err`) и, у прерванного
шага, `interrupt.json`; на уровне кейса `expect.json`, `isolation.json`, `isolation-post.json`, `hashes-before-copy.txt`.
Шаги одной группы работают в одном рабочем каталоге (`--resume` находит `paused.conf` и файл вывода прерванного запуска),
остальные в разных. Вердикт выносит офлайн `scan-control-verify` (0 PASS, 1 FAIL, 2 INVALID или NOT RUN).

| Кейс | Шаги | Что доказывает | C-оракул |
|---|---|---|---|
| `sc01_shards_union` | `shard1`, `shard2`, `oracle` | `--shard 1/2` и `2/2` с одним `--seed` вместе шлют ровно все 12 SYN без пересечений, их находки вместе равны находкам одиночного прогона C, а порядок SYN оракула это два шарда вперемешку (`start = one - 1`, `increment = of`) | да, один полный прогон |
| `sc02_pause_wait_resume` | `pause`, `resume` | SIGINT через 3 с, строка Ctrl-C, `saving resume file to: paused.conf` до первого тика `waiting N-secs`, файл на диске в первую секунду, фаза `--wait 2` принимает поздний ответ (netem держит ответы пира 1 с, ответ после SIGINT попадает в `-oJ`), подвал `]` закрыт; `resume-index` равен числу отправленных SYN; `--resume paused.conf` шлёт ровно остаток плана (один адаптер: точное мультимножество, ничего не потеряно и не отправлено дважды), файл дописан (`output-append`), оба документа вместе равны ответам стенда на все 80 зондов | нет: netem нужен для окна позднего ответа, а C не завершает живой скан на этом стенде |
| `sc03_retries` | `retries`, `oracle` | `--retries 2` шлёт каждый зонд `(2+1)^2 = 9` раз (три прохода индекса по три отправки, `main.c:421–431`), SYN совпадают с планом, мультимножество зондов равно оракулу, находки схлопнуты дедупликацией и равны оракулу | да |
| `sc04_packet_mods_and_pcap` | `mods`, `badsum` | `--ttl 42 --tcp-sackok --tcp-wscale 7`: в каждом SYN из захвата пира TTL 42, опции MSS 1460, SACK-permitted, wscale 7 с нулевым паддингом, верные чексуммы и длина; отдельный `--badsum`: L4-чексумма каждого SYN неверна при верной чексумме IPv4, пир не отвечает; файл `--pcap` самого сканера: точный заголовок, длины записей равны и не больше 1514, только кадры на наш ip:порт от пира, каждый кадр есть в захвате пира байт в байт, и в нём есть ответ от каждого адреса и порта, который ответил | нет: `--badsum` в C заглушка, опции TCP сверены с C офлайн-векторами |
| `sc05_infinite_interrupt` | `run` | `--infinite` шлёт больше одного полного прохода (каждый зонд минимум дважды, каждый полный проход это перестановка 12 зондов, первый проход равен плану), строка статуса формы `*` (`syn/s ack/s tcb-rate`), SIGINT: код 0, без `paused.conf`, файл вывода закрыт | нет: C не завершает живой скан на этом стенде |
| `sc06_dual_veth` | `dual`, `dual_pause`, `dual_resume` | `--adapter[0]` на `veth-a` и `--adapter[1]` на `veth-a2`: полный прогон это точное разбиение плана по чётным и нечётным индексам (каждый зонд один раз, ответы второго адаптера вернулись по второму линку); пауза и `--resume` по спеке §4.3: `resume-index` это минимум баз адаптеров (`2 x` отправленных на линк), **без потерь, дубли ограничены** (каждый зонд отправлен не более двух раз, адаптер, ушедший дальше минимума, повторяет только свои зонды; точное мультимножество не требуется), находки двух документов вместе равны ответам стенда на все 80 зондов | нет: C на втором линке не запускается |

**Второй линк.** Для `--adapter[1]` `wire-lab.sh --suite scan-control` создаёт внутри тех же двух запечатанных netns
вторую пару veth (`veth-a2` в netns сканера, `veth-b2` сразу в netns пира; MAC `02:aa:00:00:00:03` и `:04`): без адреса
на любом конце, с маршрутом `/32` на `198.18.0.6` и постоянным соседом только на конце пира (`198.18.0.6` назначен
никакому интерфейсу, rmasscan берёт его через `--adapter-ip[1]`), tx-offload выключен, IPv6 выключен. Обе пары исчезают с
двумя netns в той же ловушке очистки; интерфейс хоста не создаётся, не меняется и не перечисляется. Печать
(`capture isolation --mode scan-control`) судит основной стенд как раньше, затем требует ровно `lo` и две veth в каждом
netns, второй линк без мастера, без маршрутов на конце сканера и с единственным маршрутом `198.18.0.6/32` на конце пира;
запись несёт `mode: scan-control` и `second_link`, и на неё опираются suite и верификатор. У каждого шага с двумя
линками два свидетеля (`peer.pcap` на `veth-b`, `peer2.pcap` на `veth-b2`, у каждого свой стартовый маркер со стороны
сканера и свои конечные).

**Окно позднего ответа (`sc02`).** Ядро пира отвечает SYN-ACK мгновенно, поэтому на шаге `pause` suite ставит в netns
пира `tc qdisc add dev veth-b root netem delay 1000ms` (меньше `--wait 2`) и снимает задержку после остановки свидетеля;
`netem.json` хранит факт. Ответы на SYN последней секунды перед SIGINT приходят уже в фазе ожидания, и верификатор
требует, чтобы хотя бы один такой ответ (по времени на проводе позже SIGINT) был в файле, а весь файл равен ответам на
все отправленные SYN. Если `tc` или модуль netem недоступны, suite отказывает (NOT RUN) до запуска сканера. `paused.conf`
«до ожидания»: suite опрашивает каталог сканера каждые 50 мс после сигнала и пишет первый момент, когда файл появился,
в `interrupt.json`; верификатор требует не позже секунды после сигнала при ожидании в 2 с и порядок строк в stderr.

**Подвал оракула.** Как у output suite: C не завершает живой скан (`[-] Passed the wait window but still running, forcing
exit...`, код 0), поэтому в файле оракула нет подвала; с этой строкой в его stderr это ожидаемо (`oracle_forced_exit` в
заметках), без неё INVALID. Сравнение с оракулом идёт по множествам находок и по порядку и мультимножеству зондов на
проводе, не по подвалу.

**Охранные правила** (код suite, как у output suite): только root внутри `wire-lab.sh`; стенд фиксирован (`--iface-a
veth-a`, `--iface-b veth-b`, MAC стенда, `--ns-a` и `--ns-b` безопасные и разные, `--lab-id`); `isolation.json`
`wire-lab.sh` обязан подтверждать запечатанный стенд scan-control (режим, маршрут по умолчанию только через пира, вторая
пара); любая цель из argv таблицы вне `198.18.0.0/24` это отказ до запуска; печать перед каждым кейсом и после него
(после него провал это ABORT, прогон остаётся в `runs_aborted/`); бинарники не меняются между кейсами; кейс идёт один
раз в один `--out`; SIGINT уходит процессу rmasscan, а не группе suite; оболочка выполняет одну постоянную строку
(`cd "$0" && exec "$@"`). Privacy: тот же разбор, что у autodetect и output (адреса, MAC, имена хостов, домашние пути,
имена интерфейсов только `veth-a`, `veth-a2`, `veth-b`, `veth-b2`), попадание это INVALID.

```sh
cargo build --locked --release -p rmasscan-lab -p rmasscan-cli
OUT=$(mktemp -d /tmp/rmasscan-out.XXXXXX)/scan-control-out/linux-scan-control-r1
RMASSCAN_LAB_BIN=$PWD/target/release/rmasscan-lab bash scripts/wire-lab.sh --suite scan-control \
  --oracle "$HOME/rmasscan-oracle/masscan/bin/masscan" --rmasscan target/release/rmasscan --out "$OUT"
target/release/rmasscan-lab scan-control-verify --dir "$OUT" --out "$OUT/verdict.json"
```

## Protocols suite

Живой паритет протоколов IPv4 (спека `2026-11-08-rmasscan-protocols-ipv4-design.md` §6.2) идёт на стенде autodetect:
`wire-lab.sh --suite protocols` поднимает его так же, как `--suite scan-control` (печать, `lab_id`, `teardown.json`, отказ от
`--out` прежней лаборатории, ловушка очистки на EXIT/INT/TERM) и запускает внутри `protocols-suite linux`. Нужен
`--rmasscan`. Пять кейсов `p01`–`p05` и их шаги это одна таблица верификатора (`protocols_verify.rs`, `CASES` и `steps`):
на каждый выходной документ кейса один шаг rmasscan и один шаг C-оракула с тем же argv, у каждого свой захват пира
(`peer.pcap`) и свой перезапущенный ответчик. Argv всех кейсов: `198.18.0.2-198.18.0.5 <флаги> [<-oX> <файл>] [--show open,closed]
--seed 1 --rate 100 --wait 3 --source-port 40000`; фиксированный порт источника делает зонды двух сканеров побайтно
сравнимыми (cookie нагрузки UDP, initiate tag SCTP, id ICMP и `ip_id` зависят от него). Вердикт выносит офлайн
`protocols-verify --dir DIR [--out FILE]` (0 PASS, 1 FAIL, 2 INVALID или NOT RUN).

| Кейс | Флаги | Документы | Что доказывает |
|---|---|---|---|
| `p01_ping` | `--ping` | `-oL` | Echo Request обоих сканеров побайтно равны плану и друг другу, найдены все четыре пира, у каждого Echo Reply код 0 |
| `p02_udp_payloads_and_closed` | `-sU -p53,161,500,59999` | `-oJ`, `-oB` | встроенные нагрузки DNS (53), SNMP (161), ISAKMP (500) и 0 байт на 59999 равны плану и зондам оракула; UDP 53 и 161 `open`, 500 и 59999 `closed` по ICMP 3/3 |
| `p03_sctp_init_ack_abort` | `-sZ -p2905,2906` | `-oB`, `-oL` | INIT побайтно равны плану и оракулу (CRC-32C); INIT-ACK на 2905 `open`, ABORT на 2906 `closed` |
| `p04_arp_scan` | `--arp` | интерактивный stdout, `-oB` (тип 8) | четыре 42-байтовых who-has и ни одного ARP к шлюзу, `[+] router-mac = ff-ff-ff-ff-ff-ff (given)`, все соседи с MAC пира |
| `p05_mixed_protos` | `-pT:80,U:53,S:2905,I:0` | `-oJ` | одна выборка с записями tcp, udp, sctp и icmp |

**Как отвечают пиры.** TCP 80 и 8080 открыты (слушатели ответчика), остальные порты закрыты; Echo и ARP отвечает ядро
пира. UDP 53 и 161 отвечает ответчик лаборатории (`capture responder --udp-ports P,.. --udp-ips A,..`): по сокету на адрес
пира и порт (сокет на `0.0.0.0` отвечал бы с первичного адреса), один ответ `UDP_REPLY` на датаграмму. Закрытый порт
UDP получает ICMP 3/3 ядра пира; Linux ограничивает такие ответы (по умолчанию `icmp_ratemask` 6168), поэтому
`wire-lab.sh --suite protocols` ставит `net.ipv4.icmp_ratemask=0` только в netns пира (запись в `commands.txt`, значение
умирает вместе с netns, хост не меняется). SCTP: в ядре minipc модуль SCTP не загружен, SCTP-инструментов нет, поэтому
INIT на линке пира отвечает ответчик лаборатории (`--sctp-iface IF --sctp-open P,..`, один поток, `protocols_verify::sctp_reply`):
INIT-ACK на 2905 и ABORT на остальных портах в форме Linux (RFC 9260 §8.4: бит T 0, initiate tag INIT как verification
tag, CRC-32C), только для целого INIT на свой MAC. Это не стек ядра. Ядро пира без SCTP шлёт ещё ICMP 3/2 на каждый INIT,
оба сканера его игнорируют. Модуль не загружается и не выгружается нигде. Если в ядре хоста SCTP есть, ядро ответило бы
ABORT рядом с ответчиком: suite отказывает до запуска чего-либо (NOT RUN), p03 и p05 не выполняются; остальные кейсы
выбирает `--only` у `protocols-suite`. `peer-stack.json` кейса хранит `icmp_ratemask`, `icmp_echo_ignore_all`,
`sctp_in_kernel` и аргументы ответчика; значения не стенда делают кейс INVALID.

**Что судит верификатор.** Зонды rmasscan равны плану продукта (`ReadyPlan` и курсор, по порядку, по разу); зонды
оракула равны зондам rmasscan того же документа побайтно и по порядку (перестановка BlackRock). Стенд на каждый зонд
отвечает ровно тем одним ответом, которого требует его форма; иначе INVALID для обоих сканеров, не FAIL. Документ
разбирается в байтовых формах C (`-oL`, `-oJ`, `-oB` типов 6, 7 и 8, интерактивные строки) и сравнивается с записями
своего провода. stderr rmasscan: код 0, молчащий stdout при файле, только строки `[+]` и формы строки статуса,
`[+] finished: Completed, sent N, replies R, open O` равно числу зондов и различных ответов на проводе. Файл оракула
может быть без подвала только при строке `[-] Passed the wait window but still running, forcing exit...` в его stderr (так
было в каждом шаге r3 и r4), файл rmasscan обязан быть целым.

**Порядок записей (поправка П9 спеки).** Зонд за зондом порядок побайтно тот же, что у C. Стенд не может дать двум
прогонам один порядок ответов: оба сканера шлют на `--rate 100` по несколько зондов подряд, и внутри такой пачки ответчик
(поток на каждый сокет UDP и на линк SCTP) и ядро пира отвечают в порядке, который меняется от прогона к прогону. Поэтому
документ каждого сканера судится по порядку ответов своего провода, а записи rmasscan равны записям C как мультимножество,
поле в поле без времени (`notes.record_order_vs_c`: «те же записи в том же порядке», «в другом порядке» или «другие
записи»). Внутри своего провода действует окно `REPLY_REORDER_WINDOW_US` = 50 мкс: пару записей, ответы которых сняты на
линке пира не дальше 50 мкс друг от друга, документ может записать в любом порядке. Промежуток меряется по захвату и
округляется до микросекунды; ровно 50 мкс внутри окна, 51 мкс уже нет (граничный тест
`the_reply_order_window_is_50_us_and_a_pair_exactly_50_us_apart_is_inside`). Окно покрывает гонку двух CPU: ответ
ответчика и ответ ядра пира в микросекундах друг от друга доходят до сокета сканера в любом порядке (живые r2 и r3 на
прежнем окне: 5 и 7 мкс). Соседние зонды пачки уходят до около 0,25 мс друг от друга, поэтому окно в 50 мкс требует
порядок ответов и внутри пачки, кроме таких гонок. До итогового ревью этапа окно было 1 мс и внутри пачки на практике
допускало почти любую перестановку. Пара дальше окна проваливает шаг rmasscan (FAIL) и делает INVALID шаг оракула, с
промежутком в микросекундах в деталях. `notes.reply_order_swaps` шага: `pairs`, сколько пар записано в обратном порядке
внутри окна, и `largest_gap_us`, наибольший промежуток среди них (`null` без таких пар). Сверка с C точная: запись,
которую документ rmasscan потерял или записал дважды, проваливает ровно сверку со своим проводом и сверку с C этого
документа (тест `the_stands_reply_order_may_differ_between_the_two_runs_of_a_document`), а другой TTL одного ответа,
записанный так, как он пришёл, проваливает одну сверку с C. Порядок записей в писателях rmasscan закреплён и офлайн-тестами.
В r4 (код `82f0483`) ни один из 16 шагов не записал такую пару в другом порядке (`pairs` 0 везде), хотя на линке пира
в 13 шагах есть соседние ответы не дальше 50 мкс друг от друга (32 пары, ближайшие 4 мкс).

**Кадры стороны сканера.** Каждый кадр с MAC сканера, не являющийся зондом, обязан быть из семи названных классов
(`SCANNER_CLASSES`) и не превышать границу числа кадров на шаг; иначе проверка проваливает шаг rmasscan и делает INVALID
шаг оракула (в деталях `<класс> N of at most M`, границы в `notes.scanner_frames.<шаг>.at_most`). Границы одни на обоих
шагах, кроме резолвера:
- `next_hop_who_has`: 60-байтовый ARP who-has `198.18.0.2` от резолвера, только в сканах не ARP; не больше 10 у rmasscan
  (`ARP_TIMEOUT / ARP_INTERVAL`) и 12 у C (`stack-arpv4.c:175-187`);
- `rst_to_syn_ack`: сброс ядра netns сканера, RST без других флагов на SYN-ACK пира в любой форме, кроме шаблона SYN; не
  больше одного на кадр SYN-ACK стенда (повтор SYN-ACK ядро сбрасывает ещё раз);
- `port_unreachable_to_udp_reply`: ICMP 3/3 ядра сканера на ответ UDP пира, не больше одного на ответ;
- `protocol_unreachable_to_sctp_reply`: ICMP 3/2 ядра сканера на INIT-ACK или ABORT пира, не больше одного на ответ;
- `stateless_rst` (задача 16): собственный RST без состояния сканера (Р8), у C и у rmasscan одинаково. C сбрасывает каждый
  различный ответ TCP, прошедший cookie и дедупликацию, и SYN-ACK, и RST (`src/main.c:1048-1101`: `TCP_IS_SYNACK ||
  TCP_IS_RST`, `dedup_is_duplicate`, затем `tcp_send_RST`, если нет ни `--banners`, ни `--noreset`), rmasscan так же
  (`rmasscan_core::tcp_frame::stateless_rst`). Форма (`autodetect_verify::is_stateless_rst`): кадр SYN своего зонда, кроме
  seq (seq SYN + 1, то есть ack ответа), ack 0, флагов `0x04`, окна 1200, идентификатора IPv4 (у C `ip_them ^ port_them ^
  seqno`, `src/templ-pkt.c:432`, проверяется точно) и сумм; IPv4 добит нулями
  до 60 байт (`src/templ-pkt.c:419-613`). Граница: один на различный ответ TCP (ключ дедупликации C: ip_them, port_them,
  ip_me, port_me); повтор SYN-ACK второго RST сканера не получает;
- `arp_reply_for_scanner` (задача 16): собственный ARP-ответ сканера на who-has пира для `198.18.0.1`, у C
  (`src/main.c:878-887`, `stack_arp_incoming_request` `src/stack-arpv4.c:282-363`) и у ответчика rmasscan (задача 14a)
  одинаково: 60 байт отправителю запроса; не больше одного на запрос пира;
- `kernel_arp_reply_for_scanner`: 42-байтовый ARP-ответ ядра netns сканера на тот же запрос, не больше одного на запрос.
Любой другой кадр (`unexplained`) тоже проваливает шаг. Два последних класса и RST без состояния дополнительно считаются
точно, одной проверкой каждый на обоих шагах (FAIL rmasscan, INVALID оракула; `pair_verify::own_frame_checks`):
- RST без состояния: ровно один на различный ответ TCP, после первой копии этого ответа, ноль с `--banners` или
  `--noreset`; RST шаблона зонда без ответа лишний. Нет RST, лишний RST, RST раньше ответа и RST не той формы (тогда он
  попадает в класс ядра сверх границы) проваливают шаг. Отдельная проверка: у каждого RST без состояния верные суммы TCP
  и заголовка IPv4 (кадр с неверной суммой пир отбрасывает; у C сумма заголовка IPv4 может быть неверной, E1.10, это
  INVALID оракула, а не его FAIL);
- ARP-ответ сканера: ответы относятся к запросам пира перед ними по порядку (первому неотвеченному, сначала к должному;
  запрос до первого зонда берёт ответ не позже 1 с после него) и обязаны быть в форме C для своего запроса; запрос между
  первым зондом сканера и `--wait` − 1 с после последнего, без 0,1 с (`autodetect_verify::answering`: столько оба сканера
  точно принимают кадры, C — с точностью `time(0)`, `src/main.c:1490`) получает ровно один ответ, любой другой не больше
  одного; ответ без запроса перед ним лишний.
Запрос пира для адреса сканера (`peer_request_for`) — признанный кадр пира, а не `peer_unexpected`. Пир этого стенда
держит постоянную запись соседа и не спрашивает; правило нужно на случай, если спросит. До задачи 16 класса
`stateless_rst` не было: `rst_to_syn_ack` на шаге оракула допускал ещё по одному на различный SYN-ACK как сброс C, на шаге
rmasscan такой кадр был FAIL (своего RST у rmasscan не было), а любой ARP-ответ с MAC сканера был `unexplained`.

**Названные отклонения.** Отличия rmasscan от C применяются по имени, а не мягким сравнением; у каждого своя проверка
провода («стенд не мог задействовать»), число случаев идёт в `notes.deviations`: `udp-checksum-ffff` (П6, пары зондов,
равных только по этому правилу, при верной сумме `0xFFFF`), `icmp-echo-code-0` и `rx-checksum-verify` (П5: у всех Echo
Reply код 0 и у всех ответов верные суммы), `non-tcp-dedup` (повторы UDP и SCTP у C схлопываются перед сравнением,
никогда не TCP, Echo и ARP), `sctp-tcp-fallthrough` (флаги чанка SCTP ни SYN-ACK, ни RST, `main.c:920–922`),
`arp-mac-ethernet-source` (MAC записи ARP это Ethernet-источник, `proto-arp.c:39`). В r3 и r4 все шесть условий выполнены
и ни одно отклонение не сработало: живое окно показывает, что эти пути не изменили сравнение, но не упражняет дедупликацию
повторов, отбрасывание Echo с кодом не 0 и неверных сумм у rmasscan (это покрыто офлайн-тестами).

**`responder.json`.** Каждый шаг пишет его в момент окончания сканера:
`{"exited_with": null, "killed_by_signal": null, "state_unknown": null, "stderr": ""}`, если ответчик работал. Иначе
заполнено ровно одно из трёх полей: код выхода, сигнал, который его завершил, или почему его состояние не прочитано (у suite
нет его дескриптора; `try_wait` вернул ошибку, с её текстом). До итогового ревью этапа все три случая писались одним
`exited_with: -1`. Такой ответчик называется в вердикте (INVALID, «the peer responder was not seen running when the
scanner ended (it exited with N | it was killed by signal N | its state is unknown (...)): <stderr>»); ответчик, не
ставший готовым, называется в причине NOT RUN теми же словами. Отдельно: упавший ответчик
завершает всех своих рабочих сразу, ошибка уходит в `responder.err.txt` шага.

**Охранные правила** как у scan-control: только root внутри `wire-lab.sh`, стенд фиксирован, любая цель вне `198.18.0.0/24`
это отказ до запуска, печать до и после каждого кейса, кейс идёт один раз в один `--out`; проверяются `foreign_syns`,
`no_foreign_frame` и `foreign_probes` (любой кадр TCP, UDP, ICMP, SCTP или ARP who-has сканера вне стенда, в том числе в
захватах прерванных попыток). Privacy: как у autodetect, имена тегов кейсов маскируются перед разбором (`p02_udp_…`
иначе читается как метка DNS-SD `_udp`), адреса записей `-oB` обязаны быть адресами стенда.

```sh
cargo build --locked --release -p rmasscan-lab -p rmasscan-cli
OUT=$(mktemp -d /tmp/rmasscan-out.XXXXXX)/protocols-out/linux-protocols-r1
RMASSCAN_LAB_BIN=$PWD/target/release/rmasscan-lab bash scripts/wire-lab.sh --suite protocols \
  --oracle "$HOME/rmasscan-oracle/masscan/bin/masscan" --rmasscan target/release/rmasscan --out "$OUT"
target/release/rmasscan-lab protocols-verify --dir "$OUT" --out "$OUT/verdict.json"
```

## IPv6 suite

TCP SYN поверх IPv6 (кейсы `v01`-`v03`; остальные протоколы, `v04`-`v06`, ниже) на стенде autodetect; принято живьём 2026-11-12 на коде `e9eaebeb`: `linux-ipv6-r2`
**PASS 4/4** (три кейса и манифест, 286 проверок), вердикт и повторы в
`docs/experiments/2026-11-08-rmasscan-ipv6-acceptance.md`. Повторено после слияния с main: `linux-ipv6-r3` **PASS 4/4** на
`0ce2a9e8` (те же 286 проверок, раздел 11 отчёта).
`wire-lab.sh --suite ipv6` сначала выключает IPv6 везде, как для прочих наборов (строки `disable_ipv6=1` общие и не
менялись), затем только для этого набора включает его на `veth-a`, `veth-b` и `lo` двух netns: без DAD, без RS/RA,
без форвардинга, link-local по EUI-64 (`IPV6_SETTINGS` = `capture::IPV6_SYSCTLS`). Сканер `fd00:198:18::1/64`, пиры
`fd00:198:18::2`-`::5/64`, IPv6-маршрут сканера по умолчанию через link-local пира `fe80::aa:ff:fe00:2` (NS rmasscan
идёт с глобального адреса на link-local роутера), затем ожидание 3 с.

**Постоянные соседи IPv6 с обеих сторон, включая link-local (`1abae2aa`).** У сканера постоянными записаны четыре адреса
пиров и link-local пира `fe80::aa:ff:fe00:2` (он же роутер), у пира адрес сканера и link-local сканера
`fe80::aa:ff:fe00:1`. Печать `capture isolation --mode ipv6` (`check_ipv6_side`) теперь ТРЕБУЕТ обе link-local записи, и
стенд без них отказывает до первого кадра. Причина найдена живьём (r1): без них ядро сканера выучивало роутера, когда
`ip -6 route get` пробовал маршрут, и NUD позже слал unicast NS внутри шагов `v03` (то же с ядром пира для link-local
сканера); постоянные записи убирают любой NS ядер из шага. Резолвер rmasscan таблицу соседей ядра не читает, поэтому NDP
rmasscan остаётся на проводе (NS видна в каждом шаге v01 и v02, её число равно числу в строке `ndp:`). Ответчик слушает 80 и 8080 и на IPv6 (`capture responder --tcp6-ips`); suite
читает IPv6 сторон перед стартом и перед каждым кейсом (`ipv6-stack.json`), адрес tentative это NOT RUN.

**Что показал живой прогон (`linux-ipv6-r2`, `e9eaebeb`).** Ожидания 7a подтверждены, кроме одного места, исправленного по
ходу (r1 на `cbcffe72` остановлен на первом же окне, INVALID 3 из 3, причины и три правки в отчёте приёмки):
- sysctl стенда (`disable_ipv6=0`, `accept_dad=0`, `accept_ra=0`, `router_solicitations=0`, `forwarding=0`, `addr_gen_mode=0`),
  адреса без tentative и постоянные соседи: подтверждено; link-local соседи исправлены (`1abae2aa`, выше);
- ядра сторон не шлют NS, отчёты MLD о новых группах кончаются за 3 с ожидания: ни одного кадра класса `STAND_NOISE` (граница
  0) ни в одном из 10 шагов; в r1 именно здесь были кадры NUD;
- вывод iproute2 JSON настоящий, лишних маршрутов main-таблицы ядра 7.0 нет: у сканера ровно `default via
  fe80::aa:ff:fe00:2`, `fd00:198:18::/64`, `fe80::/64`, у пира два последних, печать прошла (iproute2 6.19.0);
- `--tcp6-ips`: слушатели ответчика работают на пире, все 10 `responder.json` чистые (`exited_with`, `killed_by_signal`,
  `state_unknown` null), TCP 80 и 8080 открыты, остальное закрыто ядром пира, записи open IPv6 в документах есть;
- пир отвечает на NS ровно одной NA формы Linux (S|O, TLLA, 86 байт), так судит `is_stand_na`;
- C-оракул принимает `--adapter-ip fd00:198:18::1` и шлёт те же SYN; RS у него ни разу не ушёл (RS это `STAND_NOISE`,
  граница 0, `{}` и на шагах оракула) при заданном `--router-mac-ipv6`;
- NS rmasscan: с `fd00:198:18::1` на `ff02::1:ff00:2` для `fe80::aa:ff:fe00:2` (86 байт), число равно `ndp: N requests`,
  не больше `NEXT_HOP_NS_MAX` (10);
- инвариант v4 (П14 спеки) в кейсе `v02`: на обоих шагах rmasscan проверки «v4-order invariant, bytes» и «…, order: IPv6 takes the
  low shuffled indices (`shuffle(i) < range_ipv6`, `main.c:258–260`)» присутствуют и прошли.

| Кейс | Документы | Что доказывает (живые числа r2) |
|---|---|---|
| `v01_ndp_and_tcp6_syn` | `-oJ`, `-oB` | 1-10 NS резолвера (столько, сколько в `(ndp: N requests`) для `fe80::aa:ff:fe00:2`, SYN равны плану и C; вживую 1 NS и одна NA на неё |
| `v02_mixed_v4_v6` | `-oB` (6, 7, 10, 11), `-oL` | ARP и NDP; инвариант v4: байты IPv4-зондов равны плану только IPv4, IPv6 в нижних перемешанных индексах; вживую 1 ARP who-has и 1 NS |
| `v03_explicit_router_mac_ipv6` | `-oJ` | `--router-mac-ipv6`: ни одного NS, зонды на заданный MAC; вживую 0 NS |

Argv оракула это argv rmasscan плюс `--adapter-ip fd00:198:18::1` (C не берёт ULA источником, `rawsock-getip6.c:68-71`) и
`--router-mac-ipv6 02-aa-00-00-00-02` (C ищет роутер RS/RA, Linux-пир RA не шлёт); цели IPv6 в скобках (`[a]-[b]`, обе
программы принимают); ожидание `--wait 3`.
`ipv6-verify --dir DIR` (0 PASS, 1 FAIL, 2 INVALID или NOT RUN) судит по правилам протоколов общим кодом
`pair_verify.rs`: классы кадров сканера с границами (`SCANNER_CLASSES`), шум ядер `STAND_NOISE` с границей 0 (INVALID,
даже с MAC сканера), отклонения по имени (`ndp-ns-not-rs`, `oracle-source-given`, `ipv6-ttl-not-compared`,
`families-one-interface`, их условие проверяется на стороне оракула), TTL записей IPv6 с C не сравнивается.

**Класс `stateless_rst` (задача 16; прежде `rst_to_rst`, `f346a66b`).** C сбрасывает каждый различный ответ, прошедший
cookie и дедупликацию, и RST стенда тоже, и SYN-ACK (`main.c:1048-1101`: `TCP_IS_SYNACK || TCP_IS_RST`, затем
`tcp_send_RST`); rmasscan с задачи 14 так же (Р8). Класс принимает кадр в форме шаблона SYN своего зонда (78 байт по IPv6,
60 по IPv4, окно 1200, опция MSS шаблона, `is_stateless_rst`) и считается точно на обоих шагах: ровно один на различный
ответ стенда, SYN-ACK или RST (в `v01` и `v03` 8, в `v02` 16). Сброс ядра (`rst_to_syn_ack`) только у SYN-ACK и не в этой
форме; RST на RST стенда не в форме шаблона это `unexplained`. Прежде класс `rst_to_rst` был только у оракула (вживую 4 из
4, в `v02` 8 из 8), а у rmasscan тот же кадр был FAIL. ARP-ответы для `198.18.0.1` в IPv4-части смешанного скана судятся
как в Protocols suite (`arp_reply_for_scanner`, `kernel_arp_reply_for_scanner`, та же точная проверка). Повторная
проверка закоммиченного `linux-ipv6-r3` новым верификатором: все шаги оракула проходят («8 RSTs for 8 replies», «16 RSTs
for 16 replies»), шаги rmasscan того кода (до задачи 14) проваливают ровно эту проверку, «0 stateless RSTs, want 1».

**32-битный TTL записи IPv6 в `-oJ` C (`e9eaebeb`, `IPV6_DOC_RULE`).** C печатает `"ttl": %u` от `ip_ttl`, который он
задаёт только для IPv4 (`proto-preprocess.c:127`), поэтому у записи IPv6 стоит устаревшее 32-битное число (вживую 320995840 и
2497958912); `-oB` хранит младший байт. Документы оракула разбираются с TTL до `u32` для записей IPv6 (в имени проверки
«an IPv6 record's ttl may be any 32-bit value … ipv6-ttl-not-compared» и в `notes.deviations`); TTL в документе rmasscan
остаётся байтом (большее значение это его FAIL), значение с C не сравнивается.

**UDP, SCTP INIT и ICMPv6 Echo по IPv6 (кейсы `v04`-`v06`; вживую NOT RUN).** Построены и проверены только на фикстурах
(генератор кадров стенда), живого окна не было. Следующий прогон снимает все шесть кейсов и пишет в `manifest.json`
`ipv6: linux-protocols`; каталоги с `ipv6: linux` (`linux-ipv6-r2`, `linux-ipv6-r3`) по-прежнему судятся как план из трёх
кейсов TCP, новые кейсы в них не требуются, результат верификатора для них не изменился.

| Кейс | Порты | Документы | Что судится |
|---|---|---|---|
| `v04_udp6_payloads` | `U:53,161,500,59999` | `-oJ`, `-oB` | зонды с нагрузками как у C; записи `open` для 53 и 161; закрытый порт записи не даёт (ICMPv6 1/4 не читает ни C, ни rmasscan) |
| `v05_sctp6_init_ack_abort` | `S:2905,2906` | `-oB`, `-oL` | INIT-ACK это `open`, ABORT это `closed` |
| `v06_icmp6_echo` | `I:0` | `-oJ` | Echo Reply (129, код 0) это `open icmp`, порт 0 |

Во всех трёх задан `--router-mac-ipv6` (NDP доказывает `v01`). Ответчик шага берёт опции кейса (`case_responder_args`):
`--udp-ports 53,161 --udp-ips <пиры IPv6>` или `--sctp-iface veth-b --sctp-open 2905`; на Echo отвечает ядро пира. Ответ
стенда нужен ровно один на зонд и в точной форме, иначе INVALID, поэтому отсутствие дедупликации UDP и SCTP у C здесь не
проявляется. Ошибки ICMPv6 ядер (пир: 1/4 на закрытый UDP, 4/1 на INIT; сканер: 1/4 на ответ UDP, 4/1 на ответ SCTP) ядро
ограничивает по частоте: они опознаются по цитате, но не требуются. Ядро хоста с SCTP добавило бы свой ABORT, поэтому набор с `v05` на нём отказывает до старта (NOT RUN; модуль sctp надо выгрузить), как набор `protocols`.
Отклонение `udp6-checksum-ffff`: сумма UDP, равная 0, уходит у rmasscan как `0xFFFF`, у C как `0x0000`. Баннеров UDP по
IPv6 в лаборатории нет: таблица сценариев окна баннеров только IPv4.

Не запускалось: macOS и link-local цели на macOS, Windows IPv6 (на lab-NIC гостя IPv6 выключен исправлением стенда, П14 спеки), физические NIC, Studio `cargo xtask build` и живые окна Studio (офлайн-шаг `cargo xtask test` прогнан в r3, раздел 11 отчёта приёмки).

```sh
cargo build --locked --release -p rmasscan-lab -p rmasscan-cli
OUT=$(mktemp -d /tmp/rmasscan-out.XXXXXX)/ipv6-out/linux-ipv6-r1
RMASSCAN_LAB_BIN=$PWD/target/release/rmasscan-lab bash scripts/wire-lab.sh --suite ipv6 \
  --oracle "$HOME/rmasscan-oracle/masscan/bin/masscan" --rmasscan target/release/rmasscan --out "$OUT"
target/release/rmasscan-lab ipv6-verify --dir "$OUT" --out "$OUT/verdict.json"
```

## Banners suite

Окно 4a принято живьём 2026-11-13 на коде `39ba251e`: `linux-banners-r1` **PASS 3/3** (два кейса и манифест, 228 проверок)
с первого прогона, вердикт и регрессии в `docs/experiments/2026-11-13-rmasscan-banners-4a-acceptance.md`. Это вердикт
верификатора 4a. Верификатор 4b даёт тому же закоммиченному каталогу **NOT RUN**: `b01_banners` и `b02_rawudp` INVALID
(окно 4b идёт на стенде IPv6 и требует печать `capture isolation --mode ipv6`, у каталога 4a режим `autodetect`), кейсов
`t01`-`t09` в нём нет (NOT RUN). Принятие UDP-кейсов на коде 4b — живое окно задачи 19, а не этот каталог. Окно 4b (TCP)
построено и проверено на фикстурах (задача 15, генератор на продуктовом стеке `rmasscan_proto::tcp_stack_factory`), живой
прогон — задача 19.

Живой паритет UDP-баннеров подэтапа 4a (`--banners`, `--rawudp`; спека `2026-11-13-rmasscan-banners-design.md` §7, Р14)
и TCP-баннеров подэтапа 4b (ниже, «Окно 4b») идёт на стенде IPv6: `wire-lab.sh --suite banners` поднимает его так же, как
`--suite ipv6` (стенд autodetect с IPv6 только на паре veth, печать `capture isolation --mode ipv6`, `lab_id`,
`teardown.json`, отказ от `--out` прежней лаборатории, ловушка очистки), плюс три изменения только в netns пира:
`net.ipv4.icmp_ratemask=0` (как у протоколов), `net.ipv4.tcp_max_tw_buckets=0` и постоянные записи соседей для
источников TCP-кейсов `198.18.0.9` и `fd00:198:18::9` на MAC сканера; затем запускает внутри `banners-suite linux`. Нужен
`--rmasscan`. Два UDP-кейса 4a и их шаги это часть одной таблицы
верификатора (`banners_verify.rs`, `CASES` и `steps`): на каждый документ (`-oB`, где баннер это сырые байты, и `-oL`, где
это текст `normalize_string`) один шаг rmasscan и один шаг C-оракула с тем же argv, у каждого свой захват пира и свой
перезапущенный ответчик. Argv: `198.18.0.2-198.18.0.5 -sU -p53,123,137,161,500,1900,5683,11211,16464 <--banners |
--rawudp> <-oB|-oL> <файл> --seed 1 --rate 100 --wait 3 --source-port 40000 --retries 0`. Вердикт выносит офлайн
`banners-verify --dir DIR [--out FILE]` (0 PASS, 1 FAIL, 2 INVALID или NOT RUN).

| Кейс | Флаг | Документы | Что доказывает |
|---|---|---|---|
| `b01_banners` | `--banners` | `-oB`, `-oL` | статусы и баннеры восьми UDP-парсеров C и ветки `default` (1900) равны C на 36 сценариях |
| `b02_rawudp` | `--rawudp` | `-oB`, `-oL` | то же с сырым баннером на каждом ответе, в том числе там, где парсер вернул 1 |

**Сценарии ответчика.** `capture responder --udp-answer banners` открывает по сокету UDP на адрес пира и порт окна и на
каждую датаграмму отвечает один раз `banners_verify::scenario_reply`: сценарий выбирается адресом, на который пришёл
зонд (`198.18.0.2` ответ сервера, `.3` тот же ответ с испорченным идентификатором зонда, у NTP и ZeroAccess без cookie
другой ответ, `.4` и `.5` другие формы ответа протокола), идентификатор зонда (id DNS и NetBIOS, request id SNMP,
initiator cookie ISAKMP, message id CoAP, request id memcached) копируется в ответ. Ответы это эталоны C задач 4 и 5
(`tests/golden/udp-banners/cases/*.bin`, вывод C на них в кадре Ethernet + IPv4 закреплён там); заново собраны только
ответ NBSTAT (первый байт MAC 0: C печатает первый байт шесть раз, и `00-00-…` не адрес вне стенда) и `retL` ZeroAccess
со списком `198.18.0.2`-`.4`. Таблица `SCENARIOS` называет для каждого сценария приложения баннеров по порядку (таблица B0
справки C) без `--rawudp` и с ним; перед окном вывод C на все 36 ответов в кадре Ethernet + IPv4 проверен обвязкой
эталонов (`udp-oracle-pattern`, 72 запуска) и совпал с таблицей.

**Что судит верификатор.** Машинерия протоколов (`pair_verify.rs`): зонды rmasscan равны плану продукта, зонды оракула
равны зондам rmasscan побайтно (`udp-checksum-ffff`); стенд на каждый зонд ответил ровно одним ответом, и это ответ
сценария на этот самый зонд (иначе INVALID обоим); кадры стороны сканера — зонды или названные классы протоколов в своих
границах; записи статуса документа — ответы своего провода в порядке ответов (окно 50 мкс). Баннеры судятся отдельно:
каждая запись баннера идёт после записи статуса своего ответа и с тем же временем; приложения баннеров каждого ответа
по порядку равны объявленным в сценарии (FAIL у rmasscan и INVALID у оракула, только там, где стенд ответил ответом
сценария); в `-oB` rmasscan сырой баннер равен датаграмме ответа побайтно на каждом порту (Р2). Сверка с C: статусы и
записи баннеров rmasscan равны записям C как мультимножество, поле в поле без времени, то есть набор баннеров на
`(адрес, порт, приложение)` тот же. Единственное объявленное отличие — `udp-raw-past-datagram` (C1.1, Р2): сырой баннер C на
11211 и на портах без парсера читает за датаграммой, поэтому последний баннер `unknown` этих портов сравнивается только по
наличию и в `-oB` по длине; условие (проверяется на шаге оракула `-oB`): длина каждого такого баннера C равна длине его
датаграммы. Отклонения `rx-checksum-verify` и `udp-checksum-ffff` как у протоколов.

UDP поверх IPv6 в окне нет: таблица сценариев UDP только IPv4 (скан UDP по IPv6 судит `v04` набора `ipv6`, без баннеров); баннеры IPv6 идут по TCP (`t02_tcp6`,
`t08_resolve_ndp`, Р16). На стенде IPv4 Ethernet обычное имя `c0 0c` в ответе DNS C разбирает так же, как rmasscan (README
эталонов, вид `NameRejectedInFrame` только для IPv6 и 802.1Q), поэтому для DNS/NBNS отклонения не объявлено. Отложенное
из 4a теперь судится: M1 — баннер UDP идёт сразу за записью статуса своего ответа или баннером того же ответа; M2 — текст
`-oL` rmasscan сырого баннера на 1900 и 11211 равен `normalize_string` датаграммы ответа (против C этот баннер маскирует
`udp-raw-past-datagram`); ожидаемый текст даёт собственный экранировщик верификатора, написанный по `src/output.c:144-170`
(`banners_verify::c_normalize_string`, буфер 8192 из `src/out-text.c:71`), а не функция продукта. Шум ядра IPv6 netns
сканера (MLD, RS, DAD) на шаге UDP — INVALID стенда, а не FAIL rmasscan.

### Окно 4b: TCP-баннеры, RST без состояния, `--noreset`

Девять кейсов той же таблицы (`banners_verify.rs`, `TCP_CASES`). Оба сканера идут с одним argv: цели, `-p`, флаги кейса,
`--adapter-ip <источник> --router-mac 02-aa-00-00-00-02` (IPv6: `--router-mac-ipv6`), документ, `--seed 1 --rate 100
--wait W --source-port 40000 --retries 0`. Источник не назначен ни одному интерфейсу netns сканера (Р9: его ядро не
отвечает и не сбрасывает, `ip_forward=0`), next hop задан, поэтому кадров разрешения next hop на проводе нет.

| Кейс | Источник | Цели, порты | Флаги, wait | Документы | Что доказывает |
|---|---|---|---|---|---|
| `t01_tcp4` | `198.18.0.9` | `.2`-`.5`, 11 портов | `--banners --connection-timeout 8`, 14 | `-oB`, `-oL` | 20 сценариев: каждый из 11 парсеров, доставка в 2-3 сегмента, молчащий сервер, неизвестный протокол первым, HTTP/1.1 без закрытия (RST жизни), RST сервера посреди ответа, отказ STARTTLS 530 и 454, `"220-"` на 25 |
| `t02_tcp6` | `fd00:198:18::9` | `[fd00:198:18::2]`-`::5`, 11 портов | то же | `-oB`, `-oL` | то же по IPv6 |
| `t03_teardown` | `198.18.0.9` | `.4`-`.5`, 80, 3389 | `--banners`, 6 (жизнь 30 с) | `-oB` | живые соединения сбрасываются в конце скана без кадров, их баннеры пишутся |
| `t04_banners_noreset` | `198.18.0.9` | `.4`-`.5`, 80, 3389 | `--banners --noreset --connection-timeout 8`, 14 | `-oL` | RST жизни уходит и с `--noreset` (Р8) |
| `t05_stateless_rst` | `198.18.0.9` | `.2`-`.5`, 80, 81 | без `--banners`, 3 | `-oL` | ровно один RST без состояния на свежий SYN-ACK и на RST-ответ (Р8) |
| `t06_noreset` | `198.18.0.9` | то же | `--noreset`, 3 | `-oL` | ни одного RST сканера |
| `t07_resolve_arp` | `198.18.0.10` | `198.18.0.2`, 80 | `--banners`, 8 | `-oL` | без записи соседа: пир спрашивает ARP, сканер отвечает в форме C, соединение и баннер доходят |
| `t08_resolve_ndp` | `fd00:198:18::a` | `[fd00:198:18::2]`, 80 | `--banners`, 8 | `-oL` | то же по NDP (NS пира, NA сканера) |
| `t09_quiet_timers` | `198.18.0.9` | `.4`-`.5`, 80, 3389 | `--banners --connection-timeout 8`, 14 | `-oL`, только rmasscan | контроль на тихом линке без пульса: hello (`.4:80`, `.5:80`, `.5:3389`) и RST жизни (`.4:80`, `.5:3389`) rmasscan идут от его собственных таймеров |
| `t10_tls4` | `198.18.0.9` | `.2`-`.5`, 25, 443 | `--banners --connection-timeout 8 --source-port 40000-40015`, 14 | `-oB`, `-oL` | TLS подэтапа 4c: ClientHello и FIN за ним, второе соединение со следующего порта с hello TLS 1.3 и его cookie, ServerHello и цепочки сертификатов целиком и в трёх сегментах, heartbeat и alert, STARTTLS на 25 с настоящим TLS после согласия |
| `t11_tls6` | `fd00:198:18::9` | `[fd00:198:18::2]`-`::5`, 25, 443 | то же | `-oB`, `-oL` | то же по IPv6 |
| `t12_heartbleed` | `198.18.0.9` | `198.18.0.5`, 443 | `--banners --heartbleed --connection-timeout 8 --source-port 40000-40015`, 14 | `-oB`, `-oL` | режим heartbleed: hello с heartbeat-расширением (поле random маскируется, отклонение `tls-hello-random`), все кадры от hello с окном 600, запись `vuln` по объявленной длине ответа |
| `t13_smb4` | `198.18.0.9` | `.2`-`.5`, 139, 445 | `--banners --connection-timeout 8`, 14 | `-oB`, `-oL` | SMB подэтапа 4d живьём: NetBIOS-сессия и SMB1/SPNEGO/NTLMSSP на 139 (вектор EPSON из C selftest целиком и в двух сегментах, отказ сессии, SMB1 без extended security), SMB1 и SMB2 Negotiate/SessionSetup на 445; сценарии кейса заменяют TLS-сценарии порта 445 только в этом кейсе (ответчику передаётся `--tcp-case t13_smb4`) |

Постоянные записи соседей в netns пира (для `t01`-`t06`) — отступление от буквы Р9 (решение контролёра 22, запись §11 в
задаче 19): так провода двух сканеров сравнимы. Кейсы `t07` и `t08` проверяют сам Р9: записи для `198.18.0.10` и
`fd00:198:18::a` нет нигде, перед каждым шагом suite стирает запись пира (`ip -n <netns пира> [-6] neigh flush to
<источник> dev veth-b`), и пир разрешает адрес у этого шага сканера заново. Команда и её код выхода лежат в
`<шаг>/neigh-flush.json` (`banners_verify::NeighFlush`); верификатор читает их на каждом шаге этих кейсов (нет файла —
NOT RUN, другая команда или код не 0 — INVALID).

**Ответчик TCP.** `capture responder --tcp-answer banners --tcp-ips <пиры IPv4 и IPv6> --tcp-ports <порты>
--heartbeat-iface veth-b --heartbeat-dst <MAC сканера> --heartbeat-secs <wait + 8>` (`banners_verify::tcp_responder_args`):
сокет ядра пира на адрес и порт, где у таблицы `TCP_SCENARIOS` есть сценарий (остальные порты сбрасывает ядро), каждое
соединение идёт по сценарию своего локального адреса и порта (`capture::run_script`). Шаги сценария: запись (один сегмент,
`TCP_NODELAY`, затем 200 мс), ожидание одного сегмента сканера, подглядывание без чтения, сброс (закрытие с непрочитанными
байтами сканера: ядро шлёт RST), удержание (ничего не читается до RST сканера или остановки ответчика; закрытие с
непрочитанным hello сбрасывает, и на 4-кортеже не остаётся сокета для следующего шага). После последнего шага сценарий
ждёт FIN сканера до 1 с, затем шлёт свой FIN и дочитывает до конца. Сценарий выбирается адресом пира: `.2` ответ
сервера, `.3` тот же ответ в 2-3 сегментах (только там, где C от нарезки не зависит, E2), `.4` и `.5` другие формы.
Приложения записей каждого сценария по порядку сброса (B3) проверены продуктовыми парсерами на всём потоке
(`rmasscan_proto::banner_stream`, тест `tcp_scenarios_make_the_declared_banners_and_their_scripts_follow_the_parsers`),
и шаги ожидания сценария совпадают с отправками парсера и hello порта.

**Пульс.** Поток приёма C гоняет таймеры стека только на пришедшем кадре (`src/main.c:777-797`); на тихом линке этого
стенда `pcap_next` не возвращается (поэтому все прошлые живые прогоны C кончались принудительным выходом,
`src/main.c:1489-1496`). Ответчик TCP-кейса шлёт кадр-маркер `WIRELAB-BEAT` от MAC пира к MAC сканера каждые 200 мс
первые `wait + 8` с: hello, RST жизни и сброс таблицы C (`tcpcon_destroy_table`, `src/main.c:1111-1113`) идут вовремя, и C
заканчивает скан с подвалом. Оба сканера кадр отбрасывают; разрыв пульса больше 1 с внутри скана — INVALID. Пульс
прячет таймер, который идёт только при пришедшем кадре, поэтому у кейса `t09_quiet_timers` пульса нет (`TcpCase::quiet`,
в `expect.json` `tcp.heartbeat: false`, ответчик без `--heartbeat-*`) и шага оракула тоже: rmasscan один, и его hello и RST
жизни судятся теми же окнами на линке, где нет ничего, кроме скана; кадр пульса на этом шаге — INVALID.

**`net.ipv4.tcp_max_tw_buckets=0` в netns пира.** Шаги одного кейса идут по одним 4-кортежам (seed 1, порт 40000, тот
же cookie SYN), и сокет пира в TIME_WAIT ответил бы на SYN следующего шага ACK, а не SYN-ACK
(`tcp_timewait_state_process`). Suite читает значение перед каждым TCP-кейсом (`peer-tcp.json`, иначе NOT RUN),
верификатор — INVALID, если оно не 0.

**Что судит верификатор в TCP-кейсе.** Порядок проверок шага решает, кому достаётся аномалия: проверка `cap` даёт FAIL
только пока в прогоне нет INVALID, поэтому сначала идут проверки, чьё свидетельство принадлежит одному сканеру, потом стенд
(без того, что они объясняют), потом остальное.

1. Сканер, своё свидетельство (FAIL у rmasscan, INVALID у оракула): в `t07`/`t08` каждый запрос пира о его адресе получает
   ровно один ответ до следующего запроса, сразу и в форме C (ARP 60 байт к спросившему, нулевое заполнение; NA 86 байт к
   спросившему, без заголовков расширения, hop limit 255, code 0, длина ICMPv6 32, флаги `0x60`, цель — источник, опция
   Target Link-Layer с MAC сканера, верная сумма ICMPv6; RFC 4861 §7.1.2), и пир спрашивает один раз (повторный запрос
   значит, что ответа нет или пир его отбросил: Linux повторяет запрос раз в секунду, пока запись INCOMPLETE); SYN скана
   есть и каждый один раз; каждый кадр MAC сканера — SYN скана, сегмент одного из его соединений или ответ на запрос пира.
2. Стенд (INVALID обоим): каждый SYN получил ровно один ответ, SYN-ACK там, где у таблицы есть сценарий, и сброс там,
   где нет (кроме повторного SYN и SYN без ответа после проваленного сканером разрешения: это проверки пункта 1); поток
   пира каждого соединения — записи его сценария, не меньше того, что пиру задолжали кадры сканера на этом шаге (правило
   «задолженного потока», `Conn::owed`, финальное ревью I1): скрипт начинает с первого ACK сканера, который не сброс;
   ведущие записи задолжены с него; `Recv`/`Peek` ждёт новых данных сканера (байты дальше всех прежних, повтор — не
   новые) после последней записи пира на проводе, и FIN или RST сканера раньше них, как и их отсутствие, кончают скрипт;
   запись задолжена, если RST сканера не пришёл раньше, чем у пира было 200 мс (`SCRIPT_PAUSE_MS`) на неё. Поток короче
   задолженного — стенд на любом шаге, у оракула тоже (пир, замолчавший на шаге C, больше не даёт FAIL записям и
   сегментам rmasscan против C); поток короче сценария, но равный задолженному, объясняют кадры самого сканера (нет
   рукопожатия, нет hello, нет ответа, которого ждёт скрипт, FIN или RST раньше), и это судят его проверки и сравнения с
   C. Все проверки шагов идут до сравнений, поэтому у `before_vs_c` своего условия на потоки нет; разрезанный сценарий
   пришёл больше чем одним сегментом с разными номерами (повтор того же сегмента не второй сегмент); на стороне пира нет
   ничего лишнего, нет шума IPv6; пульс покрыл скан (у тихого контроля пульса нет); источник разрешался только в кейсах
   `t07`/`t08`. Лишний кадр одной стороны, отвечающий на более ранний лишний кадр другой (зеркальный 4-кортеж TCP или
   запрос пира об адресе, с которого пришёл лишний кадр сканера), записан той стороне, что начала: RST пира на сегмент
   сканера без соединения — FAIL сканера, RST стека на FIN пира без соединения — INVALID стенда.
3. Сканер, остальное (нужен стенд без аномалий): нет кадра соединения после его уничтожения (RST сканера, RST пира, ACK
   пира на FIN сканера в LAST_ACK), кроме RST стека на FIN пира после конца соединения (Р8, `src/main.c:1019-1041`: флаги
   `0x04`, seq — ack этого FIN); кадр от уничтоженного TCB и неверные суммы кадров стека у rmasscan — FAIL; hello уходит
   через 1,0-3,5 с после SYN-ACK на портах hello, сервер которых ждёт; с `--banners` и `--connection-timeout` RST жизни
   уходит через `timeout` + 2 ± 2 с после SYN-ACK на каждом удержанном соединении и других RST нет (с `--noreset` тоже;
   RST на FIN без соединения — не RST жизни); без `--banners` ровно один RST без состояния на соединение (seq = ack ответа,
   ack 0, флаги `0x04`, остальное — форма шаблона SYN, `av::is_stateless_rst`, как в окнах протоколов, IPv6 и autodetect:
   окно 1200, опции и TTL SYN, id IPv4 C, заполнение до 60 байт), с `--noreset` ни одного; в `t07`/`t08` соединение после
   разрешения несёт поток сценария.

Документ: баннеры одного соединения идут подряд и после его `open` (M1); приложения баннеров каждого соединения, чей пир
прислал весь сценарий, равны объявленным; у сброшенного порта баннеров нет. Документ rmasscan судится в его шаге, до шага
оракула: C, который не ответил на NS в `t08`, не снимает вердикт rmasscan. Затем, до любого сравнения с C
(`PairPlan::before_vs_c`): принудительный выход C с живыми соединениями (INVALID) и условия видов отличий (таблица ниже,
у UDP-кейсов тоже); невыполненное условие делает сравнения после него INVALID, а не FAIL с `behaviour`, и каталог — INVALID.
Против C: записи статуса и баннеров — мультимножество, поле в поле без времени (TTL IPv6 вне сравнения); по каждому
соединению последовательность кадров сканера (флаги, нагрузка, seq и ack относительно SYN и ответа, по порядку) равна C;
ответы ARP равны C побайтно; сколько раз пир спрашивал у двух сканеров — свойство стенда (INVALID, если число разное и ни
один сканер не провалил свой запрос).

Поля кадров стека вне брифа задачи 15 на проводе с C не сравниваются: окно TCP, TTL и id IPv4, опции TCP (rmasscan с окном
`0x7fff` в каждом кадре прошёл бы). Их держат эталоны кадров (`tcp_frame`), а не окно; это граница вердикта окна, она
переносится в отчёт приёмки (задача 19). RST без состояния `t05_stateless_rst` — не кадр стека: его форма судится целиком
(пункт 3).

Виды отличий окна (`DEVIATIONS`; у каждого — условие провода, которое не даёт ему изменить сравнение):

| Вид | Справка | Условие |
|---|---|---|
| `ipv6-ttl` | E1.9 | TTL записей IPv6 вне сравнения; в `-oB` rmasscan TTL IPv6 равен hop limit SYN-ACK |
| `ipv4-stack-checksum` | E1.10 | ни у одного кадра стека C на проводе нет неверной суммы заголовка IPv4 (пир такой кадр отбросил бы); у rmasscan все суммы верны (его проверка) |
| `memcached-tcp-past-segment` | E1.4 | каждый сегмент memcached пира кончается LF: ни один парсер не стоит в состоянии 2 на конце сегмента |
| `no-frame-from-destroyed-tcb` | E1.5 | сегменты стёртого TCB C (от и к `255.255.255.255:65535`) считаются и не входят в его соединения; такой кадр rmasscan — FAIL |
| `minecraft-unsplit` | E1.13, E2.7 | каждый ответ Minecraft пира пришёл одним сегментом |
| `c-dedup-one-entry-bucket` (только `t06_noreset`) | `main-dedup.c:279` | лишняя запись C убирается, только если на его проводе в это время есть повтор того же SYN-ACK, а между копиями пришёл ответ из той же корзины дедупа; по одной записи на повтор. Любая другая лишняя запись C остаётся INVALID, лишняя запись rmasscan — FAIL |
| `rx-checksum-verify` | R11, E1.15 | у каждого ответа пира (SYN-ACK, RST) и каждого его следующего сегмента верные суммы |
| `udp-raw-past-datagram` | C1.1 | UDP-кейсы 4a, как выше |

NDP: по `rmasscan-core/src/ndp.rs` ответчик NS C срабатывает лишь при подходящем старом `parsed->opcode`
(`src/stack-ndpv6.c:112`); если C на стенде не ответит, `t08` даст INVALID у оракула (задача 19).

Privacy: пробы NBSTAT сканера и ответы ответчика на 137 — кадры NBNS. `privacy-scan` считает их отдельно и не называет
попаданием, только если кадр идёт между MAC и адресами стенда Linux, по UDP 40000 и 137, без VLAN, и его нагрузка с
третьего байта равна встроенному зонду NBSTAT или одному из четырёх ответов сценария (`privacy_scan::stand_nbns`); любой
другой кадр NBNS остаётся попаданием. Строка итога называет их число.

```sh
cargo build --locked --release -p rmasscan-lab -p rmasscan-cli
OUT=$(mktemp -d /tmp/rmasscan-banners.XXXXXX)/banners-out/linux-banners-r1
RMASSCAN_LAB_BIN=$PWD/target/release/rmasscan-lab bash scripts/wire-lab.sh --suite banners \
  --oracle "$HOME/rmasscan-oracle/masscan/bin/masscan" --rmasscan target/release/rmasscan --out "$OUT"
target/release/rmasscan-lab banners-verify --dir "$OUT" --out "$OUT/verdict.json"
```

## TCP-кейс баннеров на Windows VM и macOS `feth` (задача 18)

Один кейс на стенд, таблица и верификатор — `banners_stand.rs` (`StandCase`, `WINDOWS`, `MACOS`): CLI rmasscan с
`--banners` (у `wire_scan` нет стека TCP) против сценариев HTTP, SSH и TLS окна баннеров (`banners_verify::TCP_SCENARIOS`,
пир `198.18.0.2`: запрос HTTP, ответ с `Server` и заголовком, FIN сервера; идентификатор SSH-2.0 и ответный
идентификатор сканера; ClientHello, ServerHello и сертификаты TLS). Записи и нагрузки TLS сверяются не с
эталоном C (кейс-ссылка `t01_tcp4` порта 443 не сканирует), а со сценарием: приложения записей по порядку сброса
и форма первого ClientHello на проводе; источник стендов — один порт 40000, поэтому второго соединения TLS на
них нет (его доказывает окно Linux). Пир отвечает сокетами ядра со скриптами сценариев: `peer listen --banners PORT[=ПОРТ
СЦЕНАРИЯ],..` (`capture::run_script`; запись `listeners.json` несёт `banners`). Пульса нет: на этих стендах идёт
только rmasscan, его таймеры работают на тихом линке (`t09_quiet_timers`). Argv обоих: `198.18.0.2 -p<порты> --banners
--connection-timeout 8 <привязка стенда> -oL output.txt --seed 1 --rate 100 --wait 14 --source-port 40000 --retries 0`
(жизнь и wait — `t01_tcp4`; оба сценария кончаются FIN задолго до них).

| Стенд | Кейс | Порты | Привязка | Что ещё доказывает |
|---|---|---|---|---|
| Windows VM `n2` | `wb01_banners` | 22, 80, 443 | `--adapter-ip 198.18.0.1 --router-mac 02-57-4c-3d-2e-9b`: собственный адрес гостя | README C: «Windows doesn't respond with RST packets» — ни одного кадра стека TCP/IP гостя на соединениях скана (`windows_no_rst` в notes, состояние файрвола в `guest-firewall.json`) |
| macOS `feth` `m1` | `mb01_banners` | 2222 (сценарий 22), 8080 (сценарий 80), 8443 (сценарий 443) | привязка `m03_user_router_mac`, BPF выдан, пользователь | адрес сканера `198.18.0.1` не назначен ни одному интерфейсу (`macos-lab status`, правило 2): иначе ядро сбрасывает соединения баннеров; кадр ядра на соединении скана — INVALID |

Порты macOS: процесс без root на Darwin занимает зарезервированный порт только на INADDR_ANY (`in_pcbbind` с 10.14), а у
стенда нет слушателя от root и нет слушателя на всех адресах (он слушал бы и на uplink). Поэтому HTTP идёт на 8080, SSH
на 2222: таблица hello C шлёт на 8080 тот же запрос, что на 80, и ничего на 22 и 2222 (`banner1_create`,
`src/proto-banner1.c:518-610`; верификатор сверяет это по закреплённому выводу C `tests/golden/tcp-banners/hellos.out`: число строк `hello` равно `streams=` в заголовке, а у порта, чей сценарий ждёт hello, строка есть; отсутствие строки без этого не значило бы «C ничего не шлёт»),
а ни один из двух парсеров на порт не смотрит. Записи сравниваются с записями C с отображением порта. Если контролёр
предпочтёт 80 и 22 со слушателем от root, меняются только порты `MACOS` и способ запуска слушателя.

Эталон — записи C тех же сценариев из окна Linux: шаг C `oracle-list` кейса `t01_tcp4` (`argv.json`, `output.txt`,
`peer.pcap`). Suite копирует его до любого удалённого шага (`--reference КАТАЛОГ_ОКНА_LINUX`, `banners_stand::
copy_reference`) в `<out>/reference/` вместе с `verdict.json` окна и `source.json` (имя каталога, вердикт, sha256 из
`hashes-before-copy.txt` кейса Linux). Окно без `verdict.json`, где `t01_tcp4` не PASS, или файл, чей sha256 не тот,
что записал кейс Linux, — отказ (NOT RUN); вердикт `t01_tcp4` при копировании не берётся из файла на веру: `banners_verify::verify_dir`
пересчитывает его по окну и требует PASS. Верификатор выводит из копии записи C для `198.18.0.2:22` и `:80` и то, что C
послал по этим двум соединениям (сегменты с нагрузкой, каждый номер последовательности один раз).

Вердикт по записям (`windows-verify` и `macos-verify` передают каталог с ключом манифеста `banners_stand` в
`banners_stand::verify_dir`, как каталог `autodetect` в `autodetect-verify`): записи `-oL` rmasscan по двум соединениям
равны записям C как мультимножество, поле в поле без времени (на macOS с отображением порта); баннеры соединения идут
подряд после его `open` (M1) с приложениями сценария; в документе нет ничего другого. Провод: SYN — план продукта на
привязке стенда; каждый кадр MAC сканера объяснён (кадр стека rmasscan побайтно равен кадру `TcpFrameBuilder::from_plan`
с его полями, иначе это стек ОС); сегменты rmasscan с нагрузкой на каждом соединении равны сегментам C (чужой hello или
чужой идентификатор SSH — FAIL, хотя записи совпадают: сервер отвечает и на них); hello через 1,0-3,5 с после SYN-ACK;
ни одного RST rmasscan (кроме RST на FIN без соединения, Р8); ни одного кадра после конца соединения; ответ на who-has
пира в форме C; 42-байтные ARP-ответы MAC сканера ограничены, как в autodetect (`os_arp_reply_problems`): на Windows
каждый отвечает who-has пира перед ним, не больше одного на запрос (ответ гостя), на macOS их нет вовсе (`198.18.0.1` не
назначен ни одному интерфейсу, ядру отвечать нечего, такой ответ — незаполненный ответ rmasscan). Стенд (INVALID, не
FAIL): один SYN-ACK на SYN, поток пира — сценарий, не меньше задолженного кадрами сканера (правило окна баннеров,
`Conn::owed`): rmasscan, не приславший hello, которого ждёт скрипт HTTP, ничего после рукопожатия не задолжал — FAIL с
`behaviour_fail`; сервер SSH говорит первым и должен свой идентификатор с рукопожатия, так что молчащий сервер при
правильно молчащем сканере — INVALID, а не FAIL rmasscan; нет RST и других кадров пира (его multicast и шум IPv6
считаются), нет кадров стека ОС, эталон доказан, ворота и свидетель. Ошибки скриптов пира: `peer listen --banners` пишет
их в stderr и при остановке в свою запись (`listeners.json`: `stopped`, `script_errors` — порт, порт источника, ошибка;
`windows-suite` забирает запись ещё раз после остановки слушателя); ошибка на соединении, которое сканер не сбросил, —
INVALID, после RST сканера — его FAIL по своим проверкам; запись без ключа (сборка лаборатории до финального ревью или
слушатель, убитый до записи) отмечается в `notes.peer_script_errors` и не судится. Порядок проверок — своё
свидетельство сканера, стенд, остальное, как в окне баннеров.

**Windows.** `windows-suite --plan banners` — машинерия плана `autodetect` (ворота, слушатель, захваты `lab0`/`eno1`,
гостевой runner, рабочий каталог `.work`, scrub); `rmasscan.exe` собран, как в разделе «Autodetect suite». Runner
гостя запускается с `-WorkInOutDir` (сканер работает в своём каталоге вывода, `-oL output.txt` ложится туда, `argv.json`
равен таблице) и `-RecordFirewall` (только чтение: профили файрвола и категория сети лабораторного NIC в
`firewall.json`). `--rerun`, `--tx-mode`, `--fixtures` плана нет; `--reference` есть только у него.

```sh
rmasscan/target/release/rmasscan-lab windows-suite --list --plan banners
rmasscan/target/release/rmasscan-lab windows-suite \
  --out "$OUT/windows-banners-r1" --suite windows-banners-r1 --plan banners --commit $COMMIT --repo . \
  --guest-exe 'C:\Users\lab\t4\rmasscan.exe' --reference "$LINUX_BANNERS_OUT" \
  --remote-lab /home/<LAB_ACCOUNT>/winvm/lab/bin/rmasscan-lab --deploy-manifest ./deploy-manifest.json
rmasscan/target/release/rmasscan-lab windows-verify --dir "$OUT/windows-banners-r1" --out "$OUT/windows-banners-r1/verdict.json"
```

**macOS.** `macos-suite --plan banners --out DIR --rmasscan PATH --reference КАТАЛОГ_ОКНА_LINUX [--run-id m1]
[--manifest LAB_MANIFEST]` — шаги CLI-прогонов этого стенда (`autodetect-suite macos`): ворота `macos-lab status` с
выданным BPF, Application Firewall, оставшиеся процессы, тишина пары, слушатели сценариев, захват uplink и интерлок
(код 13), свидетель пира, опубликованный без mDNS хоста, рабочий каталог и хэши. Suite идёт как пользователь, `sudo` не
вызывает; стенд поднимает пользователь (`macos-lab up`, `bpf-access --grant`). Документ пишется в каталог прогона по
полному пути (`scanner-argv.json`, `--out` как `$OUT`), `argv.json` — форма таблицы. Опций wire_scan у плана нет.

```sh
"$BIN" macos-suite --plan banners --out "$OUT/macos-banners-r1" --rmasscan "$RM" --reference "$LINUX_BANNERS_OUT"
"$BIN" macos-verify --dir "$OUT/macos-banners-r1" --out "$OUT/macos-banners-r1/verdict.json"
```

`$OUT` — нейтральный каталог вне репозитория (см. «Autodetect suite», «Пути и учётная запись»). Тег кейса без `_tcp`:
приватность autodetect принимает такой токен за имя DNS-SD.

## Fuzzing the UDP banner parsers (`fuzz udp`)

`rmasscan-lab fuzz udp --seed N (--duration D | --count N) [--port P] [--corpus DIR...] [--pcap FILE...] [--out FILE]` —
фаззер мутаций Р15 на чистом Rust (`fuzz.rs`), без сети и без root. Корпус: ответы сценариев стенда всегда, эталоны C
задач 4–5 (`--corpus rmasscan/tests/golden/udp-banners`: порт и cookie каждого кейса из `manifest.json`), датаграммы ответов
из захватов окна (`--pcap runs/<tag>/<step>/peer.pcap ...`; несколько каталогов или захватов идут после одного флага,
повтор флага — отказ). Вход: семя семейства порта, одна–четыре мутации (биты, граничные
байты и 16-битные слова, обрезка, вставка, удаление и дублирование участка, склейка с другим семенем, хвост), иногда
случайная датаграмма; семена ZeroAccess половину раз мутируются как открытый текст и запечатываются заново с верной
CRC. Длина не больше 1472 байт (больше путь приёма не пропускает: кадры длиннее 1514 отбрасываются до разбора). Cookie
семени в трёх случаях из четырёх, `--rawudp` случайно. На вход: `handle_udp` под `catch_unwind` (паника — падение), время
(больше 100 мс — замер ещё дважды, считается, если и лучший из трёх больше), инварианты теста «никогда не паникует»
(не больше трёх баннеров, приложения UDP, не длиннее 65 536, с `--rawudp` последний баннер — сама датаграмма). Память:
RSS процесса (`/proc/self/status` на Linux, `ps -o rss=` на macOS) после первых 1000 входов, раз в 10 с и в конце, рост
от первого замера к последнему меньше 64 МиБ. В Windows нет ни того, ни другого: там прогон длиннее 1000 входов всегда
`MEMORY NOT MEASURED`, поэтому тесты фаззера на таких прогонах проверяют отсутствие находок, а вердикт — как
`memory_measured` (приёмка 4b, гость). Прогон длиннее 1000 входов, у которого замеров RSS меньше двух, память не
измерил: строка итога пишет `memory not measured (K resident-set samples after N inputs)`, вердикт `MEMORY NOT MEASURED`,
в отчёте `"memory_measured": false`, код выхода 2 (с находкой — всё равно 1, и строка говорит то же; до подэтапа 4b
отсутствие замеров считалось отсутствием роста, ревью 4a, M3). Поток входов — xorshift64* с состоянием splitmix64 от
seed (у каждого seed свой поток; единственный seed, который splitmix64 переводит в 0, получает постоянное ненулевое
состояние; прежнее `seed * K | 1` давало двум seed один поток, ревью 4a, M4), поэтому SHA-256 потоков 4a с новым кодом
не повторяются. Отчёт JSON (`--out`): входы, дошедшие до текста парсера, падения, медленные,
нарушения инвариантов по портам, первые находки (вход в hex), замеры RSS, SHA-256 потока входов (два прогона с одним seed и
`--count` тянут одни входы), `verdict`. Код выхода: 0 без находок, 1 с находкой, 2 при неверном аргументе или без
замера памяти. Короткий режим
(10 с по всем восьми портам) идёт в `cargo test`. Живой прогон подэтапа — не меньше часа на каждый из восьми портов,
параллельно под `nice -n 19` (прогон 4a на `39ba251e`: 50,9 млрд входов, 0 находок, отчёт приёмки, раздел 5):

```sh
for p in 53 123 137 161 500 5683 11211 16464; do
  nice -n 19 target/release/rmasscan-lab fuzz udp --seed 4$p --duration 3700 --port $p \
    --corpus tests/golden/udp-banners --pcap "$WINDOW"/runs/*/*/peer.pcap --out "$FUZZ/fuzz-$p.json" &
done; wait
```

`wait` без аргументов теряет коды выхода фоновых прогонов: вердикт каждого — поле `verdict` (и `clean`) его отчёта JSON
(`--out`), читать отчёты, а не статус оболочки. `--count 0` и `--duration 0` (в любой единице) — отказ с кодом 2, а не
CLEAN без единого входа; длительность больше `u64` секунд — тоже отказ.

## Fuzzing the TCP banner parsers and the stack (`fuzz tcp`)

`rmasscan-lab fuzz tcp --family F --seed N (--duration D | --count N) [--corpus DIR...] [--pcap FILE...] [--out FILE]` —
фаззер Р15 подэтапов 4b и 4c в том же `fuzz.rs`: одно семейство на прогон, без сети и без root. Семейства: `http ftp smtp pop3
imap4 ssh vnc telnet rdp memcached minecraft tls` — парсер через `rmasscan_proto::banner_stream(.., force_app, ..)` (номер
приложения ветки C, `src/proto-banner1.c:187-316`; у `ssh` случайно SSH1 или SSH2; у `tls` режим и три флага захвата задаются метаданными входа).
`x509` передаёт DER и номер сертификата напрямую в `rmasscan_proto::x509_stream`.
Генератор сохраняет настройки семени или выбирает новые независимо от содержания потока. Каждая четвёртая
подача TLS/X.509 в среднем сохраняет исходные байты. Обе нарезки получают одну конфигурацию. Хеш входа и
запись о расхождении включают эти настройки. В статистике `x509_counts` — частоты номеров сертификатов,
`tls_flags` — частоты шестибитных масок (от старшего бита к младшему: cert, cap-hb, cap-tb, heartbleed,
ticketbleed, poodle). `framework` — тот же драйвер без
`force_app` (классификатор, запись HEUR и её повтор, banout), `stack` — `TcpStack` продукта с сессиями баннеров
(`tcp_stack_factory`). Корпус: потоки сервера из `TCP_SCENARIOS` окна и DER четырёх эталонов X.509 (встроены) всегда;
каталоги эталонов `tcp-banners`, `tls-records`, `x509` передаются через `--corpus`. Формат
определяется заголовком каждого входа, в одном каталоге он должен совпадать; поток ограничен 64 КиБ. захваты окна (`--pcap runs/<tag>/<step>/peer.pcap ...`): сторона сервера каждого соединения IPv4 и
IPv6 (источник SYN-ACK), нагрузка по номерам от SYN-ACK + 1 до первой дыры. Семя относится к семейству парсера, которого
выбирает классификатор на всём потоке, иначе к семейству порта (DER-семена несут маркерный порт 444); `framework` и `stack` берут весь корпус.

- Вход семейства парсера и `framework`: семя семейства, мутации `fuzz udp` (семя склейки — того же семейства, одно из
  восьми — любого), иногда участок,
  повторённый до случайной длины в пределах 64 КиБ (только так входы доходят до окна классификатора и предела записи
  Р5), иногда случайный поток; поток не длиннее 65 536 байт. Случайная нарезка на сегменты от 1 до 1460 байт (одна из
  восьми — по байту, иначе до 16, 256 или 1460). Поток идёт в парсер целиком (один сегмент) и нарезанным. Инварианты:
  нет паники, время прогона на целом потоке меньше 100 мс (лучший из трёх; прогон нарезки в бюджет не входит, он
  отдельно в отчёте как `max_split_us`: 64 КиБ по байту это 65 тысяч вызовов парсера, так что бюджет держится на
  релизной сборке `rmasscan-lab`, в debug под нагрузкой нарезка может перейти сто миллисекунд), у каждой записи известное приложение и от 1 до 65 536
  байт, и **итог нарезки равен итогу целиком** (Р13): номер приложения и записи всегда точно, действия разбора (посылки и
  закрытия по порядку) точно у всех парсеров, кроме двух, где 4b сохраняет поведение C по вызовам (справка C, после
  таблицы E2: «Sends are compared only on the unsplit run»): Telnet отвечает на каждый вызов (`src/proto-tcp-telnet.c:248`),
  поэтому у нарезки ответы сгруппированы иначе, но последний ответ на каждую опцию тот же и каждый ответ — тройки `IAC
  WONT/DONT опция` по возрастанию; Minecraft закрывает в конце каждого вызова со счётчиком скобок не выше нуля (E2.7,
  `src/proto-mc.c:59-65`), поэтому если закрывает целый поток, закрывает и нарезка, и ничего не посылается. У
  `framework` правило выбирается по приложению, которое выбрал классификатор.
- Вход `stack`: одно–шесть соединений (IPv4 и IPv6, порт семени или порт из правил классификатора и таблицы hello),
  у каждого свой мутированный поток сервера, случайные ёмкость таблицы, бюджет баннеров и `--connection-timeout`. События
  тянет генератор от seed входа, читая номера с сегментов самого стека (стек детерминирован, так что вход повторяется).
  Половина входов — хаос, как `stack_never_panics` продукта, но снаружи: SYN-ACK, сегменты с флагами C и случайными,
  номера там, куда указал последний ACK стека, рядом и случайные, нагрузка из потока соединения или случайная, тики с
  задержками и скачками. Другая половина — доставка: одно соединение, сервер говорит сразу после SYN-ACK (hello не
  уходит), поток сегментами нарезки, иногда повтор или перекрытие сзади и сегмент из будущего, каждый подтверждает всё,
  что послал сканер; застой получает тик через 2–2,5 с (очередь сканера движется по своему таймеру), не больше 10 раз
  (в пределах 30 с жизни). Если стек подтвердил каждый байт и `framework` на целом потоке нигде не закрывает, записи
  соединения должны равняться записям `framework` на целом потоке (Р13 через стек); если закрывает (`closed`), сравнения
  нет: после своего FIN стек C перестаёт читать (FIN_WAIT2 игнорирует данные, `src/stack-tcp-core.c:2241-2263`), так что
  там от нарезки зависит сам C. Недоставленный вход (`incomplete`) не пропускается: сегмент по порядку в ESTABLISHED C
  подтверждает всегда (`:1917-1949`; EST_SEND отбрасывает данные, `:2071-2076`, а ACK того же кадра обрабатывается
  раньше данных и выводит из него, только если очередь отправки пуста, `:2053-2066`), поэтому три сегмента подряд на
  точке ACK стека, подтверждающие всё посланное сканером, после которых байт так и не взят, это находка `invariant`
  («the stack stopped taking in-order data»); исключения только те, где данные роняет сам C: сканер послал FIN,
  соединение уже снято, целый поток закрывает или у сканера остались свои данные, которых он ещё не послал (голова
  очереди уходит сразу, `:1405-1412`, остальное по сегменту на таймаут, `:1290-1312`; так SSH ставит блоб KEX на каждый
  пакет, задача 19, `stack` seed 413). Последнее видно на повторе событий доставки в новой таблице без срока жизни и
  одном тике после них: сканер шлёт сегмент данных с номером не раньше посланного к последнему застою (застой после
  того, как стек взял байты сервера: hello после них не уходит, и в очередь за застой ничего не встаёт); такие входы
  считаются в `delivered.stalled_on_own_queue`. Стек, который держит очередь и не шлёт её, остаётся находкой.
  Иначе записи стека должны равняться записям `framework` на подтверждённой части потока.
  Контракт стека проверяется на каждом вызове: сегменты только соединениям входа, только флаги C (RST, ACK, FIN-ACK,
  PSH-ACK, FIN-PSH-ACK), не длиннее `tcb->mss` 1400 (`src/stack-tcp-core.c:1031`), окно шаблона; наборы баннеров не
  пустые, записи — соединения входа, TCP, с TTL создавшего его SYN-ACK, от 1 до 65 536 байт; живых соединений не больше
  ёмкости; полная таблица ничего не берёт и не отвечает; `finish(max)` не шлёт кадров, завершает ровно `min(max, живых)` и
  говорит, остались ли живые, а в конце живых нет. Время входа — весь вход, лучший из трёх.

Память, поток входов, `memory not measured` и коды выхода — как у `fuzz udp`; находка вида `split` — нарушение Р13; кривой
ответ самого Telnet на целый поток (не тройка `IAC WONT/DONT опция`) — `invariant`, не `split`.
Отчёт JSON (`--out`): семейство, входы, сколько дали записи и действия, наибольшие поток, нарезка и запись, у `stack`
созданные соединения и итоги доставок, падения, медленные, нарушения инвариантов, несовпадения нарезки, первые
находки целиком (номер входа `index` в потоке семени, от 1; поток в hex и нарезка; у `stack` параметры, потоки
соединений и каждое поданное событие, у упавшего стека тоже, с событием, на котором он упал), замеры RSS,
SHA-256 потока входов, `verdict`. Короткий режим (`fuzz_short_mode_all_tcp_families`, 10 с на все 13 семейств) идёт в
`cargo test`. Живой прогон подэтапа (задача 19) — не меньше часа на каждое семейство, под `nice -n 19`:

```sh
i=0; for f in http ftp smtp pop3 imap4 ssh vnc telnet rdp memcached minecraft framework stack; do
  i=$((i+1)); nice -n 19 target/release/rmasscan-lab fuzz tcp --family $f --seed 4$i --duration 3700 \
    --corpus tests/golden/tcp-banners --pcap "$WINDOW"/runs/*/*/peer.pcap --out "$FUZZ/fuzz-tcp-$f.json" &
done; wait
```

Как и у `fuzz udp`, итог — отчёты `fuzz-tcp-*.json` (их `verdict`), а не статус `wait`.

## Privacy scan before committing evidence

`rmasscan-lab privacy-scan --dir DIR [--forbid TOKEN]...` is a **mandatory step before any evidence directory is copied into
the repository**. It stands outside every verdict, so the verifiers' rules and the committed verdicts do not change. It
parses every `.pcap` and `.pcapng` under DIR and reports any mDNS (UDP 5353), LLMNR (5355) or NBNS (137) frame: a guest
OS announces its own host name on the lab NIC with them, and the pcap rules of `autodetect-verify` allow OS frames.
The names are decoded from DNS wire form (length-prefixed labels, compression pointers, names inside PTR/CNAME/NS/SRV
data, NetBIOS names, and, since the IPv6 stage, names carried by ICMPv6: RA DNSSL and Node Information) and printed masked (first three characters and an ellipsis) with the file and the frame number; a
text search for `_tcp.local` cannot find them. Every other file is searched as text, and every capture as raw bytes,
for the tokens given with `--forbid` (repeatable; the operator passes the real host names and accounts on the command
line, so no real name lives in the repository). A `--forbid` token shorter than 4 bytes is refused with exit 2 and a
message that does not print the token: a token that short matches unrelated bytes, such as pcap timestamps. In a
capture the raw-bytes search covers frame data only: pcap record headers are skipped; for pcapng it covers the
packet-block data plus every non-packet block (section and interface blocks, comments, interface names). A capture
that does not parse is searched whole. A hit prints the file, the line (`bytes` in a capture) and the token's number,
never the token. Exit codes: 0 without a hit, 1 on any hit, 2 on a refused argument. Run it on the pulled directory,
fix the stand or re-run on a hit, and copy only after a clean exit:

```sh
target/release/rmasscan-lab privacy-scan --dir "$OUT" --forbid "$(hostname -s)" --forbid "$USER" --forbid "$LABHOST"
```

## macOS (`feth` stand)

Build as above on the Mac. `macos-lab`, `macos-suite` and the live peer-side tools exist on macOS only (on
other systems `macos-suite` and `macos-lab` answer "macOS-only", rc 2). `macos-verify` is portable and works
on any host on a copied evidence directory.

| Command | What it does | Exit codes |
| --- | --- | --- |
| `macos-lab plan\|up\|status\|bpf-access\|link\|down` | the sealed `feth4201`/`feth4202` stand (the user runs the root ones) | see `macos-feth-lab.md` |
| `macos-suite --out DIR --suite ID --plan functional\|failure\|perf --commit SHA --repo PATH --wire-scan PATH --fixtures DIR [--run-id m1] [--manifest LAB_MANIFEST] [--reps N] [--rates CSV] [--only TAG ...] [--rerun] [--list] [--run-timeout S] [--remove-stale-lock]` | gated live runs, evidence per run in `DIR/runs/<tag>.<nonce>/` | 0 done, 2 NOT RUN, 10 abort, 11 rerun refused, 12 schema, 13 lab frame on the uplink, 130 interrupted |
| `macos-verify --dir DIR [--out FILE]` | offline verdict per run, per pause/resume group and for the directory | 0 PASS, 1 FAIL, 2 INVALID or NOT RUN |
| `oracle-fixtures --out DIR --peer-mac MAC [--src-mac MAC] --remote-lab /abs/path --host minipc` | independent pinned C oracle on minipc; `--src-mac` (default the Windows VM adapter MAC) sets the binding, `02:ac:00:00:00:01` for the Mac | 0 all valid |

Plans: `functional` (part A, same cases as Windows), `failure` (part B: the two `perm_denied` runs need
BPF denied and come first, the other 15 need it granted) and `perf` (part C: 100, 1000, 10000 and 100000
pps, five repetitions each, repetition-major; `--reps` and `--rates` select a subset and the rest of the
plan is then NOT RUN). The exact order of the commands is in `macos-feth-lab.md`.

Verdicts follow the Windows verifier: an incomplete capture is INVALID, a missing result is NOT RUN, a lab
frame on the uplink or a foreign SYN is a FAIL of the whole directory that no rerun discards, and the
evidence (`macos_capture_schema` 1, per run `capture_schema`) must carry the hashes taken before the copy.
`perf_summary` reports `rate_gate` MET (median within 20 percent), OPEN, or NOT RUN (fewer than three
Completed PASS cells); on `feth` this measures the kernel pair, not a physical NIC, and a 100k pps witness
that loses frames makes its cells INVALID rather than relaxing the gate.
