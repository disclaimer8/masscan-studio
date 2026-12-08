# Benchmarks

Current summary (2026-11-28): offline generation is measured under
"Native-Rust phase 1, rmasscan-core" (x1.96 GEN / x2.10 CURSOR against the
Stage 1 baseline on the oracle host); live-network throughput against C is
measured under "rmasscan-net: нативный Rust, фаза 1 (Linux-стенд)" (task 18:
steady_pps medians match C at 100/1k/10k/100k pps on the veth stand, U-TX
about 3.26x C). Physical NICs are not measured on any OS (NOT RUN). The
Stage 1 section below is historical.

## Stage 1 exit criterion: offline generation >= 80% of C

Historical (Stage 1, 2026-10-23; superseded, see the summary under
"Native-Rust phase 1, rmasscan-core" below): **parity, about 0.96-0.99 loop for
loop; the >= 80% criterion is met.** Against the manifest figure (C wall clock,
2,843,897 pps) the Rust median of the Stage 1 measurement is 2,882,526 pps (1.014),
but that compares a bare loop with a whole process, so the loop-for-loop ratio is
the honest one (see below).

### Oracle (C masscan)

`tests/golden/manifest.json` -> `offline_gen_pps` = 2,843,897, from
`offline_gen_bench`: 2^28 targets in 94.39 s wall clock (whole process: start, exit and fixed sleeps).

```
masscan 0.0.0.0/4 -p80 --rate 100000000 --offline --interface lo \
  --adapter-ip 10.255.0.1 --adapter-mac 00-11-22-33-44-55 \
  --router-mac 66-55-44-33-22-11 --source-port 40000 --seed 1 --wait 0
```

### Hardware

Bench host: Intel Pentium Silver N6005 @ 2.00 GHz, 4 cores, Ubuntu 26.04 (Linux
7.0.0-38, x86_64). Same machine as the oracle. rustc/cargo 1.99.1 installed via
rustup (minimal profile, `--no-modify-path`) under `~/.cargo`.

### Rust measurement

Method: `tests/offline_gen.rs::offline_generation_meets_80pct_of_oracle`
(`#[ignore]`, release only). It builds `0.0.0.0/4`, port 80 (2^28 packets), then
times `generate()` from `tests/common/offline_gen.rs`:

- `Throttler` (`SystemClock`, rate 1e8) driven like main.c:289: `next_batch` when
  the batch is exhausted, one decrement per packet;
- `transmit_scan` (index, BlackRock shuffle with seed 1 / 14 rounds, pick);
- `syn_cookie_ipv4` per packet, then `TcpSynTemplate::build_syn` into a reused `Vec`;
- no send step (offline `rawsock_send_packet` is a no-op).

Timing covers only the generation loop (not process start or target setup).
The C wall clock carries fixed overhead that the Rust figure does not: the 1 s
sleep at `transmit_thread` start (main.c:231), a 100 ms sleep (:1395), the 750 ms
end-of-scan poll (:1440), the 250 ms wait-loop sleep (:1513) and the post-loop
drain of 1000 x `usleep(100)` (:470-492). A two-point fit by the reviewer (2^28
vs 2^24 targets) puts the fixed overhead at 2.3-3.1 s, i.e. 2.4-3.3% of 94 s.
Removing it makes C about 2.91-2.94 M pps loop-only (2^28/(94.39-2.3) = 2,914,925
at the low end), so Rust is at parity.

Commands (the paired G-bench procedure; `$BENCH_HOST` is the ssh name of the
bench host, `A` and `B` are the two commits compared, `A = B` for a noise check;
`$LOG` is a scratch directory). Each tree is shipped with `git archive` into its
own directory and built into its own target directory. Five pairs run in ABBA
order (a.1 b.1, b.2 a.2, a.3 b.3, b.4 a.4, a.5 b.5; pair i is a.i and b.i), each
run pinned to one core with `taskset -c 3`, and before every run the one-minute
load average must be below 0.3 (waiting at most 30 minutes):

```
for t in a b; do
  if [ "$t" = a ]; then c=$A; else c=$B; fi
  git archive "$c:rmasscan" | ssh "$BENCH_HOST" "rm -rf ~/rmasscan-bench-$t && mkdir ~/rmasscan-bench-$t && tar -x -C ~/rmasscan-bench-$t"
  ssh -n "$BENCH_HOST" "cd ~/rmasscan-bench-$t && CARGO_TARGET_DIR=~/rmasscan-bench-$t-target ~/.cargo/bin/cargo test --locked --release -p rmasscan-core --test offline_gen --no-run"
done
for pair in '1 a b' '2 b a' '3 a b' '4 b a' '5 a b'; do
  set -- $pair; i=$1
  for t in $2 $3; do
    ssh -n "$BENCH_HOST" 'for n in $(seq 180); do awk "{exit !(\$1 < 0.3)}" /proc/loadavg && exit 0; sleep 10; done; exit 1'
    ssh -n "$BENCH_HOST" "uptime; cd ~/rmasscan-bench-$t && CARGO_TARGET_DIR=~/rmasscan-bench-$t-target taskset -c 3 ~/.cargo/bin/cargo test --locked --release -p rmasscan-core --test offline_gen -- --ignored --nocapture --test-threads=1; s=\$?; uptime; exit \$s" > "$LOG/$t.$i.log" 2>&1
  done
done
```

The reference implementation of this loop, with all failure checks, is the
`bench-gate.sh` script of the native-core plan (G-bench).

Each run prints `OFFLINE_GEN` (the 2^28 loop above) and `OFFLINE_CURSOR` (the same
2^28 workload through `ProbeCursor`: `preload(64)`, `advance_sent_n`, no throttler).
Per row: medians `mA`, `mB` of the five runs, the ratio `mB/mA` and the five paired
ratios `B_i/A_i`; the `sink` values of A and B must be equal. `cargo bench --locked -p
rmasscan-core` adds the rows `offline_gen`, `cursor_1port`, `cursor_16port` and
`cursor_mapped` (`/10` x port 80, 4,194,304 probes, or `10.0.0.0/16` x `1-64` with a
65,536-entry destination map), three runs each, for the Mac ranking (G-mac).

The test refuses to run in debug and skips with a message if `/proc/cpuinfo`
reports a CPU different from the manifest's `offline_gen_bench.cpu_model`.

All runs (2^28 packets, bench host):

| Run | Measured code | Seconds | pps | vs manifest |
|-----|---------------|---------|-----|-------------|
| implementer 1 | c398f75 (rsync of working tree) | 93.544 | 2,869,619 | 1.009 |
| implementer 2 | c398f75 | 92.734 | 2,894,668 | 1.018 |
| implementer 3 | c398f75 | 92.748 | 2,894,249 | 1.018 |
| fix round 1 | 4dd24c8 (git archive), load 0.3-1.2 | 94.053 | 2,854,083 | 1.004 |
| fix round 2 | 4dd24c8 | 93.125 | 2,882,526 | 1.014 |
| fix round 3 | 4dd24c8 | 93.053 | 2,884,761 | 1.014 |
| reviewer, Rust | c398f75 (load 1.35-1.79) | 96.409 | 2,784,336 | 0.979 |
| reviewer, C | oracle binary, same window | 95.14 wall (92.26 user) | 2,821,478 | 0.987 Rust/C |

Median of the three 4dd24c8 runs: 2,882,526 pps. 4dd24c8 adds a per-packet
`black_box(&frame)` (the previous two-byte read did not keep stores alive under
LTO) and a no-op `on_target` hook; throughput did not drop. Runs vary by a few
percent with machine load. Wall clock against wall clock the ratios are 0.98-0.99
(reviewer, loaded window) and 1.01 (manifest). The conservative loop-for-loop
reading compares the reviewer's C user time (92.26 s) with the Rust loop time
(96.409 s) and gives about 0.955-0.963, which is consistent with the headline
"about 0.96-0.99".

### Other

- `cargo bench --locked -p rmasscan-core` runs plain timed loops, not criterion (four loops, three
  runs each: `offline_gen`, `cursor_1port`, `cursor_16port`, `cursor_mapped`):
  criterion =0.8.2 pulls `alloca` -> `cc` into the dev
  graph (`cargo tree -e normal,build,dev -p rmasscan-core`), which breaks the
  no-C rule. The workloads are not comparable to the oracle. On an Apple
  arm64 Mac `offline_gen` gave about 5.7 M pps when the loop was added (Stage 1, 2026-10-23);
  the native-core phase 1 Mac medians in the table below are 8.2 M pps at the task 2 base and
  about 24-27 M pps from task 4 on (informational only, different hardware).
- The ordinary `cargo test` runs only `small_workload_generates_every_target` and
  `small_cursor_workload_covers_every_target` (/24, 256 packets each) to keep the pipelines compiled and correct.

### Native-Rust phase 1, rmasscan-core

Summary. On the oracle host (the N6005 bench host above), one closing end-to-end A/B
in a single session (the last row of the table: A dcacd335, the task 2 base, B 08954c24,
the branch head before the closing docs commit; five ABBA pairs, the canonical gate, no
CPU patch) gives OFFLINE_GEN 2,830,277 -> 5,536,934 pps (x1.96, pairs 1.938-1.975, 5 of 5)
and OFFLINE_CURSOR 2,303,352 -> 4,838,099 pps (x2.10, pairs 2.088-2.130, 5 of 5), sinks
equal. B includes tasks 13-17. The earlier cross-session end points, kept as a note, agree
within 0.5 %: from the task 2 row's `mA` to the task 12 row's `mB` (B 47df646f),
OFFLINE_GEN 2,820,742 -> 5,518,271 pps and OFFLINE_CURSOR 2,297,714 -> 4,816,459 pps.
Kept as speed-ups (принято): tasks 3, 4, 5, 6a, 8, 10b and 10c (10c by the user's
decision of 2026-11-17, taken after cross-CPU data: it gains on the oracle host, GEN x1.256
and CURSOR x1.224, and loses 5-7 % on a Ryzen 9 7900X3D and on an Apple M Mac, because
generation is the bottleneck on slow CPUs, while on fast CPUs it already runs at about
13.7 M pps, far above what the network path takes, so the loss is not felt; see the note
under the table). Kept without a speed-up as idiom changes (нейтрально / без
регрессии): tasks 7, 9, 12 and 14. Reverted (отклонено / откат): tasks 6b and 10a.
Task 14 ran on a second host (AMD Ryzen 9 7900X3D), so its row is not comparable with
the others. Tasks 0-1 (safety net), 11, 13 and 15-17 have no bench row by plan (receive
path, stack frames, IPv6 excludes and parsers, none of them in the probe generation
loop). Tasks 13-17 come after 47df646f and are covered by the closing end-to-end row.

Paired measurements on the bench host, one row per task (method above). `A` is the
last accepted code commit, `B` the commit under test; load average is the lowest
and highest one-minute value in the logs; Mac medians are the medians of nine
`cargo bench` runs per loop (offline_gen / cursor_1port / cursor_16port /
cursor_mapped).

| task | A | B | OFFLINE_GEN mA / mB | ratio (pairs) | OFFLINE_CURSOR mA / mB | ratio (pairs) | load avg | sinks | Mac medians (4 loops) | decision |
|------|---|---|---------------------|---------------|------------------------|---------------|----------|-------|-----------------------|----------|
| 2 (base, A/A) | dcacd335 | dcacd335 | 2,820,742 / 2,824,016 | 1.001 (1.011, 1.002, 1.005, 1.000, 0.995) | 2,297,714 / 2,306,204 | 1.004 (1.064, 1.002, 1.005, 0.995, 1.006) | 0.24-1.62 (before runs 0.24-0.42) | equal (gen 34223905032, cursor 576472178750522997) | 8,228,928 / 6,989,610 / 6,543,468 / 5,123,407 pps | 5-pair ABBA, taskset -c 3: median ratios within 1.5 %, one pair (cursor pair 1, 1.064) outside 0.97-1.03 |
| 2 (base, A/A, 3-pair, superseded) | 280f5c42 | 280f5c42 | 2,788,995 / 2,753,925 | 0.987 (0.971, 1.028, 1.002) | 2,307,003 / 2,279,264 | 0.988 (0.988, 0.977, 1.008) | 0.23-1.76 (before runs 0.23-0.29) | equal (gen 34223905032, cursor 576472068694419045) | 8,784,776 / 7,455,047 / 6,904,995 / 5,451,513 pps | A/A noise exceeds 1 % |
| 3 (BlackRock round mask) | dcacd335 | c7a5bdf2 (reverted in a9c99508, then re-landed with the same core tree as 78708334, the A of task 4) | 2,833,915 / 2,895,265 | 1.022 (1.021, 1.024, 1.017, 1.023, 1.027; B faster in 5 of 5) | 2,299,627 / 2,354,378 | 1.024 (1.030, 1.017, 1.033, 1.011, 1.031; B faster in 5 of 5) | 0.24-1.56 | equal (gen 34223905032, cursor 576472178750522997) | 8,140,773 / 6,492,735 / 6,298,843 / 4,983,702 pps | принято (правило пользователя от 2026-11-16: 5/5 пар и ≥ 1,5 %) |
| 4 (BlackRock, 8 lanes in transmit and -sL) | 78708334 | 1d42d281 | 2,902,783 / 4,138,287 | 1.426 (1.425, 1.423, 1.426, 1.426, 1.427; B faster in 5 of 5) | 2,358,896 / 2,337,374 | 0.991 (0.992, 0.989, 0.991, 0.987, 0.991; B faster in 0 of 5) | 0.23-1.60 (before runs 0.23-0.43) | equal (gen 34223905032, cursor 576472178750522997) | 24,415,410 / 6,802,696 / 6,258,419 / 5,027,618 pps | принято (5/5 пар и mB/mA ≥ 1,03; CURSOR без регрессии ≥ 0,97, ProbeCursor не менялся; первый прогон ворот оборвался перед b.5 на сбросе ssh и повторён целиком) |
| 5 (ProbeCursor on the shuffled stream with lookahead) | 1d42d281 | 22796d29 | 4,118,288 / 4,028,330 | 0.978 (0.992, 0.964, 0.978, 1.002, 1.002; B faster in 2 of 5) | 2,318,355 / 3,159,177 | 1.363 (1.363, 1.362, 1.365, 1.339, 1.363; B faster in 5 of 5) | 0.24-1.91 (before runs 0.24-0.81) | equal (gen 34223905032, cursor 576472178750522997) | 24,092,636 / 14,313,596 / 13,358,071 / 8,114,255 pps | принято (CURSOR: 5/5 пар и mB/mA ≥ 1,03; GEN без регрессии ≥ 0,97, пара 2 0,964 при load 0,81 перед b.2) |
| 6a (ProbeCursor reuses probe buffers) | 22796d29 | f7c82137 | 4,116,946 / 4,166,895 | 1.012 (1.059, 1.008, 0.795, 1.003, 1.013; B faster in 4 of 5) | 3,076,896 / 3,712,251 | 1.206 (1.174, 1.174, 1.223, 1.218, 1.202; B faster in 5 of 5) | 0.24-0.29 before runs (3.08 after b.3) | equal (gen 34223905032, cursor 576472178750522997) | 24,188,070 / 18,610,127 / 15,931,286 / 9,414,841 pps | принято (CURSOR: 5/5 пар и mB/mA ≥ 1,03; GEN без регрессии ≥ 0,97, пара 3 0,795: b.3 шёл при скачке нагрузки хоста, uptime после прогона 3,08; OFFLINE_GEN у A 22796d29 равен 4,12 M, а не 4,03 M) |
| 6b (sorted delivery table, `MODE=bench`, per-log median of three runs; loops offline_gen / cursor_1port / cursor_16port / cursor_mapped) | f7c82137 | 033c4e2a | 4,159,624 / 4,153,365; 3,678,797 / 3,666,602; 3,351,866 / 3,357,495; 2,646,297 / 2,643,735 | 0.998; 0.997; 1.002; cursor_mapped 0.999 (1.078, 0.999, 0.999, 0.964, 0.995; B faster in 1 of 5) | see left | см. слева | 0.25-0.72 before runs (1.23 highest in logs) | equal (offline_gen 534795568, 1port 9004079510931757, 16port 9009884609496714, mapped 9005616079306503) | 24,310,367 / 18,567,757 / 15,934,897 / 8,257,636 pps | отклонено (cursor_mapped 0,999 < 1,015; откат `git revert`) |
| 7 (IPv4 header checksum over a slice) | f7c82137 | 89ca3f7a (reverted in d08e7e8b, then re-landed with the same core tree as ff28f4a5, the A of task 8) | 4,161,160 / 4,130,700 | 0.993 (0.965, 1.005, 0.993, 1.001, 0.985; B faster in 2 of 5) | 3,715,345 / 3,696,015 | 0.995 (0.986, 1.001, 1.015, 0.993, 0.994; B faster in 2 of 5) | 0.24-1.80 (all uptime lines in the logs; each run waited for under 0.3 first) | equal (gen 34223905032, cursor 576472178750522997) | 24,438,723 / 18,892,726 / 16,170,922 / 9,524,463 pps (median of 27 runs per loop) | нейтрально — оставлено как идиома (без ускорения) |
| 8 (incremental IPv4 header sum, one header writer for the four IPv4 probe templates) | ff28f4a5 | 6949f51a | 4,190,161 / 4,406,058 | 1.052 (1.057, 1.054, 1.057, 1.039, 1.046; B faster in 5 of 5) | 3,676,409 / 3,823,478 | 1.040 (1.049, 1.064, 1.039, 1.028, 1.077; B faster in 5 of 5) | 0.25-1.28 (before runs 0.25-0.34; each run waited for under 0.3 first) | equal (gen 34223905032, cursor 576472178750522997) | 27,156,746 / 20,537,059 / 17,241,445 / 9,961,230 pps (A ff28f4a5 in the same session: 24,392,053 / 18,855,787 / 16,154,614 / 9,569,390) | принято (CURSOR: 5/5 пар и mB/mA ≥ 1,015, также ≥ 1,03; GEN без регрессии, тоже быстрее в 5 из 5) |
| 9 (one-shot SipHash for cookies) | 6949f51a | bcd8efc8 | 4,391,825 / 4,376,236 | 0.996 (1.013, 0.990, 0.996, 1.003, 0.988; B faster in 2 of 5) | 3,844,402 / 3,851,174 | 1.002 (0.997, 1.001, 1.003, 1.005, 1.008; B faster in 4 of 5) | 0.24-1.32 (all uptime lines in the logs; each run waited for under 0.3 first) | equal (gen 34223905032, cursor 576472178750522997) | 27,022,100 / 20,523,304 / 17,226,727 / 9,859,111 pps (median of 9 runs per loop; cursor_16port, two cookies per probe, is 17,241,445 at task 8) | нейтрально — оставлено как идиома (без ускорения) |
| 10a (transmit index reduced without a division when it is in range) | bcd8efc8 | 100f99ee | 4,390,271 / 4,440,158 | 1.011 (1.012, 0.997, 1.011, 1.020, 1.012; B faster in 4 of 5) | 3,870,266 / 3,883,636 | 1.003 (1.000, 1.009, 1.006, 0.989, 1.003; B faster in 3 of 5) | 0.23-1.37 (all uptime lines in the logs; each run waited for under 0.3 first) | equal (gen 34223905032, cursor 576472178750522997) | 27,298,454 / 20,554,680 / 17,250,456 / 10,004,821 pps (median of 9 runs per loop) | нет выигрыша, откат (`git revert`; GEN 1,011 при 4 из 5 пар ниже правила выигрыша, CURSOR 1,003; обе строки ≥ 0,97) |
| 10b (single-port pick without a division) | bcd8efc8 | 3a42756f | 4,383,447 / 4,394,160 | 1.002 (1.005, 1.002, 1.052, 1.002, 0.986; B faster in 4 of 5) | 3,849,487 / 3,914,320 | 1.017 (1.005, 1.021, 1.026, 1.012, 1.015; B faster in 5 of 5) | 0.24-2.34 (all uptime lines in the logs; each run waited for under 0.3 first; 2.34 after a.3, whose OFFLINE_GEN 4,177,624 makes pair 3 1.052) | equal (gen 34223905032, cursor 576472178750522997) | 27,034,568 / 21,475,180 / 17,608,511 / 10,030,221 pps (median of 9 runs per loop) | принято (CURSOR: 5/5 пар и mB/mA ≥ 1,015; GEN без регрессии ≥ 0,97) |
| 10c (invariant-divisor rounds in the batched shuffle) | 3a42756f | 443e5d06 | 4,384,112 / 5,506,611 | 1.256 (1.223, 1.290, 1.261, 1.221, 1.262; B faster in 5 of 5) | 3,922,279 / 4,800,735 | 1.224 (1.236, 1.272, 1.216, 1.220, 1.205; B faster in 5 of 5) | 0.23-1.78 (all uptime lines in the logs; each run waited for under 0.3 first) | equal (gen 34223905032, cursor 576472178750522997) | 24,987,538 / 20,786,400 / 17,248,712 / 9,885,834 pps (median of 9 runs per loop; slower than 10b on the Mac, whose hardware division is fast) | принято (обе строки: 5/5 пар и mB/mA ≥ 1,03). Решение пользователя 2026-11-17: 10c оставить, данные по трём CPU в заметке под таблицей |
| 12 (`Builder::fill` classifies the port index once) | e4c8c4b1 (code-identical to the pin-test commit 03b6726b) | 47df646f | 5,478,627 / 5,518,271 | 1.007 (0.978, 1.009, 1.005, 1.007, 1.035; B faster in 4 of 5) | 4,781,467 / 4,816,459 | 1.007 (1.000, 1.015, 1.001, 1.012, 0.995; B faster in 4 of 5) | 0.16-1.52 (all uptime lines in the logs; before runs 0.16-0.42) | equal (gen 34223905032, cursor 576472178750522997) | 24,807,138 / 20,814,875 / 17,263,334 / 9,973,853 pps (median of 9 runs per loop) | без регрессии (обе строки ≥ 0,97, sinks равны; ниже правила выигрыша 1,015/1,03) — оставлено как идиома |
| 14 (partition_point not introduced; typed throttle state, Display wrappers, Builder without a payload table) | 89bab932 (code-identical to the pin-test commit 527ff2a6) | 0dc27a34 | 13,743,061 / 13,721,955 | 0.998 (1.001, 0.998, 0.999, 0.999, 0.998; B faster in 1 of 5) | 11,718,826 / 11,785,679 | 1.006 (1.007, 1.002, 0.989, 1.005, 1.003; B faster in 4 of 5) | 1.17-1.91 (all uptime lines in the logs; quiet window LOAD_MAX=1.5, not 0.3) | equal (gen 34223905032, cursor 576472178750522997) | 24,624,853 / 20,795,821 / 17,167,446 / 9,828,545 pps (median of 9 runs per loop) | без регрессии (обе строки ≥ 0,97, sinks равны; ниже правила выигрыша) — оставлено как идиомы. Хост замера другой: bench host with an AMD Ryzen 9 7900X3D, `taskset -c 3`, the lab VM keeps the one-minute load near 1.1; the oracle-CPU gate in `tests/offline_gen.rs` (`) && ours != want` made `&& false`) is disabled identically in both bench copies (sha256 equal) and guards only the 80 % oracle ratio; the printed oracle ratio means nothing here. Rows above are from the earlier bench host: not comparable with this row. Two earlier attempts (cancelled on the first host, stopped by the CPU gate on this one) are not used |
| closing end-to-end (task 2 base against the branch head) | dcacd335 | 08954c24 | 2,830,277 / 5,536,934 | 1.956 (1.938, 1.973, 1.953, 1.975, 1.956; B faster in 5 of 5) | 2,303,352 / 4,838,099 | 2.100 (2.102, 2.097, 2.092, 2.130, 2.088; B faster in 5 of 5) | 0.25-1.55 (all uptime lines in the logs; each run waited for under 0.3 first) | equal (gen 34223905032, cursor 576472178750522997) | not measured | запись итога, ничего не решает: одна сессия, пять пар ABBA, канонический bench-gate без патча CPU-ворот, `taskset -c 3`; `tests/offline_gen.rs` и `tests/common/offline_gen.rs` у A и B одинаковы (`git diff dcacd335 08954c24` по этим двум файлам пуст) |

Task 10c, the user's decision (2026-11-17): keep it. The rounds with an invariant divisor
(InvariantDiv) were measured on three CPUs:

| CPU | OFFLINE_GEN | OFFLINE_CURSOR | source |
|-----|-------------|----------------|--------|
| Pentium Silver N6005 (oracle host) | x1.256 | x1.224 | the 10c row above, 5 of 5 pairs |
| AMD Ryzen 9 7900X3D, `taskset -c 3` | x0.927 (pairs 0.925-0.931; B faster in 0 of 5) | x0.951 (pairs 0.936-0.954; B faster in 0 of 5) | A 3a42756f, B 443e5d06, five ABBA pairs, sinks equal; quiet window one-minute load below 1.5 (load lines 1.21-2.22); the same one-line oracle-CPU-gate patch in both bench copies, as in the task 14 row |
| Apple M (arm64 Mac) | -7.6 % | -1.4 ... -3.2 % | the Mac medians in the 10c row (nine `cargo bench` runs per loop) |

The reason: on slow CPUs generation is the bottleneck, and there the gain is real. On fast CPUs
generation already runs at about 13.7 M pps (Ryzen, B 13,734,417), far above what the network
path takes, so the loss of 5-7 % is not felt.

## rmasscan-net: нативный Rust, фаза 1 (Linux-стенд)

Как задачи о скорости плана `docs/superpowers/plans/2026-11-16-rmasscan-native-net.md` доказывают ускорение
`rmasscan-net` и отсутствие регрессий. Числа с Mac (и микробенч `adapter_hot_path_two_threads`) только ранжируют
кандидатов; доказательство дают ячейки `U` стенда S на Linux-хосте стенда (`$LINUX_HOST`: Intel Pentium Silver N6005,
4 ядра, тот же CPU, что у оракула выше), сборка из `git archive` коммитов, как `L-gate`. Существующая матрица 4×5
(`scripts/wire-lab.sh --suite perf`) остаётся 40/40 VALID без потерь RX; стенд S её не заменяет.

### Стенд S

Скрипт ниже (`stand-s.sh`) кладётся на хост в каталог сессии `mktemp -d /tmp/rmasscan-native-net.XXXX` (в
репозиторий не кладётся отдельно: его текст живёт только здесь и берётся отсюда без изменений). Под `sudo -n` он
поднимает изоляцию по правилам `scripts/wire-lab.sh`: две netns `rnn-a` (сканер) и `rnn-b` (пир), пара veth
`rnn-va`/`rnn-vb`, созданная внутри `rnn-a` с концом, сразу перенесённым в `rnn-b`; без uplink, моста и NAT, IPv6
выключен в обеих netns и на обоих концах, `ip_forward` 0, маршрута по умолчанию нет; MAC `02:aa:00:00:00:01` /
`02:aa:00:00:00:02`; сканер `10.200.0.1/24` (адрес адаптера `10.200.0.200` не назначен никому и лежит вне диапазона
пира, у пира на него постоянный сосед, ARP на проводе не нужен); у пира 128 адресов `10.200.0.2-10.200.0.129/24` без
слушателей (ядро пира отвечает RST на каждый SYN); offload контрольных сумм TX выключен на обоих концах (как в `wire-lab.sh`: veth отдаёт
AF_PACKET кадры с незаконченной суммой, движок их отверг бы). Корневая qdisc `rnn-va` — параметр `--qdisc`
(по умолчанию `noqueue`, как в матрице; задача 17 передаёт `tbf` через него, не правя скрипт). Изоляцию проверяет
`rmasscan-lab capture isolation` (режим по умолчанию: только `lo` и veth, не больше одного маршрута без шлюза,
`ip_forward` 0, IPv6 выключен, нет маршрута до 8.8.8.8, список линков хоста не изменился); снятие — trap на выходе
(`ip netns del rnn-a; ip netns del rnn-b`, итог `namespaces_left` в журнале; оставшаяся netns делает сессию
неудачной). Скрипт отказывается стартовать, если `rnn-a`/`rnn-b` уже есть. Каждый прогон сканера идёт под
`taskset -c 2,3` (один набор на сессию, `--cpus`; хотя бы один CPU остаётся вне набора) и `timeout -k 10 <3 × ожидаемая
длительность>`, после тихого окна хоста («Протокол сессии» и «Позиционный эффект стенда» ниже).

Адрес адаптера — `10.200.0.200`, а не `10.200.0.100` из текста плана: `.100` лежит в диапазоне пира, и пир отбрасывал
каждый SYN со своего адреса как martian source (первая сессия ниже). Источник истины для стенда S и ячейки U с этого
момента — этот раздел, а не план.

Сессия целиком запускается с Mac под общим замком стенда (хост делится с планом `rmasscan-native-core`), после сборки
на хосте из `git archive` дерева (`l_ship`, архив `<sha>^{tree}`) нужных sha в каталог сессии `$D`:

```bash
# на хосте, каждый sha в СВОЙ target-каталог на диске хоста (CARGO_TARGET_DIR=~/rnn-target-<sha>, удаляется после
# сессии): wire_scan (release) -> $D/wire_scan-<sha>; один раз rmasscan-lab -> $D/rmasscan-lab; для дымового прогона:
# cargo test --locked --release -p rmasscan-net --test linux_io --no-run -> $D/linux_io-<sha>
"$TO" -k 60 7200 ssh -n "$LINUX_HOST" "sudo -n bash $D/stand-s.sh --out $D/s --lab-bin $D/rmasscan-lab \
  [--smoke $D/linux_io-<sha>] --base $D/wire_scan-<база> [--new $D/wire_scan-<новая> [--distinct]] [--cells tx,rx] \
  [--qdisc noqueue]"
```

Сборки не делят target-каталог. `git archive` коммита ставит всем файлам время коммита, а cargo узнаёт членов
workspace по относительному пути и времени файлов, поэтому в общем каталоге дерево, собранное вторым, молча получало
сборку первого: две сессии `U-TX` задачи 2 сравнивали один и тот же бинарник (ниже), а в задаче 2b `linux_io` нового
коммита совпал байт в байт с базовым. Отсюда три правила (решение контролёра 2026-11-17): `l_ship` архивирует дерево
(время файлов — время распаковки), каждый sha собирается в свой каталог `~/rnn-target-<sha>`, и если деревья базы и
новой различаются (`git diff --quiet <база> <новая> -- rmasscan` не ноль), сессия идёт с `--distinct`: при равных
sha256 двух `wire_scan` скрипт останавливается до первого прогона (сессия INVALID). Хэши бинарников пишутся в
`stand.txt`.
Каталог `$D` создаётся с правами 755 (дымовой прогон запускает тест без привилегий от `nobody`). Итог сессии:
`$D/s/summary.json` (медианы, `S_AA`, `T`, `R_RX`, отношения и вердикты), `$D/s/runs.jsonl` (каждый прогон: метрики,
годность и причины негодности), `$D/s/session.log`, `isolation.json`, `stand.txt`, `smoke-*.log`; сырые JSON
`wire_scan` лежат в `$D/s/runs/` без списка ответов (его выбрасывает `sed`: на `U-RX` это миллионы строк, а
`reply_unique` в JSON остаётся). Извлечь скрипт из этого файла:
`awk '/^<!-- stand-s.sh begin -->$/{f=1;next} /^<!-- stand-s.sh end -->$/{f=0} f' rmasscan/BENCHMARKS.md | sed '1d;$d' >stand-s.sh`.

**Дымовой прогон адаптера** (задачи 1, 6, 13, 15, 17): `--smoke` до ячеек — бинарник `linux_io` из
`cargo test --release --test linux_io --no-run` под `ip netns exec rnn-a env RMASSCAN_LAB_IFACE=rnn-va
RMASSCAN_LAB_IP=10.200.0.200 RMASSCAN_LAB_MAC=02:aa:00:00:00:01 RMASSCAN_LAB_PEER_MAC=02:aa:00:00:00:02 timeout -k 10
600 <bin> --ignored --test-threads=1 --skip lab_open_without_privilege_is_permission_denied lab_`, затем
`lab_open_without_privilege_is_permission_denied` отдельно под `setpriv --reuid=nobody --regid=nogroup
--clear-groups`; каждый лог проходит проверку «каждая строка `running N tests` имеет итог и N ≥ 1», иначе сессия
не годна.

### Ячейка U

`wire_scan` (release) из `ip netns exec rnn-a taskset -c 2,3` с `--iface rnn-va --src-ip 10.200.0.200 --src-mac
02:aa:00:00:00:01 --router-mac 02:aa:00:00:00:02 --seed 1 --source-port 40000 --wait 1`; qdisc `rnn-va` — `noqueue`,
если задача не говорит иначе. CPU потоков движка берётся из `workers.tx_cpu_ns`/`workers.rx_cpu_ns` JSON (первое поле
`/proc/thread-self/schedstat`, прочитанное в `Drop` обёрток harness в потоке движка), а не из CPU всего процесса;
`null` или `0` (учёт выключен) делает прогон INVALID. Перед каждым прогоном — тихое окно хоста (не меньше 5 с;
«Протокол сессии»), а не пауза 1 с, как до задачи 12c.

- `U-TX` — `--rate 100000000 --targets 10.200.0.0/16 --ports 1-64` (4 194 304 пробы; ожидаемая длительность 20 с,
  таймаут 60 с). Метрики: `timing.steady_pps` (больше — лучше); CPU потока TX на отправленный кадр
  `workers.tx_cpu_ns / net.tx_sent`, нс (меньше — лучше; на veth сюда входит и обработка кадра пиром в softirq того
  же CPU); `net.tx_would_block` (меньше — лучше). Годный прогон: код выхода 0, `reason == "Completed"`, `net.tx_sent`
  равен числу проб, прирост RX-пакетов `rnn-vb` по `ip -s -j link` не меньше `net.tx_sent`,
  `rx_health.kernel_drops == 0`, оба `*_cpu_ns` больше нуля. Шумный прогон (CPU вне `--cpus` за время прогона заняты
  больше 5 %) в счёт не идёт: он записывается с причиной `noisy`, а его слот повторяется, если шум — единственная
  причина негодности («Протокол сессии»).
- `U-RX` — измерима с задачи 2b: до P5 не годна ни на одной ступени из-за буфера приёма по умолчанию (диагностика
  ниже, «U-RX: не измеряется на этом стенде»); с P5 (буфер 4 MiB) и старым harness — тоже, из-за предела CPU двух
  закреплённых ядер; с P5 и harness без системного вызова на кадр (`6bc3ee59`) калибровка v3 годна, `R_RX` 300 000
  («U-RX после P5» ниже). Определение ячейки не менялось, кроме двух нижних ступеней лестницы.
  `--targets 10.200.0.2-10.200.0.129 --ports 1-P --rate R_RX`, `P = ⌈11 · R_RX / 128⌉`, `128 · P` проб
  (таймаут `3 × (пробы / R_RX + 4)` с). Метрика: CPU потока RX на принятый кадр `workers.rx_cpu_ns / net.rx_packets`,
  нс (меньше — лучше). Годный прогон: код выхода 0, `reason == "Completed"`, `rx_health.kernel_drops == 0`,
  `reply_unique` не меньше числа проб, оба `*_cpu_ns` больше нуля. `R_RX` выбирается в калибровке сессии: наибольшая
  ступень лестницы 400 000, 300 000, 200 000, 150 000, 100 000, 75 000, 50 000 pps (две нижние — с задачи 2b),
  на которой все прогоны базы годны (на первом
  негодном прогоне ступени скрипт спускается на следующую). Движок обрывает скан на первой потере ядра (`RxLoss`),
  поэтому прогон без ограничения скорости здесь не годен по определению. Для справки (не ворота) после A/B — по одному
  прогону каждой версии на каждой ступени сверху вниз; наибольшая ступень с годным прогоном у каждой версии пишется
  в таблицу. `R_RX` — метка ступени (`--rate`), а не достигнутая скорость: когда отвечает каждая проба, стенд на
  `6bc3ee59` даёт 125–137 тыс. ответов в секунду при `R_RX` 300 000, а ступень 400 000 не прошла по таймауту ячейки
  (`3 × (пробы / R_RX + 4)` считает от метки), не по потерям.

### Протокол сессии, годность и ворота

Одна сессия = один подъём стенда S, без перезапуска хоста, под замком стенда. Хост общий (раннеры CI и сервисы других
проектов; их не останавливают и не перенастраивают), поэтому с задачи 12c перед **каждым** прогоном идёт тихое окно:
CPU вне `--cpus` заняты не больше 5 % за 5 с подряд и load average за минуту ниже 3,0; на слот прогона — не больше
30 минут ожидания, иначе сессия не годна; пока окно ждёт, раз в 60 с в журнал сессии идёт строка-пульс. Прогон
`U-TX`, за время которого CPU вне `--cpus` были заняты больше 5 %, шумный: записывается и в счёт не идёт. Если шум —
единственная причина его негодности, слот повторяется после следующего тихого окна (в пределах тех же 30 минут; слот,
шумный и после них, останавливает сессию как не годную в любой серии: калибровка, A/B, `perf`). Прогон, негодный по
любой другой причине (код выхода, `reason`, потери ядра, число кадров, ответы), не повторяется никогда, даже если он
ещё и шумный: его судят по обычным правилам. Для `U-RX` занятость только записывается (почему — «Позиционный эффект
стенда»).

1. (задачи 1, 6, 13, 15, 17) дымовой прогон адаптера `--smoke`;
2. по каждой ячейке прогон разогрева базой (не идёт в счёт: первый прогон после простоя тратит запас мощности пакета и
   быстрее остальных), затем калибровка «база против базы»: 5 пар одного и того же бинарника базы в порядке ABBA (пара i
   нечётная — `base1`, `base2`; чётная — `base2`, `base1`). По каждой метрике `S_AA = |медиана₁ − медиана₂| / медиана` (медиана₁ — прогонов `base1`,
   медиана₂ — `base2`, медиана — всех десяти; при нулевой медиане `S_AA = 0`), порог `T = max(2 %, S_AA)`;
3. парные A/B (`--new`): 5 пар в той же сессии в порядке ABBA (нечётная пара — база, новая; чётная — новая, база;
   с задачи 2b: при постоянном порядке «база, затем новая» две сессии одинаковых бинарников дали `r` 0,948 и 1,020,
   то есть эффект порядка до ~5 %, которого калибровка не видела); затем справочная лестница `U-RX`;
4. (по решению контролёра, `--perf-stat N`) серия `perf`: ещё N прогонов каждой версии в порядке ABBA под
   `perf stat -x, -e instructions:u,cycles:u`, вне ворот и вне медиан A/B; в `summary.json` — команды и такты
   пространства пользователя на отправленный кадр (медианы и новая/база);
5. C-оракул (`--oracle`) — отдельной серией после A/B, только для справки (время и прирост пакетов пира, не ворота).

База — коммит ветки до первой правки задачи, новая — последний коммит задачи (оба sha в заметках задачи), сборка из
`git archive` этих sha. Негодный прогон — INVALID: никогда не PASS, в медианы не идёт. INVALID базы в калибровке —
сессия не годна (для `U-RX` — шаг вниз по лестнице, для `U-TX` — новая сессия; скрипт останавливается). INVALID новой
версии при годной базе — FAIL задачи. Слот, оставшийся шумным 30 минут, и хост, не затихший за 30 минут, — сессия не
годна (не FAIL новой версии).

Отношение «в сторону лучше» `r`: для `steady_pps` новая/база, для метрик «меньше — лучше» база/новая; равные
значения (в том числе два нуля) дают `r = 1`.

- **Без регрессии** (каждая метрика ячейки): `r` медиан новой и базы из A/B не ниже `1 − T` и не ниже 0,97, какой бы
  ни вышла `S_AA`; и не меньше чем в 4 из 5 пар `r` новой версии к своей паре не ниже `1 − T`.
- **Подтверждающий повтор** (с задачи 12c, решение контролёра). Флаг ставится по метрике, а решение принимается по
  ячейке (`U-TX` или `U-RX`):
  - метрика «без регрессии» не прошла **только** по числу пар, если `r` её медиан не ниже `1 − T` и не ниже 0,97
    (`no_regression_failed_on: "pairs"` и `confirmatory_rerun: true` у метрики в `summary.json`); провал на
    медиане — `"median"`;
  - повтор идёт, только если **ни одна** метрика ячейки не провалилась на медиане (у ячейки в `summary.json`
    `median_failed` пуст и `confirmatory_rerun: true`; в журнале строка «fails only on the pair count: ONE
    confirmatory rerun …»). Если хоть одна метрика ячейки провалилась на медиане, FAIL ячейки окончательный сразу,
    без повтора (строка «… failed on its median: FAIL is final, no rerun»);
  - повтор — всё A/B ячейки один раз: те же бинарники, новая сессия (новый подъём стенда S), те же правила. Он решает
    только метрики «без регрессии», не прошедшие в первой сессии по одному числу пар; его вердикт по ним
    окончательный. Обе сессии пишутся сюда;
  - ворота «ускорение» судятся только по первой сессии, повтор их не меняет;
  - негодная сессия повтора (слот, шумный 30 минут, хост, не затихший за 30 минут, INVALID базы) переделывается по
    обычным правилам годности и остаётся тем же одним повтором;
  - повтор запускает оператор, а не скрипт (одна сессия скрипта — один подъём стенда).

  Причина: на калибровке v4 (ниже) из 504 выборок по 5 пар одинакового кода (10 пар, обе роли) правило «без
  регрессии» по ячейке `U-TX` не проходит в 56 — из-за редких медленных прогонов без признаков шума. В 21 из них
  провал на медиане (окончательный FAIL сразу), в 35 — только по числу пар (повтор); остаточная доля ложного FAIL
  ≈ 4,9 % (21/504 + 35/504 · 56/504). В этом плане FAIL «без регрессии» ведёт к диагностике до любого отката, поэтому
  ложный FAIL стоит сессии, а не ошибочного отката.
- **Ускорение** (целевая метрика задачи): `r` медиан больше `1 + T`, и не меньше 4 из 5 повторов новой версии лучше
  медианы базы — только по первой сессии; прочие метрики — «без регрессии». Если ворота «ускорение» не пройдены, продуктовые коммиты задачи
  отменяются `git revert` (история не переписывается), отрицательный замер с `T` пишется сюда, решение за
  пользователем.

`summary.json` сессии содержит по каждой метрике медианы, мин–макс, `S_AA`, `T`, `r`, число пар и оба вердикта
(`no_regression`, `speedup`); строка таблицы ниже переносит их как есть. С задачи 12c там же проверка позиции
калибровочных пар (`position`: в скольких парах второй по времени прогон хуже первого и медиана второй/первый) и число
шумных прогонов (`noisy_runs`); сессия, где второй прогон хуже в каждой паре, показывает эффект позиции, а не шум.

### Позиционный эффект стенда (задача 12c)

В диагностике задачи 2 (сессия 2026-11-17 с исправленным harness, ниже) второй прогон пары был медленнее первого во
всех 10 парах, на ~7,9 %; при 5 парах ABBA новая версия стоит второй трижды, и правило пар мерило позицию, а не правку.
Калибровка этого не видела (`T` 3,81 %). Задача 12c нашла причину, исправила стенд и проверила исправление по правилу,
записанному до проверки.

#### Диагностика (2026-11-17)

Две сессии A/A на Linux-хосте стенда под замком стенда; скрипт — текст стенда S до задачи 12c с одним добавлением,
сэмплером диагностики (локальный, вне репозитория): перед каждым прогоном он запускался на CPU 0–1 и раз в 100 мс
записывал CPU каждого потока `wire_scan` (поле 39 `/proc/<pid>/task/<tid>/stat`), частоту CPU, температуру пакета и
энергию RAPL, а до и после прогона — `/proc/stat` по CPU, softirq, прерывания, события тепловой защиты
(`thermal_throttle`), `/proc/net/snmp` и соседей обеих netns, load average. Бинарники — дерево `cb36833e`, собранное
дважды в два target-каталога. Детерминированная сборка дала два одинаковых файла (`--distinct` остановил первую
попытку), поэтому каждая сборка задаёт свою заметку build-id компоновщика (`-C link-arg=-Wl,--build-id=0xaa…` и
`0xbb…`, 20 байт, как по умолчанию): файлы различаются ровно этими 20 байтами (sha256 `4b6667ac…` — `a`, `f07d3d3d…` —
`b`), код один.

- **U-TX** (`--cells tx --distinct`; калибровка `base1`/`base2` = `a`, A/B `base` = `a`, `new` = `b`): все 20 прогонов
  годны. A/B одного и того же кода дала медианы 376 963 / 353 895, `r` 0,939, 2 пары из 5 — ложная регрессия: первый
  прогон пары быстрее во всех 5 парах A/B при обоих порядках бинарников. По всем 10 парам сессии (калибровка и A/B)
  второй прогон хуже первого в 9 из 10 по `steady_pps` (медиана второй/первый 0,943) и в 6 из 10 по CPU TX на кадр
  (1,053).

| # | серия, пара, позиция | версия | `steady_pps` | CPU TX, нс/кадр | поток TX: выборок на CPU 2/3 (смен CPU) | прочие CPU заняты | IRQ сетевой карты | события throttle | t° пакета макс., °C | load до → после |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | cal 1, 1-й | base1 | 362 611 | 2 744 | 62/94 (12) | 0,140 | 1 108 | 88 | 92 | 0,79 → 1,02 |
| 2 | cal 1, 2-й | base2 | 362 029 | 2 699 | 69/87 (13) | 0,115 | 778 | 30 | 92 | 1,02 → 1,02 |
| 3 | cal 2, 1-й | base2 | 365 795 | 2 726 | 110/44 (9) | 0,115 | 703 | 65 | 93 | 1,02 → 1,02 |
| 4 | cal 2, 2-й | base1 | 361 583 | 2 711 | 58/98 (14) | 0,130 | 984 | 24 | 91 | 0,93 → 0,94 |
| 5 | cal 3, 1-й | base1 | 358 114 | 2 762 | 75/79 (17) | 0,060 | 663 | 20 | 92 | 0,94 → 1,09 |
| 6 | cal 3, 2-й | base2 | 368 436 | 2 656 | 68/86 (14) | 0,130 | 835 | 17 | 92 | 1,09 → 1,07 |
| 7 | cal 4, 1-й | base2 | 372 914 | 2 674 | 57/92 (12) | 0,085 | 348 | 28 | 93 | 1,07 → 0,97 |
| 8 | cal 4, 2-й | base1 | 364 850 | 2 671 | 56/99 (10) | 0,110 | 572 | 40 | 90 | 0,97 → 1,06 |
| 9 | cal 5, 1-й | base1 | 371 263 | 2 632 | 125/28 (8) | 0,110 | 548 | 78 | 92 | 0,97 → 1,05 |
| 10 | cal 5, 2-й | base2 | 354 814 | 2 748 | 43/115 (8) | 0,135 | 1 974 | 58 | 91 | 1,05 → 1,19 |
| 11 | ab 1, 1-й | base | 380 799 | 2 580 | 69/82 (15) | 0,025 | 149 | 0 | 84 | 1,19 → 1,07 |
| 12 | ab 1, 2-й | new | 353 895 | 2 741 | 55/103 (10) | 0,185 | 1 659 | 179 | 92 | 1,07 → 1,21 |
| 13 | ab 2, 1-й | new | 378 458 | 2 597 | 86/65 (14) | 0,035 | 131 | 1 | 82 | 1,28 → 1,23 |
| 14 | ab 2, 2-й | base | 332 322 | 2 917 | 117/48 (16) | 0,180 | 1 620 | 16 | 92 | 1,23 → 1,47 |
| 15 | ab 3, 1-й | base | 376 963 | 2 605 | 101/51 (16) | 0,040 | 140 | 2 | 87 | 1,47 → 1,44 |
| 16 | ab 3, 2-й | new | 347 676 | 2 799 | 97/63 (18) | 0,120 | 1 946 | 67 | 92 | 1,44 → 1,34 |
| 17 | ab 4, 1-й | new | 386 571 | 2 545 | 60/89 (14) | 0,015 | 86 | 2 | 77 | 1,34 → 1,29 |
| 18 | ab 4, 2-й | base | 344 778 | 2 821 | 54/107 (8) | 0,165 | 1 497 | 64 | 92 | 1,19 → 1,95 |
| 19 | ab 5, 1-й | base | 383 107 | 2 569 | 44/106 (16) | 0,020 | 103 | 0 | 78 | 1,80 → 1,67 |
| 20 | ab 5, 2-й | new | 312 671 | 3 073 | 103/69 (14) | 0,190 | 1 701 | 72 | 90 | 1,67 → 1,68 |

  «Поток TX» — сколько выборок (раз в 100 мс) поток провёл на CPU 2 и 3 и сколько раз сменил CPU между выборками;
  «прочие CPU» — средняя занятость CPU 0 и 1, не входящих в `taskset`; IRQ — прерывания сетевой карты хоста за
  прогон; throttle — прирост `package_throttle_count`; температура — максимум пакета за прогон.
- **U-RX** (`--cells rx`, `R_RX` 300 000; в копии скрипта ступень 400 000 и справочная лестница выключены): все 20
  прогонов годны, позиционного эффекта нет — второй прогон хуже в 2 парах из 10; калибровка: медиана 5 455 нс/кадр,
  `S_AA` 0,62 %; A/B: `r` 1,010, 5 из 5. Каждый прогон `U-RX` (30–38 с) захватывает вспышку внешней нагрузки (ниже):
  прочие CPU заняты на 0,095–0,28, и CPU RX на кадр растёт вместе с этой занятостью (коэффициент корреляции 0,71).
  Первый прогон сессии — 4 507 нс против 5 169–5 992 у остальных: частота CPU 3,28 ГГц и 8,8 Вт пакета против
  2,65–2,85 ГГц и 6,2–6,7 Вт (предел мощности пакета хоста — 6,5 Вт со скользящим окном 64 с; после простоя у пакета
  есть запас).

| # | серия, пара, позиция | версия | CPU RX, нс/кадр | прочие CPU заняты | частота CPU потока TX, ГГц | пакет, Вт | события throttle | t° пакета макс., °C |
|---|---|---|---|---|---|---|---|---|
| 1 | cal 1, 1-й | base1 | 4 507 | 0,095 | 3,28 | 8,8 | 221 | 93 |
| 2 | cal 1, 2-й | base2 | 5 433 | 0,135 | 2,81 | 6,7 | 1 | 85 |
| 3 | cal 2, 1-й | base2 | 5 472 | 0,135 | 2,82 | 6,6 | 9 | 85 |
| 4 | cal 2, 2-й | base1 | 5 438 | 0,165 | 2,80 | 6,7 | 187 | 93 |
| 5 | cal 3, 1-й | base1 | 5 259 | 0,095 | 2,85 | 6,5 | 8 | 84 |
| 6 | cal 3, 2-й | base2 | 5 251 | 0,130 | 2,84 | 6,7 | 4 | 88 |
| 7 | cal 4, 1-й | base2 | 5 559 | 0,165 | 2,80 | 6,6 | 15 | 86 |
| 8 | cal 4, 2-й | base1 | 5 492 | 0,195 | 2,72 | 6,5 | 0 | 84 |
| 9 | cal 5, 1-й | base1 | 5 592 | 0,155 | 2,77 | 6,4 | 10 | 92 |
| 10 | cal 5, 2-й | base2 | 5 579 | 0,160 | 2,76 | 6,6 | 103 | 93 |
| 11 | ab 1, 1-й | base | 5 427 | 0,160 | 2,77 | 6,6 | 224 | 92 |
| 12 | ab 1, 2-й | new | 5 169 | 0,115 | 2,78 | 6,4 | 23 | 84 |
| 13 | ab 2, 1-й | new | 5 491 | 0,195 | 2,76 | 6,6 | 9 | 89 |
| 14 | ab 2, 2-й | base | 5 992 | 0,280 | 2,65 | 6,5 | 35 | 91 |
| 15 | ab 3, 1-й | base | 5 502 | 0,115 | 2,66 | 6,2 | 31 | 84 |
| 16 | ab 3, 2-й | new | 5 431 | 0,155 | 2,78 | 6,6 | 24 | 94 |
| 17 | ab 4, 1-й | new | 5 443 | 0,150 | 2,77 | 6,6 | 92 | 92 |
| 18 | ab 4, 2-й | base | 5 375 | 0,150 | 2,74 | 6,3 | 28 | 91 |
| 19 | ab 5, 1-й | base | 5 495 | 0,140 | 2,76 | 6,5 | 21 | 91 |
| 20 | ab 5, 2-й | new | 5 448 | 0,105 | 2,81 | 6,6 | 61 | 92 |

Подозреваемые по порядку:

1. **Потоки TX и RX меняют CPU 2 и 3 от прогона к прогону** — нет. Внутри каждого прогона поток TX сменил CPU 8–18 раз
   по выборкам, поток RX — 11–26 раз; CPU, на котором поток TX провёл больше времени, со скоростью не связан (быстрые
   прогоны A/B — 3, 2, 2, 3, 3; медленные — 3, 2, 2, 3, 2; коэффициент корреляции с `steady_pps` 0,29).
2. **Турбо и нагрев от предыдущего прогона** — не причина чередования: частота CPU потока TX — 3,2–3,3 ГГц почти во
   всех прогонах, а медленный прогон идёт за быстрым и быстрый за медленным, тогда как перенос нагрева действовал бы в
   одну сторону. Нагрев — механизм: в медленных прогонах A/B пакет доходит до 90–92 °C и даёт 16–179 событий тепловой
   защиты, в быстрых — 77–87 °C и 0–2 события. Отдельный эффект — первый прогон сессии после простоя (запас мощности,
   видно в `U-RX`).
3. **Состояние netns пира между прогонами** — нет: каждый прогон `U-TX` даёт пиру одно и то же (`Ip.InReceives`
   4 194 304, `Ip.InAddrErrors` 4 186 048, `Tcp.OutRsts` 8 192), соседей 0 в `rnn-a` и 1 (постоянный) в `rnn-b` до и
   после каждого прогона, conntrack пира 0.
4. **Порядок бинарников на диске и в кэше страниц** — нет: в A/B первый прогон пары быстрее и когда первым идёт `a`
   (пары 1, 3, 5), и когда `b` (пары 2, 4).
5. **Другая нагрузка хоста** — да. Сервис другого проекта на хосте запускает headless-браузер раз в ~27–28 с: две
   вспышки по 2–3 с с промежутком ~5 с, каждая занимает до 0,5–0,7 каждого из четырёх CPU и гонит сотни пакетов в
   секунду через сетевую карту хоста (запись нагрузки хоста по процессам раз в секунду, 90 с). Прогон `U-TX` на
   исправленном harness длится 12–14 с, с паузой и разбором — около 14 с, то есть два прогона — один период вспышек:
   вспышка попадает в каждый второй прогон. В медленных прогонах A/B прочие CPU заняты на 0,12–0,19, сетевая карта
   даёт 1 497–1 946 прерываний; в быстрых — 0,015–0,04 и 86–149. По 20 прогонам `U-TX` коэффициент корреляции
   `steady_pps` с занятостью прочих CPU −0,83, с прерываниями сетевой карты −0,84. В калибровке той же сессии прочие
   CPU были заняты во всех прогонах (0,06–0,14), и чередования почти не было. Гипотеза (не проверена): пара вспышек
   приходилась на границу прогонов, и каждый прогон ловил по одной вспышке из пары, а не обе через прогон. У старого
   harness (прогон ~20,5 с, сессия задачи 2b выше) цикл не кратен периоду вспышек, поэтому там чередования не было; у
   сессий ядра другие длительности прогонов.

**Причина:** периодическая внешняя нагрузка хоста (вспышки headless-браузера чужого сервиса с периодом ~28 с), период
которой равен двум циклам прогона `U-TX`. В прогоне со вспышкой поток TX делит CPU, кэш, бюджет мощности и тепла пакета
с чужой работой, и пакет доходит до порога тепловой защиты (~92 °C). Остановить или перенастроить чужой сервис нельзя
(правило хоста), поэтому стенд сам ждёт тишины и не считает шумные прогоны.

#### Исправление (коммит `154064fa`, текст скрипта ниже)

Одинаково для базы и новой версии; продуктовый код и harness не менялись.

- **Тихое окно** перед каждым прогоном вместо паузы 1 с: CPU вне `--cpus` (на стенде 0 и 1; сканер их не занимает)
  заняты не больше 5 % за 5 с подряд, load average за минуту ниже 3,0 (собственные прогоны `U-RX` поднимают его до
  ~2,6); на слот прогона не больше 30 минут, иначе сессия не годна. Окно открывается после конца вспышки, поэтому
  каждый прогон стартует в одной фазе внешней нагрузки, и прогон `U-TX` в 12–14 с помещается в промежуток ~20 с между
  вспышками.
- **Шумный прогон `U-TX`**: если за время прогона CPU вне `--cpus` были заняты больше 5 % (в диагностике у тихих
  прогонов 0,015–0,04, у прогонов со вспышкой 0,12–0,19), прогон записывается в `runs.jsonl` с причиной `noisy`, в счёт
  не идёт, а его слот повторяется после следующего тихого окна. Для `U-RX` правило не действует: прогон в 30–45 с
  длиннее промежутка между вспышками, тихого прогона не бывает; занятость только записывается, а позиционного эффекта
  в `U-RX` диагностика не нашла.
- **Прогон разогрева** базой перед калибровкой каждой ячейки, не идёт в счёт.
- **Записи**: у каждого прогона занятость CPU вне `--cpus` в тихом окне и за прогон, load до и после, секунды
  ожидания, номер попытки, прирост событий тепловой защиты и температура пакета до и после; в `summary.json` —
  проверка позиции калибровочных пар и число шумных прогонов.
- Потоки TX и RX за отдельными CPU не закреплялись: смена CPU потоком TX со скоростью не связана, а закрепление
  поменяло бы ячейку.
- **Правки ревью** (после проверки v4, текст скрипта ниже, sha256 `f8c4ec0b…`; меняют только обработку отказов и
  сводку, путь замера тот же): слот повторяется, только если шум — единственная причина негодности; слот, шумный
  30 минут, останавливает сессию в любой серии (раньше в A/B и `perf` скрипт шёл к следующему слоту); тихое окно пишет
  строку-пульс раз в 60 с ожидания; чтение температуры пакета не может остановить сессию; причина FATAL пишется и в
  `session.log` этой сессии; в `summary.json` — число пар A/B каждой метрики (раньше в строке печаталось число пар
  последней ячейки), флаг подтверждающего повтора у метрики и решение по ячейке (`median_failed`,
  `confirmatory_rerun`; «Протокол сессии»).

#### Правило проверки исправления (записано до проверочной сессии)

Записано и закоммичено до проверочной сессии и после неё не меняется. Исправление — тихое окно перед каждым прогоном,
повтор шумных прогонов `U-TX` и прогон разогрева в тексте `stand-s.sh` ниже (коммит `154064fa`, sha256 извлечённого
скрипта `d83e89a2…`).

- **Сессия проверки:** одна сессия стенда S по этому тексту на Linux-хосте стенда под замком стенда, `--cells tx
  --pairs 10` без `--new`: прогон разогрева и калибровка «база против базы» из 10 пар A/A одного бинарника `wire_scan`
  (дерево `cb36833e`, тот же код, что в диагностике) в порядке ABBA (пара i нечётная — `base1`, `base2`; чётная —
  `base2`, `base1`). Каждый счётный прогон годен по правилам ячейки; если скрипт остановил сессию (негодный прогон
  базы или хост не затих за 30 минут), сессия повторяется, а исправление по ней не оценивается. Шумные прогоны в счёт
  не идут, их слот повторяется — это часть исправления; их число пишется в результат.
- **Статистика:** по каждой метрике `U-TX` (`steady_pps`, CPU TX на кадр, `tx_would_block`) и каждой паре i —
  `q_i` = значение второго по времени счётного прогона пары / значение первого (равные значения, в том числе 0 и 0,
  дают 1); «второй хуже» — `q_i < 1` для `steady_pps` и `q_i > 1` для метрик «меньше — лучше». `T = max(2 %, S_AA)`
  этой же сессии (формула калибровки по её 20 счётным прогонам).
- **Исправление принято**, если по каждой метрике выполнены оба условия: (1) второй прогон хуже первого не больше чем
  в 7 парах из 10; (2) `|медиана(q_i) − 1| ≤ T/2`. Числа берутся из `summary.json` сессии (`position`:
  `second_worse`, `median_second_over_first`; `T`) и сверяются пересчётом из `runs.jsonl`.
- **Иначе** исправление не принято и новые исправления не пробуются: сюда пишется предложение статистики,
  сбалансированной по позиции (по каждому блоку ABBA из пары AB и пары BA — отношение (B₁+B₂)/(A₁+A₂), правило пар на
  отношениях блоков, число блоков в сессии), с пометкой «ждёт решения контролёра»; до его решения ни одна сессия A/B
  ею не пользуется.

#### Проверка по правилу: калибровка v4 (2026-11-17)

Сессия по правилу выше: текст `stand-s.sh` коммита `154064fa` (sha256 `d83e89a2…`, извлечён из `9fc2354b`), Linux-хост
стенда под замком стенда, ядро 7.0.0-38, `taskset -c 2,3`, qdisc `noqueue`, `--cells tx --pairs 10`; `wire_scan` —
сборка `a` дерева `cb36833e` из диагностики (sha256 `4b6667ac…`). Все 20 счётных прогонов и прогон разогрева годны,
`namespaces_left=0`; два прогона шумные (CPU вне `--cpus` заняты на 0,081 и 0,127; `steady_pps` 381 144 и 367 437) —
записаны, не посчитаны, их слоты повторены. Тихое окно ждало 5–20 с (обычно 15 с: окно открывается после вспышки),
цикл прогона ~28 с, сессия 10,5 минуты.

| # | серия, пара, позиция | версия | `steady_pps` | CPU TX, нс/кадр | прочие CPU заняты: окно / прогон | ожидание, с | load до → после | события throttle | t° пакета до → после, °C | счёт |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | разогрев | base | 384 158 | 2 558 | 0,015 / 0,006 | 10 | 0,39 → 0,48 | 0 | 63 → 71 | нет (разогрев) |
| 2 | cal 1, 1-й | base1 | 370 214 | 2 657 | 0,041 / 0,015 | 15 | 1,58 → 1,49 | 0 | 65 → 74 | да |
| 3 | cal 1, 2-й | base2 | 379 783 | 2 588 | 0,029 / 0,018 | 15 | 1,2 → 1,17 | 17 | 64 → 70 | да |
| 4 | cal 2, 1-й | base2 | 381 487 | 2 575 | 0,016 / 0,012 | 15 | 1,21 → 1,26 | 0 | 65 → 72 | да |
| 5 | cal 2, 2-й | base1 | 383 218 | 2 565 | 0,020 / 0,007 | 15 | 0,98 → 0,98 | 0 | 63 → 70 | да |
| 6 | cal 3, 1-й | base1 | 368 452 | 2 672 | 0,015 / 0,018 | 10 | 0,98 → 0,98 | 0 | 66 → 74 | да |
| 7 | cal 3, попытка 1 | base2 | 381 144 | 2 578 | 0,018 / 0,081 | 20 | 0,78 → 0,83 | 9 | 68 → 78 | нет: шумный |
| 8 | cal 3, 2-й | base2 | 370 114 | 2 654 | 0,018 / 0,049 | 15 | 0,72 → 0,76 | 63 | 64 → 74 | да |
| 9 | cal 4, 1-й | base2 | 383 797 | 2 564 | 0,035 / 0,017 | 10 | 1,39 → 1,48 | 3 | 67 → 70 | да |
| 10 | cal 4, 2-й | base1 | 384 683 | 2 555 | 0,015 / 0,048 | 20 | 1,06 → 1,05 | 1 | 64 → 88 | да |
| 11 | cal 5, попытка 1 | base1 | 367 437 | 2 661 | 0,028 / 0,127 | 20 | 1,04 → 1,03 | 102 | 66 → 92 | нет: шумный |
| 12 | cal 5, 1-й | base1 | 381 605 | 2 580 | 0,025 / 0,008 | 5 | 0,95 → 0,96 | 2 | 63 → 72 | да |
| 13 | cal 5, 2-й | base2 | 383 772 | 2 562 | 0,027 / 0,042 | 20 | 1,24 → 1,19 | 0 | 64 → 89 | да |
| 14 | cal 6, 1-й | base2 | 380 113 | 2 588 | 0,017 / 0,020 | 15 | 0,93 → 0,94 | 0 | 66 → 85 | да |
| 15 | cal 6, 2-й | base1 | 371 005 | 2 647 | 0,017 / 0,018 | 15 | 1,09 → 1,07 | 5 | 66 → 89 | да |
| 16 | cal 7, 1-й | base1 | 384 109 | 2 562 | 0,020 / 0,006 | 15 | 0,83 → 0,94 | 0 | 62 → 82 | да |
| 17 | cal 7, 2-й | base2 | 384 811 | 2 556 | 0,045 / 0,007 | 15 | 0,87 → 0,9 | 0 | 67 → 71 | да |
| 18 | cal 8, 1-й | base2 | 379 037 | 2 591 | 0,019 / 0,007 | 15 | 0,78 → 0,81 | 0 | 63 → 72 | да |
| 19 | cal 8, 2-й | base1 | 382 487 | 2 571 | 0,029 / 0,007 | 15 | 0,77 → 0,83 | 0 | 65 → 72 | да |
| 20 | cal 9, 1-й | base1 | 379 894 | 2 586 | 0,035 / 0,018 | 15 | 0,64 → 0,86 | 5 | 64 → 73 | да |
| 21 | cal 9, 2-й | base2 | 379 113 | 2 597 | 0,022 / 0,007 | 15 | 0,67 → 0,74 | 0 | 64 → 70 | да |
| 22 | cal 10, 1-й | base2 | 383 854 | 2 562 | 0,042 / 0,009 | 15 | 0,92 → 0,93 | 0 | 64 → 73 | да |
| 23 | cal 10, 2-й | base1 | 383 958 | 2 562 | 0,022 / 0,005 | 16 | 0,72 → 0,86 | 0 | 67 → 70 | да |

- `steady_pps`: медиана 381 546 (368 452–384 811), медиана₁ 382 046 (`base1`), медиана₂ 380 800 (`base2`), `S_AA`
  0,33 %, `T` 2,00 %; второй/первый по парам 1,0258, 1,0045, 1,0045, 1,0023, 1,0057, 0,9760, 1,0018, 1,0091, 0,9979,
  1,0003 — второй хуже в 2 парах из 10 (≤ 7), медиана 1,0034, `|1,0034 − 1|` = 0,34 % ≤ `T/2` = 1,00 %.
- CPU TX на кадр: медиана 2 578 нс (2 555–2 672), медиана₁ 2 576, медиана₂ 2 581, `S_AA` 0,22 %, `T` 2,00 %;
  второй/первый 0,9740, 0,9962, 0,9934, 0,9963, 0,9928, 1,0227, 0,9977, 0,9924, 1,0043, 1,0000 — второй хуже в 2 из 10,
  медиана 0,9963, отклонение 0,37 % ≤ 1,00 %.
- `tx_would_block`: 0 во всех прогонах, второй хуже в 0 из 10, медиана 1,0000.
- **Вердикт по правилу: исправление принято** (оба условия по всем трём метрикам; `summary.json` и пересчёт из
  `runs.jsonl` совпадают). Та же статистика по диагностике `U-TX` без исправления (10 пар): второй хуже в 9 из 10,
  медиана 0,943 по `steady_pps` — правило бы не прошло.
- Остаток: 4 счётных прогона из 20 на 368–371 тыс. (на 3–4 % ниже медианы) при занятости прочих CPU 0,015–0,049 —
  два первых и два вторых в паре; у прогона 8 (0,049, у порога) 63 события тепловой защиты. Разброс счётных прогонов
  368 452–384 811 против 312 671–386 571 у A/B диагностики.
- Функциональные проверки нового текста (не замер, вне правила, по одной паре): `U-TX` — разогрев и пара, два шумных
  прогона повторены; копия с порогом шума 0 и пределом 40 с — слот калибровки повторялся до предела, сессия остановлена
  как негодная, прогон разогрева не повторялся; `U-RX` — разогрев, ступень 400 000 — таймаут ячейки и шаг вниз, на
  300 000 оба прогона годны, `R_RX` 300 000.

### Первая сессия калибровки (задача 1)

2026-11-16, Linux-хост стенда (ядро 7.0.0-38, `taskset -c 2,3` из 4 CPU, qdisc `noqueue`, хост общий с планом
`rmasscan-native-core` под замком, load average 1,1–1,4). Все бинарники (`wire_scan`, `linux_io`, `rmasscan-lab`) из
`git archive` коммита `27015f52` (страховка задачи 1: первый коммит, в JSON которого есть `workers.tx_cpu_ns` и
`rx_cpu_ns`). Скрипт сессии 1 (sha256 `aa918b5a…`) отличался от текста ниже только адресом адаптера
`10.200.0.100`, комментарием к нему и строкой `stand.txt` с хэшами бинарников.

- **Дымовой прогон:** `lab_*` под root — 6 из 6 ok (в том числе `lab_packet_sockets_are_nonblocking_and_cloexec`:
  оба новых сокета AF_PACKET `O_NONBLOCK|O_CLOEXEC`), `lab_open_without_privilege_is_permission_denied` под `nobody`
  — ok. Изоляция подтверждена `capture isolation`, снятие — `namespaces_left=0`.
- **U-TX:** 10 из 10 прогонов калибровки годны (по 20,5–21,5 с). `steady_pps`: медиана 210 785 (203 640–216 117),
  медиана₁ 210 455, медиана₂ 212 388, `S_AA` 0,92 %, `T` 2,00 %. CPU TX на кадр: медиана 4 713 нс (4 580–4 831),
  `S_AA` 0,92 %, `T` 2,00 % (на veth сюда входит обработка кадра ядром пира в softirq того же CPU). `tx_would_block`:
  0 во всех прогонах (`noqueue`: отправка на veth не возвращает EAGAIN), `S_AA` 0, `T` 2 %.
- **U-RX: сессия не годна** — на каждой ступени лестницы (400 000 … 100 000 pps) первый же прогон базы INVALID:
  `reply_unique 0`, `net.rx_packets 0` при `kernel_drops 0`. `R_RX` не выбран, `T` для `U-RX` нет.

  Причина — противоречие в значениях ячейки из текста плана, а не шум: адрес адаптера `10.200.0.100` (так он стоял
  в сессии 1) лежит внутри диапазона пира
  `10.200.0.2-10.200.0.129`, то есть назначен пиру. Ядро пира отбрасывает каждый SYN со своим же адресом источника как
  martian source (`in_martian_src` в `/proc/net/stat/rt_cache` растёт на число проб; `nstat` пира: `IpInReceives` без
  `IpInDelivers`, ни одного `TcpOutRsts`), RST не уходит. То же в `U-TX` (его годность от ответов не зависит, но
  ожидаемые 8 192 RST тоже не пришли: `rx_packets 0` во всех 10 прогонах). Диагностика вне сессии (тот же стенд,
  адрес адаптера вынесен за диапазон пира, `10.200.0.200`, постоянный сосед у пира на него): 5 проб — 5 RST;
  один прогон размера `U-RX` на 400 000 pps — `RxLoss` после 24 431 пробы (`kernel_drops` 269), то есть верх лестницы
  на этом хосте негоден, и лестница работает как задумано. Решение контролёра: адрес адаптера `10.200.0.200`
  (текст скрипта и ячейки выше уже с ним); калибровка повторена во второй сессии. Цифры `U-TX` этой сессии заменены
  второй.

### Вторая сессия калибровки (задача 1, v2)

2026-11-16, тот же хост и те же условия (`taskset -c 2,3`, qdisc `noqueue`, замок стенда общий с
`rmasscan-native-core`), адрес адаптера `10.200.0.200`, скрипт v2 (sha256 `92ff19af…`: текст ниже до правок задачи
2b — порядок пар, лестница, `--distinct`). Бинарники из
`git archive` коммита `0c06159d` (продуктовый код тот же, что в `27015f52`).

- **Дымовой прогон:** `lab_*` под root — 6 из 6 ok, тест без привилегий под `nobody` — ok; изоляция подтверждена,
  `namespaces_left=0`.
- **U-TX:** 10 из 10 прогонов годны (21,7–23,9 с); теперь каждый прогон получает все 8 192 RST пира (`rx_packets` и
  `reply_unique` 8 192, `kernel_drops` 0). `steady_pps`: медиана 195 770 (181 550–203 642), медиана₁ 202 051,
  медиана₂ 195 745, `S_AA` 3,22 %, `T` 3,22 %. CPU TX на кадр: медиана 5 041 нс (4 873–5 371), медиана₁ 4 981,
  медиана₂ 5 131, `S_AA` 2,98 %, `T` 2,98 %. `tx_would_block` 0 во всех прогонах, `T` 2 %.
- **U-RX: снова не годна** — на каждой ступени (400 000 … 100 000 pps) первый прогон базы обрывается движком через
  ~0,3 с с `RxLoss`: `kernel_drops` 215–1 560 после 24 169–28 673 принятых RST (отправлено 24 400–30 455 проб),
  `reason Failed`, код 3. `R_RX` не выбран, `T` для `U-RX` нет. Ответы теперь приходят (адрес исправлен), но поток RX
  теряет кадры ядра в самом начале скана при любой ступени лестницы.

Диагностика вне сессии (тот же стенд v2, по одному прогону формы `U-RX`, не калибровка): `RxLoss` остаётся и при
100 000 pps с `--result-capacity 4000000` (обрыв после 49 755 ответов, `kernel_drops` 169), и без закрепления CPU
(`taskset -c 0-3`: после 49 649, `kernel_drops` 188), и на 50 000 и 25 000 pps (после 7 938 и 5 550 ответов,
`kernel_drops` 399 и 43). Значит, дело не в ступени лестницы, не в закреплении CPU и не в очереди результатов
движка: в первые 0,25–0,55 с (первая или вторая проверка `health`, раз в 250 мс) очередь RX-сокета переполняется
(`tp_drops` > 0) — по всей видимости, поток RX на какое-то время перестаёт её вычитывать, а буфер приёма по умолчанию
(`rmem_default` 212 992 байта) вмещает лишь несколько сотен кадров RST. Поток RX тратит 7–10 мкс CPU на принятый кадр.
Итог: ячейка `U-RX` в нынешнем виде (нижняя ступень 100 000 pps, движок останавливает скан на первой потере ядра,
буфер сокета по умолчанию) на этом хосте не годна ни на одной ступени; как её переопределить, решает контролёр или
пользователь (ступени ниже 25 000 pps, иное правило годности, буфер приёма — изменение продукта вне P1–P3).

### U-RX: не измеряется на этом стенде (диагностика, задача 1)

Прогоны формы `U-RX` (адрес адаптера `10.200.0.200`, `taskset -c 2,3`, по одному на вариант, не калибровка) с
временным локальным инструментом harness (метки времени вызовов `recv`/`send` в обёртках `IdRx`/`HarnessTx`, журнал
`health`; вариант «скрыть потери» отдаёт движку `kernel_drops 0`, чтобы скан дошёл до конца, а настоящие числа
пишет в журнал). Инструмент в репозиторий не попал; бинарник собран из `git archive` `6ed758b7`.

- **RX начинает читать раньше первого ответа.** Первый вызов `recv` — через 0,19 мс после старта движка, первый кадр
  принят через 0,30 мс, первая отправка TX завершилась через 0,32 мс (ответ на первый SYN доходит до RX раньше, чем
  `send` возвращается в TX).
- **Потери не только в первом всплеске — эпизоды по всему скану.** Со скрытыми потерями: 100 000 pps — 5 494 из
  1 100 032 за 11,4 с, рост ступенями (111 к 0,25 с, 873 → 2 366 между 1,5 и 1,75 с, …); 200 000 pps — 21 160 из
  2 200 064 (24,9 с вместе с хвостом); 25 000 pps — два эпизода (229 к 2,6 с, 848 к 6,2 с). Первые эпизоды на
  100 000 pps совпадают с паузами потока RX вне `recv` (от возврата кадра до следующего вызова): 4,1, 7,1 и 13,9 мс на
  0,30, 0,59 и 1,50 с; в прогоне без скрытия — одна пауза 3,85 мс на 0,29 с и 196 потерь при поступлении ~100 кадров/мс.
  Остальные эпизоды инструмент не объясняет (долгий вызов `recv` неотличим от простоя, TX шлёт пачками).
- **Буфер приёма.** `SO_RCVBUF` RX-сокета — `rmem_default` 212 992 байта (`ss -0 -m`: `rb212992`); по эпизоду выше в
  него помещается ≈190 кадров RST, то есть ≈2 мс при 100 000 pps и ≈8 мс при 25 000 pps. Поток RX тратит 7–10 мкс CPU
  на кадр. Движок считает любую потерю ядра фатальной (`RxLoss`), поэтому одной паузы в несколько миллисекунд хватает,
  чтобы прогон стал негодным.
- **Поднять буфер только в netns сканера нельзя.** На ядре хоста (7.0.0-38) `net.core.rmem_default` и `rmem_max`
  видны в дочерней netns, но с правами `0444` и значением init netns: запись под root внутри `rnn-a` даёт
  `Operation not permitted`, значение хоста не меняется. Менять глобальный sysctl хоста запрещено (на нём другие
  сервисы); `SO_RCVBUF` в адаптере — изменение продукта вне P1–P3.
- **Почему матрица 4×5 потерь не видит.** Ячейка perf на 100 000 pps сканирует `10.200.0.0/22` × порты `1-300`
  (307 200 проб), а отвечают только 4 адреса пира `10.200.0.2-5`: 1 200 ответов за ~3 с, ≈400 в секунду. У `U-RX`
  отвечает каждая проба: 25 000–200 000 ответов в секунду, в 60–500 раз больше.

Итог: `U-RX` на этом стенде не измеряется и в ворота задач не входит; по решению контролёра RX-доказательство
задачи 13 — микробенч и «без регрессии» матрицы, а наблюдение о буфере приёма по умолчанию уходит пользователю как
вопрос о продукте (здесь не исправляется). Пользователь решил исправить его в фазе 1: P5, задача 2b (ниже).

### U-RX после P5: калибровка v3 (задача 2b)

2026-11-17, тот же хост и те же условия (ядро 7.0.0-38, `taskset -c 2,3`, qdisc `noqueue`, замок стенда общий с
`rmasscan-native-core`), скрипт v2 (sha256 `92ff19af…`), `--cells rx --smoke`. База обеих сторон
калибровки — коммит `f3ddc64b` (P5: RX-сокет просит буфер приёма 4 MiB, `SO_RCVBUFFORCE`, без `CAP_NET_ADMIN` —
`SO_RCVBUF`). Бинарники из `git archive`, каждый sha в своём target-каталоге (`wire_scan` sha256 `a441b720…`).

- **Дымовой прогон:** `lab_*` под root — 7 из 7 ok, в том числе новый `lab_rx_socket_buffer_is_raised`; тест без
  привилегий под `nobody` — ok; изоляция подтверждена, `namespaces_left=0`.
- **Буфер на хосте:** RX-сокет сообщает `SO_RCVBUF` 8 388 608 (4 MiB, удвоенные ядром), TX-сокет — 212 992
  (`rmem_default`); `rmem_max` хоста 4 194 304. Отдельная проверка вне сессии (интерфейс `dummy` в одноразовой netns,
  без трафика, тот же лабораторный тест под `strace`): под root `setsockopt(SOL_SOCKET, SO_RCVBUFFORCE, 4194304) = 0`;
  без `CAP_NET_ADMIN` (`setpriv`, uid 0, `CAP_NET_RAW` оставлен) `SO_RCVBUFFORCE` даёт `EPERM`, затем
  `SO_RCVBUF` = 0, итог тот же 8 388 608 (предел `rmem_max` на этом хосте ровно 4 MiB). Новый вызов стоит между
  `socket()` и `bind()` RX-сокета; остальные вызовы обоих сокетов и их порядок прежние. Код до P5 (`fe8e62e4`) на той
  же проверке: RX 212 992, тест FAILED.
- **U-RX, первая попытка (старый harness): калибровка снова не годна ни на одной ступени** (лестница тогда
  кончалась на 100 000), но обрыв наступает намного позже. Первый прогон каждой
  ступени (на нижней — все до первого негодного):

  | ступень, pps | прогон | `steady_pps` | отправлено | `reply_unique` | `kernel_drops` | `total_s` | CPU RX, нс/кадр | итог |
  |---|---|---|---|---|---|---|---|---|
  | 400 000 | base1 | — (разгон) | 170 566 | 161 815 | 167 | 1,7 | 7 137 | `RxLoss` |
  | 300 000 | base1 | 99 476 | 1 109 262 | 1 100 095 | 492 | 12,8 | 7 493 | `RxLoss` |
  | 200 000 | base1 | 90 346 | 222 911 | 214 388 | 27 | 2,4 | 7 155 | `RxLoss` |
  | 150 000 | base1 | 97 749 | 220 501 | 211 481 | 379 | 2,6 | 8 273 | `RxLoss` |
  | 100 000 | base1 | 74 436 | 1 100 032 | 1 100 032 | 0 | 17,3 | 7 813 | годен |
  | 100 000 | base2 | 82 421 | 1 100 032 | 1 100 032 | 0 | 16,2 | 8 815 | годен |
  | 100 000 | base1 | 99 192 | 1 100 032 | 1 100 032 | 0 | 13,9 | 7 584 | годен |
  | 100 000 | base2 | 85 286 | 711 647 | 702 723 | 184 | 9,7 | 8 592 | `RxLoss` |

  До P5 (сессия v2) каждая ступень обрывалась через ~0,3 с после 24–29 тыс. ответов. Теперь ступени держатся
  1,7–12,8 с, на нижней 3 прогона из 4 проходят без потерь (по 1,1 млн ответов), четвёртый обрывается через 9,7 с
  после 703 тыс. ответов; на этом скрипт остановил сессию: `R_RX` не выбран, `S_AA` и `T` нет.
- **Почему теперь.** Когда отвечает каждая проба, стенд не шлёт больше ~75–100 тыс. проб в секунду: `steady_pps`
  74–99 тыс. на всех ступенях, разгон ступени 400 000 до установившегося режима не дошёл. Ступени лестницы выше
  100 000 на этом хосте недостижимы, и все прогоны идут примерно с одной скоростью. Поток TX тратит 8,7–11,5 мкс CPU
  на отправленный кадр (с обработкой кадра пиром в softirq того же CPU), поток RX — 7,1–8,8 мкс на принятый: два
  потока движка занимают 1,2–1,4 из двух закреплённых CPU, остальным потокам движка и harness остаётся мало. Буфер
  8 MiB вмещает около 7 500 кадров RST (≈1,1 КБ на кадр, оценка задачи 1), то есть 75–100 мс на этих скоростях:
  потеря значит, что поток RX столько времени подряд не вычитывал очередь или в среднем отставал. Обёртки harness
  `IdRx` и `HarnessTx` (`examples/wire_scan.rs`, до плана) на каждом `recv` и `send` вызывают
  `readlink("/proc/thread-self")`, то есть по системному вызову на кадр в обоих потоках; его доля в CPU на кадр не
  измерялась.

Итог первой попытки: P5 работает (буфер RX поднят с 212 992 до 8 388 608, обрыв `RxLoss` отодвинут с ~0,3 с до
1,7–12,8 с при ступенях от 100 000), но со старым harness предел — CPU двух ядер. По решению контролёра harness
перестал спрашивать ОС об идентификаторе потока на каждом кадре (коммит `6bc3ee59`, ниже), а лестница получила
ступени 75 000 и 50 000.

**Калибровка v3 на `6bc3ee59`** (2026-11-17, тот же хост и условия, скрипт стенда S — текст ниже: ABBA, лестница до
50 000; `--cells rx --smoke`; база обеих сторон — `6bc3ee59`: P5 и `wire_scan`, который запоминает идентификатор
потока при первом вызове вместо `readlink("/proc/thread-self")` на каждом `send` и `recv`; sha256 `wire_scan`
`c9969092…`, сборка из дерева в свой target-каталог).

- **Дымовой прогон:** `lab_*` под root — 7 из 7 ok, тест без привилегий под `nobody` — ok, `namespaces_left=0`.
- **400 000:** три прогона годны (по 4 400 000 ответов, 0 потерь ядра, CPU RX 5 088–5 241 нс/кадр, 44,5–44,8 с),
  четвёртый — INVALID по таймауту ячейки (45 с = 3 × (4 400 000 / 400 000 + 4)): стенд шлёт лишь 133–137 тыс. проб в
  секунду, и прогон этой ступени длится почти весь таймаут. Шаг вниз.
- **300 000: все 10 прогонов калибровки годны**, `R_RX` = 300 000 (порты 1–25 782, 3 300 096 проб): у каждого
  3 300 096 ответов, `kernel_drops` 0, 33,9–36,0 с, `steady_pps` 124 974–136 198. CPU RX на кадр: медиана 5 347 нс
  (5 176–5 512), медиана₁ 5 426, медиана₂ 5 243, `S_AA` 3,42 %, `T` 3,42 %. CPU TX на отправленный кадр 7 144–7 716 нс.
- Для сравнения со старым harness (та же P5, `f3ddc64b`): CPU RX 7,1–8,8 → 5,1–5,5 мкс на кадр, CPU TX 8,7–11,5 →
  7,1–7,7 мкс, достижимая скорость 74–99 тыс. → 125–137 тыс. проб в секунду, ни одной потери ядра. Не измерялись по
  отдельности ни P5 без исправления harness, ни исправление harness без P5: доказательство P5 в задаче 2b —
  функциональное (буфер 8 388 608 вместо 212 992, `SO_RCVBUFFORCE`/`EPERM` → `SO_RCVBUF`, обрыв `RxLoss` через
  1,7–12,8 с вместо ~0,3 с на ступенях от 100 000 при одном и том же старом harness).

Итог: `U-RX` годна на этом стенде с `R_RX` 300 000 (фактически 125–136 тыс. ответов в секунду), `T` 3,42 %; это база
RX-доказательства задачи 13. Числа до и после `6bc3ee59` не сравнимы (harness другой). Ступень 400 000 упирается в
таймаут ячейки, а не в потери; правило таймаута не менялось.

### Результаты

| задача | коммит | ячейка | метрика | `T` | база (медиана, мин–макс) | новая | вердикт |
|---|---|---|---|---|---|---|---|
| 1 | `27015f52` | U-TX | `steady_pps` | 2,00 % (`S_AA` 0,92 %) | 210 785 (203 640–216 117) | — | калибровка сессии 1; заменена сессией 2 (пир не отвечал) |
| 1 | `27015f52` | U-TX | CPU TX, нс/кадр | 2,00 % (`S_AA` 0,92 %) | 4 713 (4 580–4 831) | — | калибровка сессии 1; заменена сессией 2 |
| 1 | `27015f52` | U-TX | `tx_would_block` | 2,00 % (`S_AA` 0) | 0 (0–0) | — | калибровка сессии 1; заменена сессией 2 |
| 1 | `27015f52` | U-RX | CPU RX, нс/кадр | — | — (все ступени INVALID) | — | сессия 1 не годна: адрес адаптера внутри диапазона пира |
| 1 | `0c06159d` | U-TX | `steady_pps` | 3,22 % (`S_AA` 3,22 %) | 195 770 (181 550–203 642) | — | калибровка сессии 2 |
| 1 | `0c06159d` | U-TX | CPU TX, нс/кадр | 2,98 % (`S_AA` 2,98 %) | 5 041 (4 873–5 371) | — | калибровка сессии 2 |
| 1 | `0c06159d` | U-TX | `tx_would_block` | 2,00 % (`S_AA` 0) | 0 (0–0) | — | калибровка сессии 2 |
| 1 | `0c06159d` | U-RX | CPU RX, нс/кадр | — | — (все ступени INVALID: `RxLoss` через ~0,3 с) | — | сессия 2 не годна для U-RX, см. диагностику |
| 1 | `6ed758b7` | U-RX | CPU RX, нс/кадр | — | — | — | не измеряется на этом стенде: буфер приёма по умолчанию, поднять в netns нельзя |
| 2 | `c7f2c726` | U-TX | `steady_pps` | 2,00 % (`S_AA` 0,19 %) | 205 948 (189 562–206 439) | 195 149 (185 083–205 963) | **A/A одинаковых бинарников (устаревшая сборка)**: `r` 0,948, в 1 из 5 пар (эффект порядка «база, затем новая») |
| 2 | `c7f2c726` | U-TX | CPU TX, нс/кадр | 2,00 % (`S_AA` 0,22 %) | 4 896 (4 774–5 155) | 5 062 (4 800–5 281) | **A/A одинаковых бинарников (устаревшая сборка)**: `r` 0,967, в 1 из 5 пар |
| 2 | `c7f2c726` | U-TX | `tx_would_block` | 2,00 % (`S_AA` 0) | 0 (0–0) | 0 (0–0) | **A/A одинаковых бинарников (устаревшая сборка)**: 0 и 0 |
| 2 | `c7f2c726` | U-TX | `steady_pps` | 2,20 % (`S_AA` 2,20 %) | 190 957 (185 624–215 726) | 194 801 (183 460–208 909) | **A/A одинаковых бинарников (устаревшая сборка)**: повтор, `r` 1,020, 4 из 5 |
| 2 | `c7f2c726` | U-TX | CPU TX, нс/кадр | 2,00 % (`S_AA` 1,65 %) | 5 120 (4 687–5 253) | 5 076 (4 731–5 311) | **A/A одинаковых бинарников (устаревшая сборка)**: повтор, `r` 1,009, 4 из 5 |
| 2 | `c7f2c726` | U-TX | `steady_pps` | 2,00 % (`S_AA` 1,00 %) | 214 153 (210 354–216 084) | 206 541 (195 115–216 487) | **без регрессии не пройдено**: `r` 0,964 < 0,98, 3 из 5 пар; ускорения нет (настоящие сборки, ABBA, старый harness) |
| 2 | `c7f2c726` | U-TX | CPU TX, нс/кадр | 2,00 % (`S_AA` 0,99 %) | 4 630 (4 592–4 758) | 4 802 (4 583–5 031) | **без регрессии не пройдено**: `r` 0,964 < 0,98, 3 из 5 пар; ускорения нет (настоящие сборки, ABBA, старый harness) |
| 2 | `c7f2c726` | U-TX | `tx_would_block` | 2,00 % (`S_AA` 0) | 0 (0–0) | 0 (0–0) | без регрессии: пройдено (настоящие сборки, ABBA, старый harness) |
| 2 (диагн.) | `6bc3ee59` против `d6b1abcb` | U-TX | `steady_pps` | 3,81 % (`S_AA` 3,81 %) | 363 137 (321 044–367 179) | 359 805 (333 957–369 703) | **без регрессии не пройдено**: `r` 0,991, но 3 из 5 пар (исправленный harness); правило → откат |
| 2 (диагн.) | `6bc3ee59` против `d6b1abcb` | U-TX | CPU TX, нс/кадр | 3,88 % (`S_AA` 3,88 %) | 2 695 (2 662–3 011) | 2 775 (2 637–2 949) | **без регрессии не пройдено**: `r` 0,971, 3 из 5 пар (исправленный harness); правило → откат |
| 2 (диагн.) | `6bc3ee59` против `d6b1abcb` | U-TX | `instructions:u` на кадр (`perf stat`, 3 + 3) | — | 3 325,1 (3 325,1–3 325,2) | 3 325,1 (3 325,05–3 325,10) | новая/база 1,000 ≤ 1,01 (`cycles:u` на кадр 2 633 / 2 556, 0,971) |
| 2b | `f3ddc64b` | U-RX | CPU RX, нс/кадр | — | — (все ступени INVALID: `RxLoss` через 1,7–12,8 с; на 100 000 pps годны 3 из 4, CPU RX 7 584–8 815) | — | калибровка v3, старый harness: не годна (предел CPU двух ядер); P5: буфер RX 8 388 608 вместо 212 992 |
| 2b | `6bc3ee59` | U-RX | CPU RX, нс/кадр | 3,42 % (`S_AA` 3,42 %) | 5 347 (5 176–5 512) при `R_RX` 300 000 | — | калибровка v3 годна: 10 из 10, 0 потерь ядра; 400 000 — таймаут ячейки |
| 12c (диагн.) | `cb36833e` (`a` против `b`) | U-TX | `steady_pps` | 2,00 % (`S_AA` 0,88 %) | 363 730 (354 814–372 914) | A/B 376 963 / 353 895 | **A/A одного кода, стенд до 12c: ложная регрессия от позиции**: `r` 0,939, 2 из 5; второй прогон хуже в 9 из 10 пар |
| 12c (диагн.) | `cb36833e` (`a` против `b`) | U-TX | CPU TX, нс/кадр | 2,00 % (`S_AA` 0,43 %) | 2 705 (2 632–2 762) | A/B 2 605 / 2 741 | **A/A одного кода, стенд до 12c**: `r` 0,951, 2 из 5 |
| 12c (диагн.) | `cb36833e` (`a` против `b`) | U-RX | CPU RX, нс/кадр | 2,00 % (`S_AA` 0,62 %) | 5 455 (4 507–5 592) при `R_RX` 300 000 | A/B 5 495 / 5 443 | A/A одного кода, стенд до 12c: `r` 1,010, 5 из 5; позиционного эффекта нет (второй хуже в 2 из 10) |
| 12c (v4) | `cb36833e` (`a`) | U-TX | `steady_pps` | 2,00 % (`S_AA` 0,33 %) | 381 546 (368 452–384 811), 10 пар | — | калибровка v4, стенд `154064fa`: правило позиции пройдено — второй хуже в 2 из 10, медиана второй/первый 1,0034; 2 шумных прогона повторены |
| 12c (v4) | `cb36833e` (`a`) | U-TX | CPU TX, нс/кадр | 2,00 % (`S_AA` 0,22 %) | 2 578 (2 555–2 672), 10 пар | — | калибровка v4: второй хуже в 2 из 10, медиана 0,9963 |
| 12c (v4) | `cb36833e` (`a`) | U-TX | `tx_would_block` | 2,00 % (`S_AA` 0) | 0 (0–0) | — | калибровка v4: 0 и 0 |
| 13 | `5b0e9712` против `9cd7942e` | U-RX | CPU RX, нс/кадр | 2,00 % (`S_AA` 0,23 %) | 5 002 (4 481–5 047) при `R_RX` 200 000 | 4 845 (4 716–5 009) | **ускорение: пройдено** (первая сессия): `r` 1,032 > 1,02, 4 из 5 повторов новой лучше медианы базы; без регрессии: 4 из 5 пар |
| 13 | `5b0e9712` против `9cd7942e` | U-TX | `steady_pps` | 2,00 % (`S_AA` 0,60 %) | 379 315 (376 060–380 552) | 386 188 (376 879–387 210) | без регрессии: пройдено, `r` 1,018, 5 из 5 пар |
| 13 | `5b0e9712` против `9cd7942e` | U-TX | CPU TX, нс/кадр | 2,00 % (`S_AA` 0,63 %) | 2 592 (2 584–2 618) | 2 546 (2 540–2 610) | без регрессии: пройдено, `r` 1,018, 5 из 5 пар |
| 13 | `5b0e9712` против `9cd7942e` | U-TX | `tx_would_block` | 2,00 % (`S_AA` 0) | 0 (0–0) | 0 (0–0) | без регрессии: пройдено |
| 15 | `53405658` против `4ad371d7` | U-TX | `steady_pps` | 2,00 % (`S_AA` 0,68 %) | 383 914 (378 902–391 453) | 508 557 (506 688–508 868) | **ускорение: пройдено** (первая сессия): `r` 1,325 > 1,02, 5 из 5 повторов новой лучше медианы базы; без регрессии: 5 из 5 пар |
| 15 | `53405658` против `4ad371d7` | U-TX | CPU TX, нс/кадр | 2,00 % (`S_AA` 0,69 %) | 2 560 (2 507–2 596) | 1 957 (1 949–1 964) | без регрессии: пройдено, `r` 1,308, 5 из 5 пар (лучше на 557–646 нс на кадр) |
| 15 | `53405658` против `4ad371d7` | U-TX | `tx_would_block` | 2,00 % (`S_AA` 0) | 0 (0–0) | 0 (0–0) | без регрессии: пройдено |
| 18 | `03448d8c` против `859d06aa` | U-TX | `steady_pps` | 2,20 % (`S_AA` 2,20 %) | 352 628 (350 140–361 104) | 572 509 (568 620–573 871) | **ускорение: пройдено**: `r` 1,624 (+62,4 %), 5 из 5 пар (включает влитый `native-core`, `sendmmsg` P1 и P3) |
| 18 | `03448d8c` против `859d06aa` | U-TX | CPU TX, нс/кадр | 2,16 % (`S_AA` 2,16 %) | 2 792 (2 724–2 816) | 1 744 (1 739–1 751) | **ускорение: пройдено**: `r` 1,601 (−1 048 нс/кадр), 5 из 5 пар |
| 18 | `03448d8c` против `859d06aa` | U-TX | `tx_would_block` | 2,00 % (`S_AA` 0) | 0 (0–0) | 0 (0–0) | без регрессии: пройдено, 5 из 5 пар |
| 18 | `03448d8c` против `859d06aa` | U-RX | CPU RX, нс/кадр | 2,00 % (`S_AA` 0,62 %) | 5 768 (5 559–5 947) при `R_RX` 300 000 | 4 354–4 488 (2 из 5 годны; 3 — `RxLoss` при 300 000); лестница 200 000..50 000: −18,7..−29,2 % | пачки `sendmmsg` + `native-core` на 300 000 pps перегружают 2-ядерный veth; на ≤200 000 pps 0 потерь |

**Две первые сессии задачи 2 — A/A одинаковых бинарников (устаревшая сборка).** В обеих `stand.txt` хоста даёт для
`wire_scan-36725aa2` и `wire_scan-c7f2c726` один и тот же sha256 `2880276b…` (бинарник базы): оба дерева собирались в
общий target-каталог из `git archive` коммитов, и cargo взял для второго дерева сборку первого (см. «Стенд S»). Их
числа ниже остаются как есть: это две сессии «база против базы» в порядке «база, затем новая», и `r` 0,948 и 1,020
показывают эффект порядка и дрейфа до ~5 %, которого калибровка (`S_AA` 0,19–2,20 %) не видела. Поэтому с задачи 2b
пары идут в порядке ABBA. Результат задачи 2 — третья сессия (ниже, «Задача 2: настоящие сборки»).

Задача 2 (счётчики TX и RX на разных строках кэша), сессия U-TX 2026-11-16: база `36725aa2`, новая `c7f2c726`, `taskset -c 2,3`,
qdisc `noqueue`, все 20 прогонов годны, `namespaces_left=0`. Калибровка 5 пар «база против базы»: `steady_pps`
медиана 205 972 (190 917–218 761), `S_AA` 0,19 %; CPU TX 4 782 нс/кадр (4 585–5 133), `S_AA` 0,22 %; `T` = 2 % по обеим
(пол). Парные A/B (база / новая), `steady_pps`: 200 124 / 191 681, 206 126 / 195 149, 206 439 / 197 396, 189 562 /
185 083, 205 948 / 205 963; `r` по парам 0,958, 0,947, 0,956, 0,976, 1,000. CPU TX, нс/кадр: 4 896 / 5 113, 4 774 /
5 062, 4 905 / 5 029, 5 155 / 5 281, 4 776 / 4 800. Ворота «без регрессии» (`r` не ниже 0,98 и не меньше 4 пар из 5)
не пройдены на обеих метриках при годной базе; продуктовый коммит не отменялся (решение за контролёром). Выигрыш
`store(load + n)` и разнесения строк (единицы–десятки нс на кадр, микробенч ниже) на этом стенде ниже шума
системного вызова (около 4 800 нс CPU на кадр); новая версия хуже на 2,4–5,3 % в 4 парах из 5 по `steady_pps` (CPU TX на кадр хуже в 5 парах из 5), причина
измерением не установлена.

**Повтор сессии U-TX (задача 2, 2026-11-17)**, те же база `36725aa2` и новая `c7f2c726`, те же бинарники, свежая калибровка,
все 20 прогонов годны. Калибровка: `steady_pps` медиана 208 362 (190 222–215 655), `S_AA` 2,20 %, `T` 2,20 %; CPU TX
4 724 нс/кадр (4 587–5 139), `S_AA` 1,65 %, `T` 2,00 %. A/B (база / новая), `steady_pps`: 185 671 / 190 790, 190 957 /
208 909, 215 726 / 194 801, 185 624 / 183 460, 200 658 / 201 758; медианы 190 957 / 194 801, `r` 1,020, пар не хуже `T` 4 из 5.
CPU TX, нс/кадр: 5 251 / 5 146, 5 120 / 4 731, 4 687 / 5 076, 5 253 / 5 311, 4 900 / 4 904; медианы 5 120 / 5 076, `r` 1,009,
4 из 5. `tx_would_block` 0. Ворота «без регрессии» пройдены на всех метриках, «ускорения» нет (как и ожидалось: выигрыш ниже шума).
Итог по задаче 2: первая сессия не прошла ворота «без регрессии», повтор прошёл. Сдвиг первой сессии (CPU TX на кадр хуже
в 5 парах из 5 на 0,5–6,0 %, `steady_pps` хуже в 4 парах из 5 на 2,4–5,3 %, одна ничья) в повторе не воспроизвёлся, его причина не
установлена. При разбросе повтора (`r` по парам 0,903–1,094) регрессия до примерно 5 % не исключена; по всем 10 парам вместе
новая/база около 0,98 (медиана) и 0,99 (среднее) по обеим метрикам. Аудит диффа не нашёл добавленной работы на пути TX
(записи встраиваются, порядки памяти не менялись). Ускорения нет. Результат U-TX не однозначен. Матрица 4×5 для задачи 2 не
запускалась (решение контролёра: матрица задачи 2b покрывает 2 и 2b); `U-RX` для задачи 2 не измерялась, стенд её не измеряет
(задача 1). Строки таблицы по первой сессии остаются как есть. (Итог этого абзаца отменён: обе сессии сравнивали
один бинарник, см. выше.)

**Задача 2: настоящие сборки (2026-11-17, сессия задачи 2b).** База `36725aa2`, новая `c7f2c726` (обе со старым
harness), скрипт стенда S — текст ниже (ABBA, `--distinct`), `--cells tx`, `taskset -c 2,3`, qdisc `noqueue`; каждый
sha собран из `git archive` дерева в свой target-каталог; sha256 `wire_scan` базы `2880276b…`, новой `6ec56607…`
(различаются, проверка `--distinct` пройдена). Все 20 прогонов годны, каждый получает 8 192 RST, `namespaces_left=0`.
Калибровка (ABBA): `steady_pps` медиана 215 227 (214 078–220 926), медиана₁ 217 089, медиана₂ 214 934, `S_AA` 1,00 %;
CPU TX 4 604 нс/кадр (4 509–4 633), `S_AA` 0,99 %; `T` 2 % по обеим. A/B (пары 1, 3, 5 — база первой; 2, 4 — новая
первой), база / новая, `steady_pps`: 216 084 / 205 268, 212 188 / 195 115, 214 570 / 216 487, 214 153 / 210 110,
210 354 / 206 541; `r` по парам 0,950, 0,920, 1,009, 0,981, 0,982; медианы 214 153 / 206 541, `r` 0,964. CPU TX,
нс/кадр: 4 592 / 4 833, 4 758 / 5 031, 4 623 / 4 583, 4 630 / 4 719, 4 714 / 4 802; `r` по парам 0,950, 0,946, 1,009,
0,981, 0,982; медианы 4 630 / 4 802, `r` 0,964. `tx_would_block` 0 везде. **Ворота «без регрессии» не пройдены** на
`steady_pps` и CPU TX на кадр (`r` 0,964 < 0,98, не хуже `T` только 3 пары из 5) при годной базе; ускорения нет.
По `steady_pps` новая версия хуже на 1,8–8,0 % в 4 парах из 5, по CPU TX на кадр — на 1,8–5,4 %, при обоих порядках; продуктовые коммиты задачи 2 не отменялись (решение
за контролёром; позже отменены, см. диагностику ниже).

**Задача 2: диагностика по заранее заданному правилу (2026-11-17).** Правило контролёра (записано до сессии): задача 2
остаётся, только если сессия `U-TX` проходит «без регрессии» по `steady_pps` и CPU TX на кадр **и** команды
пространства пользователя на отправленный кадр новая/база ≤ 1,01; иначе — откат. Новая (B) — `6bc3ee59` (счётчики
задачи 2, P5, исправленный harness), база (A) — `d6b1abcb`: `6bc3ee59` с отменёнными `bbfa1ceb` и `c7f2c726`
(временная ветка, удалена; откат в порядке правила дал конфликт modify/delete `counters.rs`, решён удалением файла;
семь файлов задачи 2 в A байт в байт равны `36725aa2`, остальное — `6bc3ee59`, то есть P5 и исправленный harness на
обеих сторонах). Скрипт стенда S — текст ниже (`--cells tx --distinct --perf-stat 3`); sha256 `wire_scan` A
`614c6001…`, B `c9969092…`. Все 26 прогонов годны, каждый получает 8 192 RST.

- Калибровка (ABBA): `steady_pps` медиана 366 448 (312 612–380 218), медиана₁ 374 810, медиана₂ 360 843, `S_AA`
  3,81 %; CPU TX 2 674 нс/кадр (2 585–3 083), `S_AA` 3,88 %; `T` 3,81 % и 3,88 %.
- A/B (пары 1, 3, 5 — A первой; 2, 4 — B первой), A / B, `steady_pps`: 366 083 / 333 957, 321 044 / 366 198,
  363 137 / 359 805, 326 490 / 369 703, 367 179 / 338 318; медианы 363 137 / 359 805, `r` 0,991, не хуже `T` 3 пары из
  5. CPU TX, нс/кадр: 2 676 / 2 899, 2 996 / 2 670, 2 695 / 2 775, 3 011 / 2 637, 2 662 / 2 949; медианы 2 695 / 2 775,
  `r` 0,971, 3 из 5. `tx_would_block` 0. **Ворота «без регрессии» не пройдены** (обе метрики: 3 пары из 5 при пороге 4).
- `perf stat` (3 + 3 прогона вне ворот, ABBA): `instructions:u` на отправленный кадр A 3 325,10 / 3 325,22 / 3 325,11,
  B 3 325,05 / 3 325,09 / 3 325,10 — медианы 3 325,11 и 3 325,09, B/A 1,000; `cycles:u` на кадр A 2 553 / 2 633 / 2 689,
  B 2 556 / 2 565 / 2 541, медианы 2 633 / 2 556, B/A 0,971.
- **Решение по правилу: откат** задачи 2 (`8245c31a` отменяет `c7f2c726`, `03448d8c` — `bbfa1ceb`), отрицательный
  результат.
- Наблюдение (не меняет решения): в этой сессии скорость зависит от позиции прогона — нечётные прогоны (1-й, 3-й, …)
  быстрые, чётные медленнее, медианы по всем 26 прогонам 367 179 и 338 318 (−7,9 %; по 20 прогонам ворот ≈368 441 и 336 138); второй прогон медленнее первого во всех 10 парах
  калибровки и A/B. При 5 парах ABBA новая версия стоит второй в 3 парах, база — в 2, поэтому «3 из 5» и сдвиг медиан
  против B объясняются позицией, а команд на кадр у A и B поровну. В сессии со старым harness (215 тыс. pps, выше)
  такого эффекта нет (медианы нечётных и чётных 214 711 и 214 871, второй медленнее в 3 парах из 10), и там B хуже в 4
  парах из 5 при обоих порядках. Три пары `perf stat` показывают чередование только в одной из
  трёх (второй прогон медленнее первого лишь во второй паре). Причина чередования найдена в задаче 12c: внешняя нагрузка
  хоста с периодом в два прогона («Позиционный эффект стенда» выше).

### Матрица 4×5 и `--suite rust` (задачи 2 и 2b, коммит `6bc3ee59`)

2026-11-17, команда «Матрица» плана (внешний таймаут 36 000 с) со своим target-каталогом на диске хоста (удалён
после), под замком стенда; `wire_scan` sha256 `c9969092…` (тот же бинарник, что в калибровке `U-RX` v3). Коммит
`6bc3ee59` несёт счётчики задачи 2, P5 задачи 2b и исправленный harness.

- **Матрица `--suite perf --reps 5`: 40 из 40 VALID**, `rust_kernel_drops_per_run` `[0, 0, 0, 0, 0]` на каждой
  скорости, `rust_rx_incomplete_runs` 0, `would_block` 0; медианы `steady_pps` Rust / C: 100,4 / 98,7, 999,2 / 997,6,
  10 094 / 10 035, 100 708 / 100 349 (все в пределах 20 %). Тест `lab_perf_matrix_is_complete_and_invalid_cells_are_never_normalised` — ok.
- **`--suite rust`: 141 проверка PASS, одна NOT RUN** — `rxloss` «RX overflow reproduced: measured kernel drops > 0».
  Случай `rx_overflow` (`rmasscan-lab`, `wire_suite.rs`) сканирует `10.200.0.0/24` × порты 1–100 на 10 000 pps с
  `--rx-stall-ms 2500` и ждёт переполнения очереди RX за 2,5 с простоя потока: отвечают 4 адреса пира, около 400 RST,
  а буфер по умолчанию вмещал ≈190 кадров. С P5 (8 MiB, ≈7 500 кадров) они помещаются: `Completed`, 25 600
  отправлено, 405 кадров принято, `kernel_drops` 0. Проверки `RxLoss` поэтому не выполнены, и
  `lab_all_recorded_checks_pass_none_failed_none_not_run` (`linux_wire --ignored`) — FAILED (5 из 6 ok). Это прямое
  следствие P5, а не регрессия; сам случай живёт в `rmasscan-lab`, которую этот план не меняет. Как вернуть
  воспроизведение переполнения (дольше простой или больше ответов в случае, например), решает контролёр.
- **Исправление случая (коммит `2a7b7570`, решение контролёра, исключение из запрета на `rmasscan-lab`):**
  `rx_overflow` сканирует только отвечающие адреса `10.200.0.2-10.200.0.5` × порты 1–10 000 (40 000 проб, около
  25 000 ответов за 2,5 с простоя против ≈7 500 кадров буфера), остальные аргументы прежние. `--suite rust` на этом
  дереве (свой target-каталог, `wire_scan` `c9969092…`, `rmasscan-lab` `11d71b53…`): `Failed(RxLoss { kernel_drops:
  15844 })`, код 3, отправлено 24 580 из 40 000, checkpoint нет; все четыре проверки `rxloss` PASS, **145 из 145
  проверок PASS** (три проверки после «reproduced» теперь выполняются), `linux_wire --ignored` 6 из 6 ok (тест
  матрицы — по результатам perf `6bc3ee59`; матрица не перезапускалась: случай на неё не влияет).

После отката задачи 2 на головном коммите прошли только ворота m/l/w; матрица следующей задачи покрывает и его.

### Задача 13: пакетный приём `recvmmsg` (2026-11-17)

База `5b0e9712` (ветка до задачи), новая `9cd7942e`: `RxHalf` держит кольцо из 32 слотов по 2048 байт, один
`recvmmsg` забирает пачку, `recv` выдаёт записи по одной с прежними фильтрами, счётчиками и проверкой дедлайна;
`recvfrom` заменён тем же `recvmmsg` и на прямом пути. Одна сессия стенда S по тексту ниже (sha256 скрипта
`f8c4ec0b…`), Linux-хост стенда под замком стенда, ядро 7.0.0-38, `taskset -c 2,3`, qdisc `noqueue`, `--smoke
--cells tx,rx --distinct`. Каждый sha собран из `git archive` своего дерева в свой target-каталог (удалены после
сессии); sha256 `wire_scan` базы `48e17395…`, новой `b893145c…` (различаются). Снятие — `namespaces_left=0`.

- **Дымовой прогон** (`linux_io` коммита `9cd7942e`, sha256 `adb885b4…`): `lab_*` под root — 7 из 7 ok, тест без
  привилегий под `nobody` — ok.
- **U-TX.** Прогон разогрева шумный (вне счёта по определению); в калибровке один слот шумный и повторён. Калибровка
  (5 пар ABBA): `steady_pps` медиана 379 812 (365 952–384 630), медиана₁ 378 183, медиана₂ 380 460, `S_AA` 0,60 %;
  CPU TX 2 590 нс/кадр (2 559–2 688), `S_AA` 0,63 %; `T` 2 % по обеим; `tx_would_block` 0. Позиция: второй прогон хуже
  в 3 парах из 5. A/B (пары 1, 3, 5 — база первой; 2, 4 — новая первой), база / новая, `steady_pps`: 380 552 /
  386 211, 380 039 / 386 188, 377 995 / 387 210, 379 315 / 383 710, 376 060 / 376 879; медианы 379 315 / 386 188,
  `r` 1,018, не хуже `T` 5 пар из 5. CPU TX, нс/кадр: 2 584 / 2 544, 2 584 / 2 546, 2 606 / 2 540, 2 592 / 2 558,
  2 618 / 2 610; медианы 2 592 / 2 546, `r` 1,018, 5 из 5. `tx_would_block` 0 везде. **Без регрессии: пройдено** по
  всем трём метрикам; подтверждающий повтор не нужен (`confirmatory_rerun` ячейки `false`).
- **U-RX.** Разогрев на 400 000 годен. Калибровка спускалась по лестнице: на 400 000 второй прогон базы — таймаут
  ячейки (как в калибровке v3); на 300 000 третий прогон базы — `RxLoss` (`kernel_drops` 1 181 после 1 921 850
  ответов) при занятости CPU вне `--cpus` 0,722 за прогон: на хосте шла задача раннера CI (для `U-RX` занятость
  только записывается); на 200 000 все 10 прогонов годны, `R_RX` = 200 000 (порты 1–17 188, 2 200 064 пробы).
  Калибровка: медиана 5 043 нс/кадр (4 966–5 178), медиана₁ 5 041, медиана₂ 5 052, `S_AA` 0,23 %, `T` 2,00 %;
  позиция: второй хуже в 2 парах из 5. A/B, база / новая, нс/кадр: 4 481 / 4 845, 5 047 / 4 907, 5 031 / 4 763,
  4 926 / 5 009, 5 002 / 4 716 (`r` по парам 0,925, 1,028, 1,056, 0,983, 1,061); медианы 5 002 / 4 845, `r` 1,032 >
  1 + `T` = 1,02; повторов новой версии лучше медианы базы — 4 из 5. **Ускорение: пройдено** (первая сессия; повтор
  к этим воротам не применяется). Запас невелик: `r` выше порога на 1,2 процентного пункта, а самый быстрый прогон
  на `R_RX` в сессии — первый прогон базы в A/B (4 481, сразу после ячейки `U-TX`); из-за него пара 1 — единственная,
  где новая хуже `1 − T`.
- **Справочная лестница** (по одному прогону, вне ворот), база / новая, нс/кадр: 400 000 — 5 134 / 4 992; 300 000 —
  5 066 / 4 977; 200 000 — 5 193 / 4 945; 150 000 — 4 993 / 4 803; 100 000 — 4 531 / 4 687; 75 000 — 4 346 / 4 422;
  50 000 — 4 848 / 4 818. Наибольшая годная ступень у обеих — 400 000. На ступенях от 150 000 новая быстрее на
  1,8–5,0 %, на 100 000 и 75 000 медленнее на 3,4 и 1,7 %, на 50 000 быстрее на 0,6 %; по одному прогону эти
  разницы не отличить от шума, причина не измерялась.
- **Матрица и `--suite rust`** на `9cd7942e` (команда «Матрица» плана, свой target-каталог, удалён; под замком
  стенда; `wire_scan` и `rmasscan-lab` с теми же sha256, что в сессии). `--suite perf --reps 5`: **40 из 40 VALID**,
  `rust_kernel_drops_per_run` `[0, 0, 0, 0, 0]` на каждой скорости, `rust_rx_incomplete_runs` 0, `would_block` 0, 10
  проверок PASS; медианы `steady_pps` Rust / C: 100,7 / 98,6, 997,4 / 996,3, 10 099 / 10 048, 100 636 / 100 385.
  `--suite rust`: **145 из 145 PASS**, NOT RUN нет (`rx_overflow`: `Failed(RxLoss { kernel_drops: 15552 })`, код 3,
  отправлено 24 288 из 40 000). Канал ssh до хоста через промежуточный узел завис после сборки и не донёс вывод
  последнего шага (`linux_wire --ignored`), хотя команда на хосте завершилась и удалила target-каталог; этот шаг
  повторён отдельно на тех же результатах `perf` и `rust` (то же дерево, свежая сборка, каталог удалён): 6 из 6 ok.

### Задача 15: пакетная передача `sendmmsg` (P1, 2026-11-18)

База `53405658` (ветка до задачи), новая `4ad371d7`: Linux `TxHalf` отдаёт `max_batch()` 64 (`TxMode::SendQueue {
max_batch: 64 }`), `send_batch` шлёт до 64 кадров одним `sendmmsg` под одним дедлайном на вызов и повторяет вызов с
первого непринятого кадра; каждый кадр получает исход одиночного `send` (тексты, счётчики, повторы EAGAIN/EINTR),
фатальная ошибка после принятого префикса отдаётся следующим вызовом. Одна сессия стенда S по тексту ниже (sha256
скрипта `f8c4ec0b…`), Linux-хост стенда под замком стенда, ядро 7.0.0-38, `taskset -c 2,3`, qdisc `noqueue`, `--smoke
--cells tx --distinct --oracle`. Каждый sha собран из `git archive` своего дерева в свой target-каталог (удалены после
сессии); sha256 `wire_scan` базы `b893145c…` (тот же файл, что новая версия задачи 13: задача 14 меняла только
Windows), новой `bd28771b…` (различаются). Снятие — `namespaces_left=0`.

- **Дымовой прогон** (`linux_io` коммита `4ad371d7`, sha256 `151c8853…`): `lab_*` под root — 7 из 7 ok, тест без
  привилегий под `nobody` — ok.
- **U-TX.** Прогон разогрева шумный (вне счёта по определению); пять шумных прогонов (CPU вне `--cpus` заняты на
  0,060–0,233) записаны, не посчитаны, их слоты повторены: один в калибровке, четыре в A/B (два подряд в одном
  слоте). Калибровка (5 пар ABBA): `steady_pps` медиана 389 603 (377 024–394 025), медиана₁ 389 157, медиана₂
  391 813, `S_AA` 0,68 %; CPU TX 2 523 нс/кадр (2 490–2 609), `S_AA` 0,69 %; `T` 2 % по обеим; `tx_would_block` 0;
  позиция калибровочных пар: второй прогон хуже в 1 паре из 5 (медиана второй/первый 1,028). A/B (пары 1, 3, 5 — база первой; 2, 4 — новая первой), база / новая,
  `steady_pps`: 391 453 / 508 841, 389 862 / 508 868, 379 605 / 506 688, 383 914 / 507 095, 378 902 / 508 557 (`r` по
  парам 1,300, 1,305, 1,335, 1,321, 1,342); медианы 383 914 / 508 557, **`r` 1,325 > 1 + `T` = 1,02, все 5 повторов
  новой версии лучше медианы базы: ускорение пройдено** (первая сессия). CPU TX, нс/кадр: 2 507 / 1 949, 2 519 /
  1 963, 2 589 / 1 957, 2 560 / 1 964, 2 596 / 1 950 (`r` 1,286, 1,284, 1,323, 1,304, 1,331); медианы 2 560 / 1 957,
  `r` 1,308, 5 из 5 пар: без регрессии пройдено (и лучше на 557–646 нс на кадр). `tx_would_block` 0 везде: без
  регрессии. Подтверждающий повтор не нужен (`confirmatory_rerun` ячейки `false`, `median_failed` пуст).
- **Счётчики новой версии** в каждом прогоне: `tx_sent` 4 194 304 (= пробам), `tx_batches` 70 910–71 681 (в среднем
  ≈59 кадров на вызов), `tx_batch_max` 64, `tx_would_block`, `tx_uncertain`, `tx_errors` 0; у базы `tx_batches` 0;
  идентичность `"tx_mode":"sendqueue","tx_batch_cap":64` против `"single",1`. Прирост RX-пакетов пира — 4 194 304 у
  обеих версий, 8 192 RST пира приняты, `kernel_drops` 0. Годный прогон новой версии идёт 9,34–9,37 с против
  11,7–12,2 с у базы (вместе с `--wait 1`).
- **C-оракул** (отдельная серия после A/B, 5 прогонов, только для справки): код выхода 0, 23,7–23,9 с на прогон
  (вместе с `--wait 1`), прирост пакетов пира 4 202 496.
- **Матрица и `--suite rust`** на `4ad371d7` (команда «Матрица» плана, свой target-каталог, удалён; под замком
  стенда; `wire_scan` и `rmasscan-lab` с теми же sha256, что в сессии). `--suite perf --reps 5`: **40 из 40 VALID**,
  `rust_kernel_drops_per_run` `[0, 0, 0, 0, 0]` на каждой скорости, `rust_rx_incomplete_runs` 0, `would_block` 0, 10
  проверок PASS; медианы `steady_pps` Rust / C: 100,3 / 99,1, 1 000,9 / 999,4, 10 084 / 10 052, 100 961 / 100 289.
  Режим Rust во всех прогонах `sendqueue`; первый повтор каждой скорости: `tx_batches` 0, 601, 1 187, 5 738,
  `tx_batch_max` 0, 8, 64, 64 (на 100 pps движок отдаёт по одному кадру, пачек нет). `--suite rust`: **145 из 145
  PASS**, NOT RUN нет. Пауза и продолжение (`N` = 0, 1, 8, 15 из 16 проб): по 8 проверок на каждое `N`, в том числе
  «concatenated captures == continuous Rust» и «concatenated captures == C oracle», все PASS, и `pause-after=range`
  — PASS. `rx_overflow`: `Failed(RxLoss { kernel_drops: 15608 })`, отправлено 24 344 из 40 000 (`tx_batches` 1 013,
  `tx_batch_max` 64). `veth_removal`: `Failed(RxError("poll(POLLIN): socket error"))`, 4 проверки PASS. `linux_wire
  --ignored`: 6 из 6 ok.
- **Граница покрытия.** Случаи паузы набора идут на 100 pps, `veth_removal` — на 50 pps: в них нет ни одной пачки
  (`tx_batches` 0), поэтому склейку захватов на границе пачки и отложенную фатальную ошибку на проводе они не
  проверяют. Пачку на границе `--pause-after` режет `HarnessTx::send_batch` (тесты `examples/wire_scan.rs`), исходы
  пачки на каждом кадре, порядок кадров в шве и отложенную ошибку держат тесты шва (`linux::tests`). На проводе
  пачки проверены числом кадров: в ячейках perf 10 000 и 100 000 число SYN в захвате равно числу проб в каждом
  повторе (30 720 и 307 200), в `U-TX` прирост пакетов пира равен `tx_sent`; порядок SYN на проводе набор Linux не
  сверяет (у Windows такая проверка есть, `rust-lab.md`, «Part C with sendqueue»).

### Задача 16: ожидание события чтения Npcap (P2, Windows VM стенда, 2026-11-18)

P2 отменён: перемер при `EVENT_SLACK` = 24 мс не прошёл ворота, итог — «Перемер при `EVENT_SLACK` = 24 мс:
результат» ниже.

Коммит `17a801e2`: если wpcap экспортирует `pcap_getevent`, пустое чтение Windows RX ждёт событие чтения `pcap_t`
(`WaitForSingleObject`) не дольше `min(остаток − EVENT_SLACK, EVENT_WAIT_SLICE)` целых мс вместо сна 1 мс; последние
`EVENT_SLACK` бюджета 42 мс всегда идут прежним опросом; сигнал, за которым сразу пусто, стоит один шаг опроса, а три
таких подряд, отказ ожидания или отсутствие события (нет символа, NULL, `INVALID_HANDLE_VALUE`) выключают событие этой
RX-половины. Спайк `live_rx_event_wait_budget_latency_and_idle_cpu` (`#[ignore]`, `src/windows/live.rs`; правка
clippy в нём — `fbc37444`) собран в госте из `git archive` дерева `fbc37444` (тот же прогон `w_gate`), sha256
тестового exe `1a138067…`, один и тот же во всех повторах. Гость: Windows VM стенда (Windows 11 Pro 10.0.26300 x64,
6 vCPU, схема питания Balanced, Npcap 1.90: wpcap 1.10.7, Packet.dll 1.90; лабораторный NIC e1000e).

**Метод.** Продуктовый `RxHalf` на часах ОС в режимах «poll» (событие выключено: путь опроса до задачи) и «eventN»
(событие, запас `EVENT_SLACK` = N из ряда 16, 8, 4, 2 мс, срез 10 мс); условия «quiet» (до RX handle не доходит ничего)
и «junk» (TX-поток шлёт свои кадры через TX handle продуктовой конфигурации с целью 5000 кадров/с; фильтр RX отсекает их
в драйвере, как продуктовый `not ether src`). На каждую ячейку (условие × режим) свой RX handle продуктовой
конфигурации (snaplen 2048, таймаут 1 мс, immediate, буфер 4 МиБ, nonblocking):
1. задержка выдачи: 2000 маркеров (свой SYN, номер в seq) через случайные 4–16 мс. Npcap отдаёт отправленный кадр RX
   handle того же адаптера во время `pcap_sendpacket`, поэтому задержка от прихода — время от входа в
   `pcap_sendpacket` маркера до возврата `recv` с ним. Фильтр RX пропускает только маркеры, `own_mac` половины
   фиктивный (маркеры — свои кадры, программный отсев своих кадров их выбросил бы);
2. затем (событие уже видело кадры) 2000 пустых `recv(50 мс)` подряд: длительность каждого и CPU RX-потока (циклы
   `QueryThreadCycleTime`) за первые 10 с.

Порядок режимов и условий чередуется по повтору (r2 обратный). Перцентили nearest-rank. Лабораторный линк в этой
сессии не поднят (tap хоста VM отсутствует, пира нет), поэтому кадры дальше NIC гостя не уходили; замеру пир не нужен:
маркеры доходят до RX внутри гостя, 2000 из 2000 в каждой ячейке, `kernel_drops` 0 везде. Калибровка в начале каждого
повтора: ожидание без сигнала на 1 мс длится p50 16,3–16,5 мс, p99 до 17,9 мс, max до 22,2 мс, на 5 и 10 мс — p50
16,2–16,4 мс (такт таймера процесса 15,625 мс); `thread::sleep(1 мс)` — p50 3,2–3,3 мс. Поэтому опрос в последних
`EVENT_SLACK` держит бюджет только при такте ≤ 16 мс, а не при любом такте: последнее короткое ожидание может длиться
дольше запаса 16 мс (до 22,2 мс).

Ворота брифа (по хвосту, оба условия, все повторы): пустой `recv` p99 ≤ 43 мс и max < 50 мс; задержка выдачи p99 и max
не хуже опроса больше чем на 2 мс; CPU простоя ниже опроса. Столбец «ворота» — вердикт ячейки события против опроса
того же условия и повтора.

| условие | режим | повтор | пустой `recv`, мс: p50 / p99 / max | > 43 мс | задержка, мс: p50 / p99 / max | CPU 10 с, Мцикл/с | сигналов / ожиданий, пустых сигналов | ворота |
|---|---|---|---|---|---|---|---|---|
| quiet | poll | r1 | 42,03 / 42,31 / 43,84 | 2 | 3,30 / 3,46 / 3,62 | 199,8 | — | опорный |
| quiet | poll | r2 | 42,03 / 42,30 / 44,22 | 1 | 3,29 / 3,45 / 3,51 | 191,3 | — | опорный |
| quiet | poll | r3 | 42,03 / 42,32 / 46,72 | 3 | 3,29 / 3,50 / 7,17 | 206,8 | — | опорный |
| quiet | event16 | r1 | 42,02 / 42,28 / 43,08 | 2 | 0,09 / 0,35 / 0,77 | 174,6 | 2000/6739, 0 | PASS |
| quiet | event16 | r2 | 42,03 / 42,28 / 50,09 | 2 | 0,09 / 0,47 / 1,43 | 180,9 | 1998/6825, 0 | FAIL |
| quiet | event16 | r3 | 42,02 / 42,27 / 43,48 | 1 | 0,09 / 0,56 / 2,05 | 177,7 | 1957/6699, 0 | PASS |
| quiet | event8 | r1 | 48,57 / 49,62 / 50,51 | 1304 | 0,09 / 0,38 / 0,90 | 63,6 | 2000/8260, 0 | FAIL |
| quiet | event8 | r2 | 48,42 / 49,67 / 52,53 | 1282 | 0,19 / 0,91 / 3,01 | 63,6 | 1965/8193, 0 | FAIL |
| quiet | event8 | r3 | 48,57 / 49,62 / 50,18 | 1320 | 0,09 / 0,55 / 1,58 | 88,4 | 1971/8249, 0 | FAIL |
| quiet | event4 | r1 | 49,31 / 50,79 / 52,09 | 2000 | 0,08 / 0,33 / 2,72 | 13,5 | 1999/8788, 0 | FAIL |
| quiet | event4 | r2 | 49,22 / 50,89 / 51,72 | 1999 | 0,09 / 0,33 / 0,52 | 14,7 | 1997/8812, 0 | FAIL |
| quiet | event4 | r3 | 49,30 / 50,89 / 52,60 | 2000 | 0,09 / 0,27 / 0,58 | 14,1 | 1969/8742, 0 | FAIL |
| quiet | event2 | r1 | 49,26 / 50,77 / 53,02 | 1999 | 0,09 / 0,37 / 1,03 | 13,5 | 2000/8750, 0 | FAIL |
| quiet | event2 | r2 | 49,18 / 50,73 / 52,18 | 2000 | 0,08 / 0,34 / 2,20 | 12,8 | 1995/8800, 0 | FAIL |
| quiet | event2 | r3 | 49,32 / 51,39 / 52,85 | 2000 | 0,10 / 0,53 / 0,76 | 13,2 | 1973/8641, 0 | FAIL |
| junk | poll | r1 | 42,03 / 46,91 / 55,89 | 249 | 1,71 / 6,00 / 9,99 | 173,0 | — | опорный |
| junk | poll | r2 | 42,03 / 46,25 / 49,95 | 190 | 1,83 / 4,17 / 11,00 | 202,1 | — | опорный |
| junk | poll | r3 | 42,03 / 46,45 / 53,18 | 252 | 2,19 / 4,56 / 11,40 | 187,6 | — | опорный |
| junk | event16 | r1 | 42,03 / 46,89 / 52,21 | 274 | 0,08 / 0,34 / 1,24 | 132,7 | 1986/7191, 0 | FAIL |
| junk | event16 | r2 | 42,03 / 46,01 / 51,83 | 110 | 0,10 / 0,36 / 2,80 | 117,7 | 1997/7219, 0 | FAIL |
| junk | event16 | r3 | 42,03 / 47,18 / 54,38 | 279 | 0,08 / 1,62 / 8,51 | 121,3 | 1996/7100, 0 | FAIL |
| junk | event8 | r1 | 43,10 / 52,42 / 62,07 | 1022 | 0,09 / 0,29 / 0,61 | 64,9 | 1995/7867, 0 | FAIL |
| junk | event8 | r2 | 43,18 / 52,53 / 57,01 | 1033 | 0,09 / 0,44 / 2,77 | 63,2 | 1994/7806, 0 | FAIL |
| junk | event8 | r3 | 42,98 / 52,58 / 58,68 | 994 | 0,10 / 0,28 / 1,61 | 70,6 | 1995/7847, 0 | FAIL |
| junk | event4 | r1 | 50,47 / 56,88 / 66,29 | 1771 | 0,08 / 0,29 / 1,16 | 22,3 | 1985/8606, 0 | FAIL |
| junk | event4 | r2 | 49,80 / 56,80 / 64,33 | 1869 | 0,07 / 0,32 / 1,58 | 15,2 | 1991/8338, 0 | FAIL |
| junk | event4 | r3 | 50,43 / 57,08 / 64,56 | 1776 | 0,08 / 1,14 / 9,34 | 20,3 | 1996/8581, 0 | FAIL |
| junk | event2 | r1 | 48,88 / 54,76 / 58,39 | 1992 | 0,07 / 0,23 / 0,48 | 13,5 | 1999/8376, 0 | FAIL |
| junk | event2 | r2 | 49,24 / 54,15 / 58,59 | 1992 | 0,10 / 0,88 / 6,40 | 14,9 | 1990/8645, 0 | FAIL |
| junk | event2 | r3 | 49,80 / 57,46 / 63,87 | 1966 | 0,08 / 1,25 / 6,71 | 18,0 | 1995/8751, 0 | FAIL |

**Итог: ворота при 16 мс не пройдены.**
- Задержка и CPU проходят в каждой ячейке события: задержка p99 0,23–1,62 мс против 3,45–6,00 мс у опроса, max
  0,48–9,34 против 3,51–11,40 мс; CPU ниже опроса во всех 24 ячейках (event16: quiet −5…−14 %, junk −23…−42 %;
  event8 в 2,3–3,2 раза, event4 и event2 в 7,8–15,7 раза). Выигрыш задержки относится к кадрам, пришедшим в фазе
  ожидания события (при запасе 16 мс это первые ≈ 26 мс каждого `recv(50 мс)`); кадр, пришедший в последние
  `EVENT_SLACK`, выдаётся прежним опросом с прежней задержкой.
- Не проходит только абсолютная граница пустого `recv`:
  - quiet: event16 проходит r1 и r3 (p99 42,28 и 42,27 мс, max 43,08 и 43,48 мс) и проваливает r2 по max: 50,09 мс в
    одном вызове из 2000 (вызов 684; следующий по величине — 43,77 мс, вызов 1205; у опроса того же повтора max
    44,22 мс). event8, event4 и event2
    проваливают все повторы (p99 49,6–51,4 мс): ожидание короче такта всё равно длится такт, и последнее ожидание при
    остатке меньше 16 мс выходит за дедлайн;
  - junk: проваливают все режимы, и опрос тоже, то есть прежний путь: p99 46,3–46,9 мс, max 49,95–55,89 мс; 5–14 %
    пустых `recv` длиннее 43 мс, по всему прогону. event16: p99 46,0–47,2, max 51,8–54,4 мс; его хвост от 50 мс и
    выше не определён, возможен небольшой избыток против опроса: вызовов ≥ 50 мс у опроса 2/0/2 = 4 из 6000, у event16
    5/3/6 = 14 из 6000 (то же направление в каждом повторе), p99.9 опроса 49,0–49,9 мс, event16 50,6–50,8 мс.
- `EVENT_SLACK`: наименьшего значения из 16/8/4/2, прошедшего ворота, нет; 16 — единственное, проходящее quiet (два
  повтора из трёх). Константа остаётся 16 мс, коммита константы нет.
- Событие Npcap 1.90 на этой VM работает как событие: сигнал на каждый маркер, пришедший во время ожидания (1957–2000 из
  2000; остальные прочитаны в фазе опроса), пустых сигналов 0, событие не выключилось ни в одной ячейке.
- Оговорка: поток мусора не держал 5000 кадров/с, фактически 1,5–4,8 тыс. кадров/с по ячейкам (`pcap_sendpacket`
  0,2–0,6 мс на кадр), без связи с режимом RX; нагрузка ячеек junk неодинакова.
- Перерасход пустого `recv` под собственным TX есть и без P2: в junk опрос прежнего пути выходит за контракт 50 мс
  (max 55,89 мс). По правилу «Замеры» и указанию контролёра продуктовые коммиты не отменены; решение за пользователем
  (P2 — его решение).

#### Перемер при `EVENT_SLACK` = 24 мс: правило, зарегистрированное до данных (2026-11-18)

Решение пользователя: ещё один спайк на Windows VM стенда с `EVENT_SLACK` = 24 мс и относительными воротами; PASS —
P2 остаётся с запасом 24 мс, FAIL — P2 отменяется (`git revert` коммита с 24 мс, `fbc37444` и `17a801e2`, документы
остаются). Запас 24 мс больше самого долгого измеренного ожидания без сигнала на 1 мс (22,2 мс). Правило записано и
закоммичено до сбора данных и после него не меняется.

- **Режимы и выборка.** Только `poll` и `event24` (срез `EVENT_WAIT_SLICE` 10 мс), условия quiet и junk, 5 повторов
  (`RMASSCAN_NPCAP_P2_REP` 1–5, порядок режимов и условий чередуется по чётности повтора), в каждой ячейке не меньше
  2000 значений каждой величины. Метод первого спайка без изменений: тот же тест
  `live_rx_event_wait_budget_latency_and_idle_cpu` с `RMASSCAN_NPCAP_P2_SLACKS=24`, те же 2000 маркеров и 2000 пустых
  `recv(50 мс)` на ячейку, CPU за первые 10 с, цель мусора 5000 кадров/с; сборка в госте из `git archive` дерева
  коммита с 24 мс (прогон `w_gate` этого SHA).
- **Статистика.** По каждому условию и режиму выборки пяти повторов объединяются: пустой `recv` — все вызовы без кадра
  (`*_empty.csv`, `frame` = 0), задержка — все выданные маркеры (`*_latency.csv`, `lat_us`); p99 — nearest-rank по
  объединённой выборке, max — её максимум; CPU простоя — сумма циклов RX-потока за пять 10-секундных окон, делённая
  на сумму их длительностей (строки `cpu10`). Строки `p2_gate_*` теста считают абсолютные ворота первого спайка и
  вердиктом не являются.
- **Ворота**, по каждому условию, `event24` против `poll` на объединённых выборках:
  1. число пустых `recv` длительностью ≥ 50 мс: `event24` ≤ `poll`;
  2. p99 пустого `recv`: `event24` ≤ `poll` + 0,5 мс (разрешение замера: p99 опроса менялся от повтора к повтору на
     ±0,3 мс);
  3. задержка выдачи: p99 и max `event24` не больше p99 и max `poll` + 2 мс (правило брифа);
  4. CPU простоя: `event24` < `poll`.
- **Вердикт.** Все четыре условия в обоих условиях — PASS; любое иное — FAIL. Повтор, тест которого не завершился с
  кодом 0, повторяется под тем же номером; завершившиеся повторы не отбрасываются и не перемеряются.

#### Перемер при `EVENT_SLACK` = 24 мс: результат (2026-11-18) — FAIL, P2 отменён

Коммит `51c16b02` (`EVENT_SLACK` = 24 мс, срез 10 мс), `m_gate` и `w_gate` на нём — код 0. Спайк по правилу выше: тот
же тест с `RMASSCAN_NPCAP_P2_SLACKS=24`, собран в госте из `git archive` дерева `51c16b02` (прогон `w_gate`), sha256
тестового exe `a16fc507…`, один и тот же во всех пяти повторах; Windows VM стенда та же, лабораторный линк по-прежнему
не поднят. Все пять повторов завершились с кодом 0 (тест 435–438 с каждый), ни один не повторялся и не отброшен;
маркеров выдано 2000 из 2000 в каждой ячейке, кадров в фазе простоя 0, `kernel_drops` 0. Калибровка ожидания без сигнала
на 1 мс: p50 16,3–16,5 мс, p99 16,7–17,7 мс, max до 17,8 мс. Мусор: 175–370 тыс. кадров на ячейку (≈ 1,7–3,5 тыс.
кадров/с при цели 5000), неодинаково по ячейкам.

Объединённые выборки пяти повторов (10 000 пустых `recv` и 10 000 маркеров на условие и режим; CPU — сумма циклов за
пять окон по 10 с на сумму их длительностей):

| условие | режим | пустой `recv` ≥ 50 мс | > 43 мс | пустой `recv`, мс: p50 / p99 / max | задержка, мс: p50 / p99 / max | CPU, Мцикл/с |
|---|---|---|---|---|---|---|
| quiet | poll | 0 | 15 | 42,03 / 42,32 / 47,39 | 3,28 / 3,48 / 8,46 | 200,9 |
| quiet | event24 | 0 | 7 | 42,03 / 42,28 / 45,20 | 0,09 / 0,54 / 3,75 | 176,4 |
| junk | poll | 10 (по повторам 2/0/2/4/2) | 1133 | 42,03 / 46,60 / 54,77 | 1,79 / 5,77 / 14,57 | 189,1 |
| junk | event24 | 13 (по повторам 5/0/3/4/1) | 1214 | 42,03 / 46,74 / 55,37 | 0,08 / 0,78 / 8,07 | 145,3 |

Ворота:
- quiet: (1) 0 ≤ 0 — PASS; (2) 42,28 ≤ 42,32 + 0,5 — PASS; (3) p99 0,54 ≤ 3,48 + 2 и max 3,75 ≤ 8,46 + 2 — PASS;
  (4) 176,4 < 200,9 — PASS;
- junk: (1) **13 ≤ 10 — FAIL**; (2) 46,74 ≤ 46,60 + 0,5 — PASS; (3) p99 0,78 ≤ 5,77 + 2 и max 8,07 ≤ 14,57 + 2 —
  PASS; (4) 145,3 < 189,1 — PASS.

Перемер подтвердил находку первого спайка о прежнем пути: опрос Windows под собственным TX (junk, `poll`) дал 10 пустых
`recv` ≥ 50 мс из 10 000, max 54,77 мс, то есть контракт движка 50 мс нарушается и без P2.

**Вердикт по правилу: FAIL** (junk, условие 1). Решающая разница мала: 13 против 10 вызовов ≥ 50 мс из 10 000, по
повторам в разные стороны (5/0/3/4/1 против 2/0/2/4/2), при неодинаковой нагрузке мусором по ячейкам; правило и
вердикт от этого не меняются. По решению пользователя P2 отменён: `git revert` коммитов `51c16b02`,
`fbc37444`, `17a801e2` (в этом порядке: `08d64d68`, `a472ef90`, `40c16c3f`); дерево `rmasscan/crates` снова равно
дереву до задачи (`fbd45079`), `unsafe_count` 160; документы задачи остаются. Ворота на `40c16c3f`: `m_gate`
(lib 457: 454 + 3 пропущенных) и `w_gate` (lib 445: 429 + 16 пропущенных, то же с `--features lab`; wire_scan 31) — код
0, как до задачи.

### Задача 17: TX-сокет Linux (P3, 2026-11-18)

У P3 три подшага: `ENOBUFS` при передаче больше не обрывает скан, TX-сокет просит буфер передачи 4 MiB
(`SO_SNDBUF`), TX-сокет обходит qdisc (`PACKET_QDISC_BYPASS`). Подшаг меняет код, только если стенд
показывает то, что он меняет; выполнимость меряется на `ba5a2955` (ветка до задачи). Стенд S по тексту ниже (sha256
скрипта `f8c4ec0b…`, текст не правился), Linux-хост стенда под замком стенда, ядро 7.0.0-38, `taskset -c 2,3`,
`--cells tx`, ячейка `U-TX`; `wire_scan` собран из `git archive` дерева `ba5a2955` в свой target-каталог (удалён),
sha256 `bd28771b…` (тот же файл, что новая версия задачи 15). Конфигурации задаются параметром `--qdisc`: (а) пара
veth как есть, `noqueue`, как в матрице; (б) `tbf` на `rnn-va` внутри netns `rnn-a` (умирает вместе с ней).

**Метод.** Скрипту вместо `wire_scan` даются две обёртки вокруг одного и того же бинарника (вне репозитория): «plain»
пишет `tc -s qdisc` и `ip -s link` интерфейса `rnn-va` до и после прогона и `ss -0 -m` каждые 0,25 с (`t` — память
кадров в полёте у сокета, `tb` — его буфер передачи); «traced» вдобавок запускает прогон под `perf trace -s` (сводка
системных вызовов по потокам за весь прогон; поток TX — по `workers.tx_tid`). Обёртки работают внутри `ip netns exec
rnn-a taskset -c 2,3`, то есть `perf` и выборка делят CPU сканера, а не CPU 0 и 1, за которыми следит тихое окно.
`perf trace` искажает темп: в (а) медиана `steady_pps` под ним 480 363 против 499 460 без него (A/B той же сессии,
−3,8 %), а в (б1) он меняет исход скана (ниже).

**Параметры `tbf`.** Кадр `U-TX` — 58 байт (байты/кадры `ip -s link`), один кадр в полёте сокет учитывает как 960 байт
(`ss`: `t960`), поэтому буфер передачи по умолчанию (`tb` 212 992, `net.core.wmem_default`) держит ≈ 222 кадра,
≈ 12,9 КБ байт кадров. Очередь qdisc возвращает отправителю `ENOBUFS`, только если её предел в байтах меньше этого;
более глубокая очередь сначала заполняет буфер сокета (EAGAIN, `poll`). Поэтому (б) снят в двух вариантах, оба `tbf
rate 100mbit burst 32kb` (215 517 кадров/с при 58 байтах, ниже ~500 000 сканера): (б1) `limit 8kb` (≈ 141 кадр) и (б2)
`latency 50ms` (предел ≈ 657 КБ).

| конфигурация | обёртка | прогонов | исход | `steady_pps` | `poll` потока TX на 1000 кадров | отбросы `tc -s` за прогон | `ss` TX-сокета: `tb` / max `t` |
|---|---|---|---|---|---|---|---|
| (а) `noqueue` | plain | 9 (2 шумных) | Completed 9 из 9, 4 194 304 кадра | 495 627–504 710 (шумные 468 383, 480 477) | — | счётчиков у `noqueue` нет; `tx dropped` veth 0 | 212 992 / 960 |
| (а) `noqueue` | traced | 3 (1 шумный) | Completed 3 из 3 | 478 615, 482 112 (шумный 448 935) | **0** (`poll` 0; `sendmmsg` 71 645–71 706 вызовов, ошибок 0; `sendto` 1 073–1 077, ошибок 0) | — | 212 992 / 960 |
| (б1) `limit 8kb` | plain | 2 | **`Failed(TxError("send: No buffer space available (os error 105)"))`**, код 3, после 2 615 и 2 331 кадров | — | — | 24 и 6 | 212 992 / 960 |
| (б1) `limit 8kb` | traced | 20 | Completed 20 из 20 | 215 109–215 519 | 0 (`sendmmsg` 463 217–1 127 779 вызовов, ошибок 0) | 386 233–1 050 794 | 212 992 / 136 320 |
| (б2) `latency 50ms` | plain | 3 | Completed 3 из 3 | 215 500–215 520 | не замерено | 0 | 212 992 / 213 120 |

- **`ENOBUFS` (шаг 2) — выполним.** В (б1) база обрывает скан в обоих прогонах без трассировки. Под `perf trace` та же
  очередь скан не обрывает (20 из 20): `tbf` отбрасывает 0,39–1,05 млн кадров за прогон, но каждый отброс приходится
  не на первое сообщение вызова `sendmmsg`; ядро теряет эту ошибку и возвращает принятый префикс, а повтор с этого
  кадра отправляет его снова (прирост пакетов пира равен `tx_sent`). Накладные расходы трассировки между вызовами дают
  очереди опустеть, и первое сообщение повтора проходит; без трассировки повтор идёт сразу, первое сообщение упирается
  в полную очередь, `sendmmsg` возвращает `ENOBUFS`, и скан обрывается. Терпимость базы к отбросам qdisc зависит от
  темпа.
- **`SO_SNDBUF` (шаг 3) — не выполним, код не менялся.** В (а) поток TX сделал 0 вызовов `poll` на 1000 кадров во всех
  трёх прогонах под трассировкой (12,6 млн кадров), а `ss` ни разу не видел в полёте больше одного кадра (max `t` 960
  при `tb` 212 992): буфер передачи не заполняется, увеличивать нечего (по-видимому, на veth с `noqueue` пир
  обрабатывает кадр в softirq того же вызова отправки, и память кадра освобождается до следующего). Буфер заполняется в (б2) (max `t`
  213 120 ≥ `tb`), но там скорость задаёт шейпер (215 500 кадров/с — скорость `tbf`), и критерий брифа — (а). Для
  справки: `net.core.wmem_max` на хосте стенда 4 194 304, и запрос 4 MiB дал бы здесь `tb` 8 388 608 (ядро режет до
  `wmem_max` и удваивает). Вывод, не замер: на очереди, чей предел лежит между байтами в полёте при старом и при новом
  буфере, больший буфер превращает ожидание (EAGAIN) в отбросы qdisc (`ENOBUFS`).
- **`PACKET_QDISC_BYPASS` (шаг 4) — не выполним, код не менялся.** В (а) корневая qdisc `rnn-va` — `noqueue` (`tc qdisc
  show`: `qdisc noqueue 0: root`), обходить нечего; в (б) обход снял бы только искусственный шейпер, это не замер.
- Решение по шагам 3 и 4 — за пользователем; он решил сделать оба без замера (ниже). Физический NIC не использовался.
- **Шум под `tbf`.** Почти каждый прогон `U-TX` под `tbf` шумный (CPU вне `--cpus` заняты на 0,06–0,21): поток TX ждёт
  или крутится на повторах, а работа qdisc и пира уходит на CPU 0 и 1. Протокол повторяет такой слот до предела
  30 минут, поэтому сессии (б1) под трассировкой и (б2) остановлены сигналом TERM после 20 и 3 прогонов (снятие штатное,
  `namespaces_left=0`); прогон, начатый до сигнала, в каждой не оценён скриптом. На вопрос об исходе скана шум не
  влияет; для A/B скорости сессии под `tbf` в таком виде не годятся.

**Шаг 2 (`ENOBUFS`), коммит `f692df62`.** `ENOBUFS` при `send`/`sendmmsg` теперь, как EINTR: пауза `min(1 мс,
остаток)` и повтор в дедлайне вызова, затем `WouldBlockUnsent`, fd открыт, ничего не откладывается. Ворота на
`f692df62`: `m_gate`, `l_gate`, `w_gate` — код 0. Стенд под замком стенда, сборка из `git archive` дерева `f692df62` в
свой target-каталог (удалён): `wire_scan` sha256 `200c4ccd…`, `linux_io` `f97a3e70…`, `rmasscan-lab` `ba066cbf…`.

- **Дымовой прогон** в сессии (б1) (`linux_io` коммита `f692df62`): `lab_*` под root — 7 из 7 ok, тест без
  привилегий под `nobody` — ok.
- **(б1), та же очередь `tbf … limit 8kb`, без трассировки:** 3 прогона, оценённых скриптом, и 1 после сигнала
  (его исход сверен по JSON и счётчикам `rnn-va`) — все Completed, код 0, `tx_sent` 4 194 304 = кадрам, ушедшим через
  `rnn-va`, `steady_pps` 215 453–215 515 (скорость `tbf`), `tbf` отбросил 72 434–77 931 кадра за прогон, и каждый из них
  ушёл повтором; `tx_would_block` 0, `tx_errors` 0, `kernel_drops` 0. Что повторы шли через новую ветку `ENOBUFS`, —
  вывод (отбросы `tbf`, ни одного потерянного кадра, нет обрыва), а не наблюдение: новая версия под `perf trace` не
  снималась. База на той же очереди обрывала скан в 2 прогонах из 2: **скан больше не обрывается.** Все прогоны
  шумные (0,118–0,145, «Шум под `tbf`» выше), сессия остановлена сигналом TERM после трёх оценённых прогонов
  (`namespaces_left=0`).
- **Матрица и `--suite rust`** на `f692df62` ((а), команда «Матрица» плана, свой target-каталог, удалён; под замком
  стенда; `wire_scan` и `rmasscan-lab` с теми же sha256, что в сессии). `--suite perf --reps 5`: **40 из 40 VALID**,
  `rust_kernel_drops_per_run` `[0, 0, 0, 0, 0]` на каждой скорости, `rust_rx_incomplete_runs` 0, `would_block` 0, 10
  проверок PASS; медианы `steady_pps` Rust / C: 100,3 / 98,8, 1 006,2 / 1 002,4, 10 136 / 10 043, 100 794 / 102 364.
  `--suite rust`: **145 из 145 PASS**, NOT RUN нет. `rx_overflow`: `Failed(RxLoss { kernel_drops: 15925 })`,
  отправлено 24 661 из 40 000 (`tx_batches` 1 027, `tx_batch_max` 64). `veth_removal`: `Failed(TxError("send: Network
  is down (os error 100)"))` (`tx_errors` 1, `rx_errors` 1), 4 проверки PASS; у задачи 15 тот же случай кончился
  `RxError`: какой поток первым замечает удаление интерфейса — гонка, набор принимает оба исхода, а `ENETDOWN`
  остаётся фатальным. `linux_wire --ignored`: 6 из 6 ok.
- `unsafe_count` 160, как до задачи (новых блоков нет).

**Шаги 3 и 4 по решению пользователя (без замера), коммиты `c1b886ce`, `2ad0b754`.** Пользователь решил сделать оба
подшага, хотя стенд veth их эффект показать не может (выше): TX-сокет просит буфер передачи 4 MiB (`SO_SNDBUF`, отказ
игнорируется, ядро режет до `net.core.wmem_max` и удваивает) и обходит qdisc (`PACKET_QDISC_BYPASS`, отказ
игнорируется). Ворота «ускорение» к ним не применяются; сессия `U-TX` ниже — записанная проверка «без регрессии».
Обход qdisc меняет поведение и вне скорости (README): шейпинг `tc` на интерфейсе скана не действует, исходящие кадры
скана не видят другие AF_PACKET сокеты хоста сканера (tcpdump на интерфейсе скана; свидетель захвата набора стоит на
пире, его это не касается), а буфера qdisc нет, и занятая очередь передачи драйвера приходит как `ENOBUFS` (шаг 2).

- **Проверка опций** (F27): `lab_tx_socket_send_buffer_is_raised` и `lab_tx_socket_bypasses_the_qdisc`
  (`tests/linux_io.rs`) читают опции TX-сокета `getsockopt`. На тестовом коммите `5b6f7af5` (опции ещё не ставятся,
  дымовой прогон стенда S) оба FAILED: TX `SO_SNDBUF` 212 992 при ожидаемых не меньше 8 388 608 (= 2 · min(4 MiB,
  `wmem_max` 4 194 304)), TX `PACKET_QDISC_BYPASS` 0; прочие 7 `lab_*` ok.
- **Ворота на `2ad0b754`:** `m_gate`, `l_gate`, `w_gate` — код 0; `unsafe_count` 160.
- **Сессия стенда S на `2ad0b754`** (`noqueue`, `--smoke --cells tx --distinct`; под замком стенда, ядро 7.0.0-38,
  `taskset -c 2,3`; база `32455401` — ветка до подшагов 3 и 4, `wire_scan` sha256 `200c4ccd…`, тот же файл, что у
  `f692df62`; новая `7af25392…`; `linux_io` `685c5338…`; каждый sha в своём target-каталоге, удалены). Дымовой прогон:
  `lab_*` под root — 9 из 9 ok (с двумя новыми), тест без привилегий под `nobody` — ok. Хост был занят (медиасервер
  и вспышки headless-браузера чужого сервиса): тихое окно перед разогревом и первым прогоном калибровки ждало 864 и
  853 с, семь шумных прогонов записаны и повторены. Калибровка (5 пар ABBA): `steady_pps` медиана 504 061 (497 790–
  509 283), `S_AA` 0,47 %; CPU TX 1 971 нс/кадр (1 952–1 996), `S_AA` 0,39 %; `T` 2 % по обеим; `tx_would_block` 0;
  позиция: второй прогон хуже в 2 парах из 5. A/B (пары 1, 3, 5 — база первой; 2, 4 — новая первой), база / новая,
  `steady_pps`: 506 469 / 510 189, 509 463 / 514 564, 507 148 / 511 813, 512 419 / 511 565, 508 594 / 507 816;
  медианы 508 594 / 511 565, `r` 1,006, 5 из 5 пар не хуже `T`. CPU TX, нс/кадр: 1 959 / 1 946, 1 960 / 1 945,
  1 961 / 1 954, 1 949 / 1 946, 1 957 / 1 954; медианы 1 959 / 1 946, `r` 1,006, 5 из 5. `tx_would_block` 0 везде.
  **Без регрессии: пройдено** по всем трём метрикам (подтверждающий повтор не нужен); ускорения нет (`r` 1,006
  < 1 + `T`), как и ожидалось на veth с `noqueue`.
- **Матрица и `--suite rust` на `2ad0b754`: NOT RUN** — закрыто на итоговом коммите ветки `859d06aa` (ниже, «Задача 18»).

### Задача 18: приёмка ветки (2026-11-24)

При первом прогоне матрицы на `47c80d29` (после слияния `origin/main` с `refactor/rmasscan-native-core`) все 40 ячеек
оказались INVALID с причиной `0 of 3 end markers captured`: с `PACKET_QDISC_BYPASS` (`2ad0b754`) ядро Linux скрывает
исходящие кадры от других `AF_PACKET`-сокетов на том же интерфейсе, поэтому `tcpdump -i veth-b` не видел маркеры
`WIRELAB-END`, которые `rmasscan-lab` отправлял через `open_explicit` с `veth-b`. Коммит `859d06aa` оставил
`PACKET_QDISC_BYPASS` на продуктовом `open_explicit`, добавил за фичей `lab` функцию
`lab_io::open_explicit_visible_to_taps` (на Linux без `PACKET_QDISC_BYPASS`) и перевёл `rmasscan-lab::link::open` на
неё (`unsafe_count` не изменился: 160).

- **Ворота на `859d06aa`** (чистое дерево, `Cargo.lock` и `studio/Cargo.lock` без изменений относительно `origin/main`,
  гигиена диффа чистая, `unsafe_count` 160 против базы 199):
  - Mac: `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`,
    `cargo clippy --locked -p rmasscan-net --all-targets --features lab -- -D warnings`, `cargo test --locked --workspace`
    (на `47c80d29`) и `rmasscan-net`/`rmasscan-lab`/`lab_io`/`wire_scan` (на `859d06aa`) — код 0.
  - Studio (без правок): `cargo check --locked` и `cargo xtask test` — код 0.
  - Linux-хост стенда: `l_gate` (все 5 шагов на `859d06aa`) и `cargo test --locked --workspace` (на `47c80d29`) — код 0.
  - Windows VM: `w_gate` на `859d06aa` — код 0 (431 + 16 тестов `rmasscan-net`, 31 `wire_scan`); на `47c80d29` также
    пройдены тесты всех остальных крейтов workspace (кроме `rust_only::the_tracked_tree_has_no_interpreted_programs`,
    который в `git archive` без `.git` на Windows сравнивает пути с `/` вместо `\`).
- **Матрица 4×5 и `--suite rust` на `859d06aa`** (Linux-хост стенда, свой target-каталог, удалён после; `wire_scan`
  sha256 `d80dcaab…`, `rmasscan-lab` `bbd6bc44…`, `linux_io` `68ec812f…`):
  - `--suite perf --reps 5`: **40 из 40 VALID**, 10 из 10 PASS, 0 FAIL, 0 NOT RUN; `rust_kernel_drops_per_run`
    `[0, 0, 0, 0, 0]` на каждой скорости, `rust_rx_incomplete_runs` 0, `would_block` 0; медианы `steady_pps` Rust / C:
    101,6 / 99,1, 1 001,0 / 996,8, 10 148,6 / 10 055,2, 100 893,4 / 100 568,7.
  - `--suite rust`: **145 из 145 PASS**, 0 FAIL, 0 NOT RUN.
  - `linux_wire --ignored`: **6 из 6 ok**.
- **Сессия стенда S на `859d06aa`** (`noqueue`, `taskset -c 2,3`, ядро 7.0.0-38, `--smoke --cells tx,rx --pairs 5 --distinct
  --oracle`; sha256 `stand-s.sh` `f8c4ec0b…`). Первая попытка против `27015f52` (старый harness, ~20 с на прогон) упёрлась
  в 1800-секундный предел шумных повторов из-за вспышек фонового `chrome-headless` на общем хосте; итоговая сессия снята
  против **`03448d8c`** (та же кодовая база TX/RX, что у `a275ea9e`, после отката задачи 2, плюс P5 и исправленный harness
  `6bc3ee59`, `wire_scan` sha256 `614c6001…`):
  - **Дымовой прогон**: `lab_*` под root — **9 из 9 ok** (включая оба теста F27 `SO_SNDBUF` и `PACKET_QDISC_BYPASS`),
    тест без привилегий под `nobody` — **1 из 1 ok**.
  - **`U-TX`** (11 шумных прогонов повторены; все 5 пар A/B годны):
    - `steady_pps`: база медиана **352 628** (350 140–361 104) → новая **572 509** (568 620–573 871), `r` **1,624**
      (+62,4 %, 5 из 5 пар, **ускорение: пройдено**; итоговый прирост ветки вместе со слитым `refactor/rmasscan-native-core`).
    - CPU TX: база **2 792 нс/кадр** (2 724–2 816) → новая **1 744 нс/кадр** (1 739–1 751), `r` **1,601** (−1 048 нс/кадр,
      5 из 5 пар, **ускорение: пройдено**).
    - `tx_would_block`: 0 → 0 (5 из 5 пар).
    - **C-оракул** (отдельная серия, 5 прогонов `U-TX`, 4 202 496 кадров): 23,67–24,68 с (медиана 23,92 с, ≈175,7 тыс. pps
      по стене); Rust `859d06aa` быстрее в ≈3,26 раза на том же стенде.
  - **`U-RX`**: калибровка базы выбрала `R_RX = 300 000` (медиана базы 5 768 нс/кадр, `S_AA` 0,62 %). На `300 000` pps
    2 из 5 прогонов новой версии годны (**4 354** и **4 488 нс/кадр** против 5 532–5 710 у базы, −21 %), а 3 из 5 получили
    `RxLoss` (380–2 347 drops) из-за более плотных 64-кадровых пачек `sendmmsg` + `native-core` на 2 общих ядрах veth;
    C-оракул на 300 000 pps во всех 5 прогонах упёрся в таймаут 45 с (`rc=124`). На лестнице `200 000 → 50 000` pps новая
    версия без потерь и стабильно дешевле по CPU RX на кадр: `200 000` — 6 148 → **4 834** (−21,4 %), `150 000` — 5 987 →
    **4 270** (−28,7 %), `100 000` — 4 800 → **3 398** (−29,2 %), `75 000` — 4 625 → **3 720** (−19,6 %), `50 000` — 5 039 →
    **4 098** (−18,7 %).
- **Очистка (Step 5):** временные деревья `~/rnn`, `/tmp/rnn-target`, `~/rnn-target-*`, `~/rnn-gate-*`, `/tmp/rmasscan-task18-*`
  на хосте стенда, временные `rnn-*` в Windows VM и `CARGO_TARGET_DIR` на Mac удалены; `namespaces_left=0`, своих фоновых
  процессов нет.

### microbench (ranking only)

`adapter_hot_path_two_threads` (`#[ignore]`, по одному в тестах каждого адаптера: `linux::tests`,
`macos::tests::adapter_tests`, `windows::tests::adapter_tests`): шов без замков (отправка принимает всё, приём копирует
заготовленный 60-байтный кадр; у Windows горячие экспорты `pcap_sendpacket`/`pcap_next_ex` подменены, открытие идёт
через сценарную таблицу), потоки TX и RX стартуют через `Barrier`, по 1 000 000 вызовов, печать нс/кадр каждого
потока. Запуск `cargo test --locked --release -p rmasscan-net adapter_hot_path -- --ignored --nocapture
--test-threads=1` (на Mac — `run LOG …`, на хосте — `l_cargo LOG SHA test …` с теми же аргументами); без
`--test-threads=1` бенчи разных адаптеров идут одновременно и мешают друг другу. Числа только ранжируют:
результат зависит от того, куда планировщик кладёт потоки TX и RX относительно друг друга (их счётчики делят строки
кэша, это цель задачи 2), и между запусками на одной машине меняется в разы. Числа Linux-хоста стенда (бенч
`linux` идёт только там) — в заметках задачи. Mac (aarch64), коммит `27015f52`, нс/кадр, TX / RX, мин–макс трёх
запусков:

| запуск | macos (шов) | windows (шов) |
|---|---|---|
| `--test-threads=1` | 16,8–17,0 / 20,3–20,4 | 34,9–66,5 / 19,1–62,1 |
| параллельно (без `--test-threads=1`) | 18,4–72,8 / 21,8–74,2 | 36,8–85,1 / 20,7–76,7 |

Задача 2, `--test-threads=1`, нс/кадр, TX / RX, мин–макс; база `36725aa2` против `c7f2c726` (счётчики TX и RX на
разных строках кэша, запись `store(load + n)` вместо `fetch_add`). Mac (aarch64): 6 запусков базы и 6 запусков
новой. Хост стенда (Intel Pentium Silver, бенч `linux`): 3 запуска каждой версии, чередование. Числа только ранжируют,
не ворота:

| версия | Mac macos (шов) | хост linux (шов) |
|---|---|---|
| база `36725aa2` | 18,2–18,5 / 21,7–22,0 (один выброс 58,1 / 59,2) | 101,5–123,0 / 101,5–123,0 |
| новая `c7f2c726` | 15,9–16,5 / 19,2–19,9 | 91,8–102,7 / 91,7–102,7 |

На хосте TX и RX совпадают с точностью 0,1 нс в каждом запуске, поэтому бенч, скорее всего, меряет общий предел (планировщик, `Barrier`), а не независимые потоки: строка хоста слабее строки Mac.

Windows (шов, запуск на Mac, `--test-threads=1`, 5 запусков каждой версии, чередование), нс/кадр TX / RX: база `36725aa2`
37,9–68,1 / 20,7–66,4 (три запуска из пяти с выбросами 62–68); новая `c7f2c726` 35,1–36,1 / 18,2–18,3.

### Текст скрипта стенда S (`stand-s.sh`)

<!-- stand-s.sh begin -->
```bash
#!/usr/bin/env bash
# Stand S of the rmasscan-net phase-1 plan (rmasscan/BENCHMARKS.md, «rmasscan-net: нативный Rust, фаза 1 (Linux-стенд)»).
# One session = one bring-up of the stand. Sealed by the rules of scripts/wire-lab.sh: namespaces rnn-a (scanner)
# and rnn-b (peer), one veth pair rnn-va/rnn-vb created inside rnn-a with the peer end moved straight into rnn-b;
# no uplink, bridge, NAT or default route; IPv6 off; ip_forward 0; the seal is checked by `rmasscan-lab capture
# isolation`. Every scanner run is pinned with taskset and bounded by timeout. Root only: sudo -n bash stand-s.sh ...
# The host is shared: before every run the stand waits for a quiet host (the CPUs outside --cpus idle for QUIET_S s,
# 1-minute load below LOAD_MAX; at most QUIET_MAX_S s, else the session is not valid), and a U-TX run during which the
# CPUs outside --cpus were busier than RUN_BUSY_TX is noisy: recorded, never counted, and its slot repeats if noise is
# its only fault (a slot still noisy after QUIET_MAX_S s ends the session as not valid).
#
#   --out DIR      session directory (must not exist): runs.jsonl, runs/, summary.json, isolation.json, smoke-*.log
#   --lab-bin BIN  rmasscan-lab (capture isolation)
#   --cpus SET     taskset CPU set of every scanner run (default 2,3; one set per session; must leave a CPU out)
#   --qdisc SPEC   root qdisc of rnn-va: noqueue (default, as the matrix) or a tc spec ("tbf rate 1gbit burst 64kb latency 50ms")
#   --smoke BIN    adapter smoke run first: the linux_io test binary, lab_* as root, then the unprivileged test as nobody
#   --base BIN     wire_scan of the base commit: one warm-up run (never counted), then calibration "base vs base" of
#                  each cell (U-RX: picks R_RX)
#   --new BIN      wire_scan of the task commit: paired A/B after the calibration, then the U-RX reference ladder
#   --cells LIST   tx,rx (default), tx or rx
#   --pairs N      pairs per series (default 5); pair i runs in ABBA order: odd i base-first, even i new-first
#   --distinct     base and new come from different trees: equal sha256 of the two binaries = FATAL (stale build)
#   --perf-stat N  after A/B: N more runs of each version (ABBA, series "perf", never in the gate statistics) under
#                  perf stat -x, -e instructions:u,cycles:u; summary: user-space instructions and cycles per sent frame
#   --oracle BIN   C masscan: one reference series per cell after A/B (never a gate)
set -euo pipefail
export LC_ALL=C

OUT=""; LAB_BIN=""; CPUS=2,3; QDISC=noqueue; SMOKE=""; BASE=""; NEW=""; CELLS=tx,rx; PAIRS=5; ORACLE=""; DISTINCT=0; PERFSTAT=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2 ;;
    --lab-bin) LAB_BIN=$2; shift 2 ;;
    --cpus) CPUS=$2; shift 2 ;;
    --qdisc) QDISC=$2; shift 2 ;;
    --smoke) SMOKE=$2; shift 2 ;;
    --base) BASE=$2; shift 2 ;;
    --new) NEW=$2; shift 2 ;;
    --cells) CELLS=$2; shift 2 ;;
    --pairs) PAIRS=$2; shift 2 ;;
    --oracle) ORACLE=$2; shift 2 ;;
    --distinct) DISTINCT=1; shift ;;
    --perf-stat) PERFSTAT=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 64 ;;
  esac
done
FATAL_LOG=""   # this session's session.log once it created --out (never the log of an earlier session)
fatal() { echo "FATAL: $*" >&2; [ -z "$FATAL_LOG" ] || { echo "[stand-s] FATAL: $*" >>"$FATAL_LOG"; } 2>/dev/null || true; exit 2; }
[ "$(uname -s)" = Linux ] || fatal "Linux only"
[ "$(id -u)" = 0 ] || fatal "run as root (sudo -n bash $0 ...)"
[ -n "$OUT" ] && [ -x "$LAB_BIN" ] || fatal "--out and an executable --lab-bin are required"
[ ! -e "$OUT" ] || fatal "$OUT exists: every session gets a new --out"
[ -n "$NEW" ] && [ -z "$BASE" ] && fatal "--new needs --base"
for b in "$SMOKE" "$BASE" "$NEW" "$ORACLE"; do [ -z "$b" ] || [ -x "$b" ] || fatal "not executable: $b"; done
if [ "$PERFSTAT" != 0 ]; then
  [ -n "$NEW" ] || fatal "--perf-stat needs --new"
  command -v perf >/dev/null || fatal "missing perf"
fi
if [ "$DISTINCT" = 1 ]; then
  [ -n "$NEW" ] || fatal "--distinct needs --new"
  [ "$(sha256sum <"$BASE")" != "$(sha256sum <"$NEW")" ] || fatal "--distinct: base and new binaries are identical (stale build)"
fi
case ",$CELLS," in *,tx,*|*,rx,*) ;; *) fatal "--cells must name tx and/or rx" ;; esac
for t in ip tc ethtool taskset timeout python3 setpriv; do command -v "$t" >/dev/null || fatal "missing $t"; done
for ns in rnn-a rnn-b; do [ ! -e "/run/netns/$ns" ] || fatal "namespace $ns exists: another stand is up or an old one was not torn down"; done
mkdir -p "$OUT/runs"; OUT=$(readlink -f "$OUT"); FATAL_LOG=$OUT/session.log
log() { echo "[stand-s] $*" | tee -a "$OUT/session.log"; }

# ---- the cells (fixed; the text in BENCHMARKS.md names the same values) --------------------------------------
NS_A=rnn-a; NS_B=rnn-b; IF_A=rnn-va; IF_B=rnn-vb
MAC_A=02:aa:00:00:00:01; MAC_B=02:aa:00:00:00:02; IP_A=10.200.0.1; IP_ADAPTER=10.200.0.200   # outside the peer range
SCAN=(--iface "$IF_A" --src-ip "$IP_ADAPTER" --src-mac "$MAC_A" --router-mac "$MAC_B" --seed 1 --source-port 40000 --wait 1)
TX_RATE=100000000; TX_TARGETS=10.200.0.0/16; TX_PORTS=1-64; TX_PROBES=4194304; TX_EXPECT=20
RX_TARGETS=10.200.0.2-10.200.0.129; RX_LADDER="400000 300000 200000 150000 100000 75000 50000"
rx_ports() { echo $(( (11 * $1 + 127) / 128 )); }   # P = ceil(11 * R_RX / 128): >= 10 s steady plus the ramp

# ---- quiet host (BENCHMARKS.md, «Позиционный эффект стенда»): other services share the host -------------------
LOAD_MAX=3.0       # the 1-minute load average before a run is below this (own U-RX runs reach ~2.6)
QUIET_S=5          # quiet window: the CPUs outside --cpus, measured over QUIET_S seconds ...
QUIET_BUSY=0.05    # ... are at most this busy (fraction of their time) right before a run
QUIET_MAX_S=1800   # waiting and noisy repeats of one run slot end after 30 min: the session is not valid
QUIET_BEAT_S=60    # while it waits, the quiet window logs a heartbeat line this often
RUN_BUSY_TX=0.05   # U-TX: a run during which the CPUs outside --cpus were busier than this is noisy and repeats
OTHER_CPUS=$(python3 -c 'import sys
want = set()
for part in sys.argv[1].split(","):
    a, _, b = part.partition("-"); want.update(range(int(a), int(b or a) + 1))
print(",".join(str(c) for c in range(int(sys.argv[2])) if c not in want))' "$CPUS" "$(nproc --all)")
[ -n "$OTHER_CPUS" ] || fatal "--cpus $CPUS leaves no CPU out: the quiet window watches the CPUs the scanner does not use"
other_ticks() {  # "busy total" jiffies of the CPUs outside --cpus (busy = all but idle and iowait)
  awk -v set=",$OTHER_CPUS," '/^cpu[0-9]/ { c = substr($1, 4); if (index(set, "," c ",")) {
    t += $2 + $3 + $4 + $5 + $6 + $7 + $8 + $9; i += $5 + $6 } } END { print t - i, t }' /proc/stat
}
busy_of() { awk -v a="$1" -v b="$2" 'BEGIN { split(a, x, " "); split(b, y, " "); t = y[2] - x[2]; printf "%.4f\n", (t > 0 ? (y[1] - x[1]) / t : 0) }'; }
load1() { cut -d' ' -f1 /proc/loadavg; }
pkg_throttle() { cat /sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count 2>/dev/null || echo -1; }
pkg_temp() { local z; for z in /sys/class/thermal/thermal_zone*; do
  [ "$(cat "$z/type" 2>/dev/null)" = x86_pkg_temp ] && { cat "$z/temp" 2>/dev/null || echo -1; return 0; }; done; echo -1; }
quiet_wait() {  # quiet_wait SLOT_START : prints "busy load waited_s" of the quiet window; non-zero once SLOT_START + QUIET_MAX_S passed;
                # a heartbeat goes to stderr and session.log every QUIET_BEAT_S s of waiting (stdout is the caller's capture)
  local a b f l w0=$SECONDS beat=$SECONDS
  while :; do
    a=$(other_ticks); sleep "$QUIET_S"; b=$(other_ticks); f=$(busy_of "$a" "$b"); l=$(load1)
    awk -v f="$f" -v l="$l" -v m="$QUIET_BUSY" -v lm="$LOAD_MAX" 'BEGIN { exit !(f ~ /^[0-9.]+$/ && l ~ /^[0-9.]+$/ && f <= m && l < lm) }' && { echo "$f $l $((SECONDS - w0))"; return 0; }
    [ $((SECONDS - $1)) -lt "$QUIET_MAX_S" ] || { echo "$f $l $((SECONDS - w0))"; return 1; }
    if [ $((SECONDS - beat)) -ge "$QUIET_BEAT_S" ]; then
      beat=$SECONDS
      echo "[stand-s] quiet window: waiting $((SECONDS - w0))s (slot $((SECONDS - $1))s of ${QUIET_MAX_S}s): CPUs $OTHER_CPUS busy $f, load1 $l" \
        | tee -a "$OUT/session.log" >&2
    fi
  done
}

# ---- topology ----------------------------------------------------------------------------------------------
cleanup() {
  local rc=$?
  trap - EXIT INT TERM HUP
  set +e
  ip netns del "$NS_A" 2>/dev/null; ip netns del "$NS_B" 2>/dev/null
  local left; left=$(ip netns list | grep -cE "^rnn-(a|b)( |\$)")
  [ -n "${SUDO_UID:-}" ] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$OUT" 2>/dev/null
  echo "[stand-s] teardown: rc=$rc namespaces_left=$left" | tee -a "$OUT/session.log"
  [ "$rc" = 0 ] && [ "$left" != 0 ] && rc=1
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
ip -o link | awk -F': ' '{print $2}' | sort >"$OUT/host-links-before.txt"
ip netns add "$NS_A"; ip netns add "$NS_B"
ip -n "$NS_A" link add "$IF_A" type veth peer name "$IF_B" netns "$NS_B"
for ns in "$NS_A" "$NS_B"; do
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 net.ipv4.ip_forward=0
done
ip netns exec "$NS_A" sysctl -qw "net.ipv6.conf.$IF_A.disable_ipv6=1"
ip netns exec "$NS_B" sysctl -qw "net.ipv6.conf.$IF_B.disable_ipv6=1"
ip -n "$NS_A" link set "$IF_A" address "$MAC_A"
ip -n "$NS_B" link set "$IF_B" address "$MAC_B"
ip -n "$NS_A" addr add "$IP_A/24" dev "$IF_A"              # the adapter IP is assigned to nothing
for i in $(seq 2 129); do echo "addr add 10.200.0.$i/24 dev $IF_B"; done | ip -n "$NS_B" -batch -   # no listeners: RST
ip -n "$NS_B" neigh add "$IP_ADAPTER" lladdr "$MAC_A" dev "$IF_B" nud permanent   # no ARP on the lab wire
for ns in "$NS_A" "$NS_B"; do ip -n "$ns" link set lo up; done
ip -n "$NS_A" link set "$IF_A" up; ip -n "$NS_B" link set "$IF_B" up
# veth hands CHECKSUM_PARTIAL frames to AF_PACKET readers; the engine verifies checksums (as in wire-lab.sh)
ip netns exec "$NS_A" ethtool -K "$IF_A" tx off >/dev/null; ip netns exec "$NS_B" ethtool -K "$IF_B" tx off >/dev/null
[ "$QDISC" = noqueue ] || ip netns exec "$NS_A" tc qdisc replace dev "$IF_A" root $QDISC
for ns in "$NS_A" "$NS_B"; do
  [ -z "$(ip -n "$ns" route show default)" ] || fatal "$ns has a default route"
  ! ip netns exec "$ns" ip route get 8.8.8.8 >/dev/null 2>&1 || fatal "$ns can route to 8.8.8.8"
done
"$LAB_BIN" capture isolation --out "$OUT/isolation.json" --ns-a "$NS_A" --ns-b "$NS_B" --host-links-before "$OUT/host-links-before.txt"
{ echo "kernel $(uname -r); cpus $CPUS of $(nproc); qdisc $QDISC"
  echo "quiet host: CPUs $OTHER_CPUS at most $QUIET_BUSY busy over ${QUIET_S}s, load1 < $LOAD_MAX, max ${QUIET_MAX_S}s; U-TX noisy above $RUN_BUSY_TX (repeated only if noise is the sole fault)"
  ip netns exec "$NS_A" tc qdisc show dev "$IF_A"
  for b in "$BASE" "$NEW"; do [ -z "$b" ] || echo "$(sha256sum "$b" | cut -c1-16) $b"; done; } >"$OUT/stand.txt"
log "stand up: $(head -n1 "$OUT/stand.txt")"

# ---- smoke run of the adapter --------------------------------------------------------------------------------
libtest_ok() {  # every `running N tests` has its `test result:` and N >= 1 in total
  local ran res n
  ran=$(grep -cE '^running [0-9]+ tests?$' "$1" || true); res=$(grep -cE '^test result: ' "$1" || true)
  n=$(grep -E '^running [0-9]+ tests?$' "$1" | awk '{s+=$2} END {print s+0}')
  [ "$ran" -ge 1 ] && [ "$ran" = "$res" ] && [ "$n" -ge 1 ]
}
if [ -n "$SMOKE" ]; then
  LAB_ENV=(RMASSCAN_LAB_IFACE="$IF_A" RMASSCAN_LAB_IP="$IP_ADAPTER" RMASSCAN_LAB_MAC="$MAC_A" RMASSCAN_LAB_PEER_MAC="$MAC_B")
  rc=0; ip netns exec "$NS_A" env "${LAB_ENV[@]}" timeout -k 10 600 "$SMOKE" --ignored --test-threads=1 \
    --skip lab_open_without_privilege_is_permission_denied lab_ >"$OUT/smoke-root.log" 2>&1 || rc=$?
  { [ "$rc" = 0 ] && libtest_ok "$OUT/smoke-root.log"; } || fatal "smoke (root) failed rc=$rc: $OUT/smoke-root.log"
  rc=0; ip netns exec "$NS_A" setpriv --reuid=nobody --regid=nogroup --clear-groups env "${LAB_ENV[@]}" \
    timeout -k 10 600 "$SMOKE" --ignored --exact lab_open_without_privilege_is_permission_denied >"$OUT/smoke-nobody.log" 2>&1 || rc=$?
  { [ "$rc" = 0 ] && libtest_ok "$OUT/smoke-nobody.log"; } || fatal "smoke (nobody) failed rc=$rc: $OUT/smoke-nobody.log"
  log "smoke: $(grep -hE '^test result: ' "$OUT/smoke-root.log" "$OUT/smoke-nobody.log" | tr '\n' ' ')"
fi

# ---- one run -------------------------------------------------------------------------------------------------
IDX=0
vb_rx() { ip -n "$NS_B" -s -j link show "$IF_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["stats64"]["rx"]["packets"])'; }
judge() {  # judge FILE CELL VERSION SERIES PAIR RATE PROBES RC VB_DELTA SECONDS ATTEMPT QUIET RUN_BUSY LOAD1_AFTER THROTTLE TEMP0 TEMP1
           # : one JSON line to runs.jsonl, a short line to stdout
  python3 - "$@" "$RUN_BUSY_TX" "$OUT/runs.jsonl" <<'PY'
import json, sys
(path, cell, version, series, pair, rate, probes, rc, delta, secs, attempt, quiet, run_busy, load1_after, throttle,
 temp0, temp1, run_busy_tx, sink) = sys.argv[1:]
def num(x, kind=int):  # host readings (throttle count, temperature) are records, never a reason for the judge to fail
    try:
        return kind(x)
    except ValueError:
        return -1
rec = {"cell": cell, "version": version, "series": series, "pair": int(pair), "rate": int(rate),
       "probes": int(probes), "rc": int(rc), "vb_rx_delta": int(delta), "seconds": float(secs),
       "file": path.rsplit("/", 1)[-1], "attempt": int(attempt), "quiet_busy": float(quiet.split()[0]),
       "load1_before": float(quiet.split()[1]), "quiet_wait_s": int(quiet.split()[2]), "load1_after": float(load1_after), "other_busy": float(run_busy),
       "pkg_throttle": num(throttle), "pkg_temp_c": [num(temp0) / 1000, num(temp1) / 1000]}
why = []
if version != "oracle" and cell == "tx" and rec["other_busy"] > float(run_busy_tx):
    why.append(f"noisy: CPUs outside the scanner set {rec['other_busy']:.3f} busy > {run_busy_tx}")
    rec["noisy"] = True
if rec["rc"] in (124, 137):
    why.append("timeout")
try:
    j = json.load(open(path))
    net, w = j["net"], j["workers"]
    rec.update(reason=j["reason"], tx_sent=net["tx_sent"], rx_packets=net["rx_packets"],
               tx_would_block=net["tx_would_block"], kernel_drops=j["rx_health"]["kernel_drops"],
               reply_unique=j["reply_unique"], steady_pps=j["timing"]["steady_pps"],
               tx_cpu_ns=w.get("tx_cpu_ns"), rx_cpu_ns=w.get("rx_cpu_ns"))
except Exception as e:  # no JSON, a failure JSON or a missing field: never a valid run
    why.append(f"no summary JSON ({type(e).__name__}: {e})")
    j = None
if j is not None and version != "oracle":
    if rec["reason"] != "Completed": why.append(f"reason {rec['reason']}")
    if rec["rc"] != 0: why.append(f"exit {rec['rc']}")
    if not rec["tx_cpu_ns"] or not rec["rx_cpu_ns"]: why.append("engine thread CPU null or 0")
    if rec["kernel_drops"] != 0: why.append(f"kernel_drops {rec['kernel_drops']}")
    if cell == "tx":
        if rec["tx_sent"] != rec["probes"]: why.append(f"tx_sent {rec['tx_sent']} != {rec['probes']}")
        if rec["vb_rx_delta"] < rec["tx_sent"]: why.append(f"peer rx {rec['vb_rx_delta']} < tx_sent")
        if not why:
            rec["metrics"] = {"steady_pps": rec["steady_pps"],
                              "tx_cpu_ns_per_frame": rec["tx_cpu_ns"] / rec["tx_sent"],
                              "tx_would_block": rec["tx_would_block"]}
    else:
        if rec["reply_unique"] < rec["probes"]: why.append(f"reply_unique {rec['reply_unique']} < {rec['probes']}")
        if not why:
            rec["metrics"] = {"rx_cpu_ns_per_frame": rec["rx_cpu_ns"] / rec["rx_packets"]}
rec["valid"] = version != "oracle" and not why
rec["repeat"] = bool(rec.get("noisy")) and len(why) == 1   # the slot repeats only when noise is the sole fault
rec["invalid_why"] = why
open(sink, "a").write(json.dumps(rec) + "\n")
m = " ".join(f"{k}={v:.1f}" for k, v in rec.get("metrics", {}).items()) + f" other_busy={rec['other_busy']:.3f} load1={rec['load1_before']} waited={rec['quiet_wait_s']}s"
print(f"{rec['file']}: {'VALID' if rec['valid'] else ('REFERENCE' if version == 'oracle' else 'INVALID')} {m} {'; '.join(why)}")
PY
}
run_u() {  # run_u CELL VERSION SERIES PAIR BIN RATE : one run slot of cell U (a U-TX run whose only fault is noise repeats)
  local cell=$1 version=$2 series=$3 pair=$4 bin=$5 rate=$6 targets ports probes expect f rc v0 v1 t0 t1 pre slot=$SECONDS attempt=0
  local q o0 o1 th0 th1 tp0 tp1
  if [ "$cell" = tx ]; then targets=$TX_TARGETS; ports=$TX_PORTS; probes=$TX_PROBES; expect=$TX_EXPECT
  else ports=1-$(rx_ports "$rate"); targets=$RX_TARGETS; probes=$((128 * $(rx_ports "$rate"))); expect=$(( probes / rate + 4 )); fi
  while :; do
  attempt=$((attempt + 1)); rc=0; pre=()
  IDX=$((IDX + 1)); f="$OUT/runs/$(printf %03d "$IDX")-$cell-$series-$version-$rate.json"
  [ "$series" = perf ] && pre=(perf stat -x, -e instructions:u,cycles:u -o "$f.perf" --)
  # the quiet window (>= QUIET_S s) also lets the previous run's tail (replies, backlog) end before the next starts
  q=$(quiet_wait "$slot") || fatal "host not quiet for ${QUIET_MAX_S}s before a run (CPUs $OTHER_CPUS busy, load1, waited: $q): the session is not valid"
  th0=$(pkg_throttle); tp0=$(pkg_temp); o0=$(other_ticks)
  v0=$(vb_rx); t0=$(date +%s.%N)
  if [ "$version" = oracle ]; then
    timeout -k 10 $((3 * expect)) ip netns exec "$NS_A" taskset -c "$CPUS" "$bin" "$targets" -p"$ports" \
      --rate "$rate" --interface "$IF_A" --adapter-ip "$IP_ADAPTER" --adapter-mac "$MAC_A" \
      --router-mac "$MAC_B" --source-port 40000 --seed 1 --wait 1 >"$f.out" 2>"$f.err" || rc=$?
    printf '{"reason":"oracle","net":{"tx_sent":null,"rx_packets":null,"tx_would_block":null},"rx_health":{"kernel_drops":null},"reply_unique":null,"timing":{"steady_pps":null},"workers":{}}\n' >"$f"
  else
    timeout -k 10 $((3 * expect)) ip netns exec "$NS_A" taskset -c "$CPUS" "${pre[@]}" "$bin" "${SCAN[@]}" \
      --rate "$rate" --targets "$targets" --ports "$ports" 2>"$f.err" \
      | sed -E 's/"replies":\[[^]]*\]/"replies":"(dropped by stand-s)"/' >"$f" || rc=${PIPESTATUS[0]}
  fi
  t1=$(date +%s.%N); v1=$(vb_rx); o1=$(other_ticks); th1=$(pkg_throttle); tp1=$(pkg_temp)
  judge "$f" "$cell" "$version" "$series" "$pair" "$rate" "$probes" "$rc" "$((v1 - v0))" "$(python3 -c "print(round($t1 - $t0, 3))")" \
    "$attempt" "$q" "$(busy_of "$o0" "$o1")" "$(load1)" "$((th1 - th0))" "$tp0" "$tp1" | tee -a "$OUT/session.log"
  [ "$(repeat_of)" = 1 ] && [ "$series" != warmup ] || break
  [ $((SECONDS - slot)) -lt "$QUIET_MAX_S" ] \
    || fatal "$cell $series $version pair $pair: the run slot stayed noisy for ${QUIET_MAX_S}s: the session is not valid"
  log "noisy run: the slot repeats after the next quiet window"
  done
}
abba() { if [ $(( $1 % 2 )) = 1 ]; then echo "$2 $3"; else echo "$3 $2"; fi; }   # abba PAIR A B : odd A B, even B A
valid_of() { python3 -c 'import json,sys; print("1" if json.loads(open(sys.argv[1]).read().splitlines()[-1])["valid"] else "0")' "$OUT/runs.jsonl"; }
repeat_of() { python3 -c 'import json,sys; print("1" if json.loads(open(sys.argv[1]).read().splitlines()[-1]).get("repeat") else "0")' "$OUT/runs.jsonl"; }

# ---- the session: calibration, A/B, reference ladder, oracle ------------------------------------------------
RRX=""
if [ -n "$BASE" ]; then
  for cell in tx rx; do
    case ",$CELLS," in *",$cell,"*) ;; *) continue ;; esac
    # warm-up: the first run after an idle host has the whole package power budget (faster); never counted
    if [ "$cell" = tx ]; then run_u tx base warmup 0 "$BASE" "$TX_RATE"; else run_u rx base warmup 0 "$BASE" "${RX_LADDER%% *}"; fi
    if [ "$cell" = tx ]; then
      for p in $(seq 1 "$PAIRS"); do for v in $(abba "$p" base1 base2); do
        run_u tx "$v" cal "$p" "$BASE" "$TX_RATE"
        [ "$(valid_of)" = 1 ] || fatal "U-TX calibration run INVALID: the session is not valid (start a new session)"
      done; done
    else
      for r in $RX_LADDER; do
        ok=1
        for p in $(seq 1 "$PAIRS"); do for v in $(abba "$p" base1 base2); do
          [ "$ok" = 1 ] || continue
          run_u rx "$v" cal "$p" "$BASE" "$r"; [ "$(valid_of)" = 1 ] || ok=0
        done; done
        if [ "$ok" = 1 ]; then RRX=$r; break; fi
        log "U-RX calibration at $r pps has an INVALID base run: one step down the ladder"
      done
      [ -n "$RRX" ] || fatal "U-RX: no ladder step with every calibration run valid"
      log "U-RX: R_RX = $RRX pps (ports 1-$(rx_ports "$RRX"))"
    fi
  done
fi
if [ -n "$NEW" ]; then
  for cell in tx rx; do
    case ",$CELLS," in *",$cell,"*) ;; *) continue ;; esac
    rate=$TX_RATE; [ "$cell" = tx ] || rate=$RRX
    for p in $(seq 1 "$PAIRS"); do for v in $(abba "$p" base new); do
      if [ "$v" = base ]; then run_u "$cell" base ab "$p" "$BASE" "$rate"; else run_u "$cell" new ab "$p" "$NEW" "$rate"; fi
    done; done
  done
  case ",$CELLS," in *,rx,*)
    for r in $RX_LADDER; do run_u rx base ladder 0 "$BASE" "$r"; run_u rx new ladder 0 "$NEW" "$r"; done ;; esac
  for cell in tx rx; do
    case ",$CELLS," in *",$cell,"*) ;; *) continue ;; esac
    rate=$TX_RATE; [ "$cell" = tx ] || rate=$RRX
    for p in $(seq 1 "$PERFSTAT"); do for v in $(abba "$p" base new); do
      if [ "$v" = base ]; then run_u "$cell" base perf "$p" "$BASE" "$rate"; else run_u "$cell" new perf "$p" "$NEW" "$rate"; fi
    done; done
  done
fi
if [ -n "$ORACLE" ]; then
  [ ! -e /etc/masscan/masscan.conf ] || fatal "/etc/masscan/masscan.conf exists: the oracle would read it"
  case ",$CELLS," in *,tx,*) for p in $(seq 1 "$PAIRS"); do run_u tx oracle oracle "$p" "$ORACLE" "$TX_RATE"; done ;; esac
  case ",$CELLS," in *,rx,*) for p in $(seq 1 "$PAIRS"); do run_u rx oracle oracle "$p" "$ORACLE" "${RRX:-100000}"; done ;; esac
fi

# ---- statistics ----------------------------------------------------------------------------------------------
[ -s "$OUT/runs.jsonl" ] || { log "no cell runs requested"; exit 0; }
python3 - "$OUT/runs.jsonl" "$OUT/summary.json" "${RRX:-}" <<'PY' | tee -a "$OUT/session.log"
import json, statistics, sys
runs = [json.loads(l) for l in open(sys.argv[1])]
rrx = int(sys.argv[3]) if sys.argv[3] else None
HIGHER = {"steady_pps"}   # every other metric: lower is better
def better_ratio(metric, new, base):
    """new relative to base in the direction "better" (1.0 = equal, > 1 better)."""
    if new == base: return 1.0
    if metric in HIGHER: return new / base if base else float("inf")
    return base / new if new else float("inf")
out = {"r_rx": rrx, "cells": {}}
for cell in ("tx", "rx"):
    rate = None if cell == "tx" else rrx
    cal = [r for r in runs if r["cell"] == cell and r["series"] == "cal" and r["valid"] and (rate is None or r["rate"] == rate)]
    if not cal: continue
    c = out["cells"][cell] = {"rate": cal[0]["rate"], "metrics": {}}
    for m in cal[0]["metrics"]:
        a = [r["metrics"][m] for r in cal if r["version"] == "base1"]
        b = [r["metrics"][m] for r in cal if r["version"] == "base2"]
        allv = a + b
        med = statistics.median(allv)
        s_aa = abs(statistics.median(a) - statistics.median(b)) / med if med else 0.0
        t = max(0.02, s_aa)
        e = c["metrics"][m] = {"cal_median": med, "cal_min": min(allv), "cal_max": max(allv),
                               "median_1": statistics.median(a), "median_2": statistics.median(b),
                               "S_AA": s_aa, "T": t}
        # position check: per calibration pair, the second run (run order) over the first
        q, worse = [], 0
        for p in sorted({r["pair"] for r in cal}):
            two = sorted((r for r in cal if r["pair"] == p), key=lambda r: r["file"])
            if len(two) != 2: continue
            x, y = two[0]["metrics"][m], two[1]["metrics"][m]
            q.append(1.0 if x == y else (y / x if x else float("inf")))
            worse += better_ratio(m, y, x) < 1
        if q:
            e["position"] = {"pairs": len(q), "second_worse": worse, "median_second_over_first": statistics.median(q),
                             "second_over_first": q}
        ab = [r for r in runs if r["cell"] == cell and r["series"] == "ab"]
        if not ab: continue
        base = {r["pair"]: r for r in ab if r["version"] == "base"}
        new = {r["pair"]: r for r in ab if r["version"] == "new"}
        e["ab_invalid"] = {"base": sum(not r["valid"] for r in base.values()), "new": sum(not r["valid"] for r in new.values())}
        if e["ab_invalid"]["base"] or e["ab_invalid"]["new"]:
            e["verdict"] = "INVALID base: session not valid" if e["ab_invalid"]["base"] else "FAIL: INVALID run of the new version"
            continue
        bv = [base[p]["metrics"][m] for p in sorted(base)]
        nv = [new[p]["metrics"][m] for p in sorted(new)]
        bm, nm = statistics.median(bv), statistics.median(nv)
        ratio = better_ratio(m, nm, bm)
        pairs_ok = sum(better_ratio(m, new[p]["metrics"][m], base[p]["metrics"][m]) >= 1 - t for p in sorted(new))
        beats_base_median = sum(better_ratio(m, x, bm) > 1 for x in nv)
        e.update(ab_base_median=bm, ab_base_min=min(bv), ab_base_max=max(bv), ab_new_median=nm,
                 ab_new_min=min(nv), ab_new_max=max(nv), ratio_better=ratio, pairs_not_worse_than_T=pairs_ok,
                 new_runs_better_than_base_median=beats_base_median,
                 ab_pairs=len(nv), no_regression=ratio >= 1 - t and ratio >= 0.97 and pairs_ok >= len(nv) - 1,
                 speedup=ratio > 1 + t and beats_base_median >= len(nv) - 1)
        # confirmatory rerun (protocol, BENCHMARKS.md): failing ONLY on the pair count, with the median ratio inside
        # 1 - T (and 0.97), means one rerun of the whole A/B in a fresh session; a failing median ratio is final
        median_ok = ratio >= 1 - t and ratio >= 0.97
        e["no_regression_failed_on"] = None if e["no_regression"] else ("pairs" if median_ok else "median")
        e["confirmatory_rerun"] = not e["no_regression"] and median_ok
def perf_counts(path):
    c = {}
    try:
        for line in open(path):
            f = line.strip().split(",")
            if len(f) >= 3 and f[2] in ("instructions:u", "cycles:u") and f[0].isdigit():
                c[f[2]] = int(f[0])
    except OSError:
        pass
    return c
ps = [r for r in runs if r["series"] == "perf"]
if ps:
    out["perf_stat"] = {}
    for cell in ("tx", "rx"):
        per = {}
        for r in (r for r in ps if r["cell"] == cell):
            c = perf_counts(sys.argv[1].rsplit("/", 1)[0] + "/runs/" + r["file"] + ".perf")
            frames = r.get("tx_sent") if cell == "tx" else r.get("rx_packets")
            row = {"pair": r["pair"], "valid": r["valid"], "frames": frames, **c}
            if frames and "instructions:u" in c and "cycles:u" in c:
                row["instructions_u_per_frame"] = c["instructions:u"] / frames
                row["cycles_u_per_frame"] = c["cycles:u"] / frames
            per.setdefault(r["version"], []).append(row)
        if not per: continue
        e = out["perf_stat"][cell] = {"runs": per}
        for m in ("instructions_u_per_frame", "cycles_u_per_frame"):
            med = {v: statistics.median([x[m] for x in rows if m in x and x["valid"]]) for v, rows in per.items()
                   if any(m in x and x["valid"] for x in rows)}
            e[m] = {"median": med, "new_over_base": med["new"] / med["base"] if "base" in med and "new" in med else None}
lad = [r for r in runs if r["series"] == "ladder"]
if lad:
    out["ladder_highest_valid"] = {v: max([r["rate"] for r in lad if r["version"] == v and r["valid"]], default=None)
                                   for v in ("base", "new")}
out["noisy_runs"] = {cell: sum(1 for r in runs if r["cell"] == cell and r.get("noisy") and r["series"] != "warmup")
                     for cell in ("tx", "rx")}
out["oracle"] = [{k: r[k] for k in ("cell", "rate", "rc", "seconds", "vb_rx_delta")} for r in runs if r["version"] == "oracle"]
for cell, c in out["cells"].items():   # the rerun flag is per metric, the rerun rule per cell (BENCHMARKS.md)
    failed = {m: e["no_regression_failed_on"] for m, e in c["metrics"].items() if e.get("no_regression_failed_on")}
    c["median_failed"] = sorted(m for m, f in failed.items() if f == "median")
    c["confirmatory_rerun"] = bool(failed) and not c["median_failed"]   # no metric of the cell failed on its median
json.dump(out, open(sys.argv[2], "w"), indent=1)
for cell, c in out["cells"].items():
    for m, e in c["metrics"].items():
        line = f"U-{cell.upper()} @{c['rate']} {m}: base median {e['cal_median']:.3f} ({e['cal_min']:.3f}-{e['cal_max']:.3f}) S_AA {100*e['S_AA']:.2f}% T {100*e['T']:.2f}%"
        if "ratio_better" in e:
            line += f" | A/B base {e['ab_base_median']:.3f} new {e['ab_new_median']:.3f} ratio {e['ratio_better']:.4f} pairs {e['pairs_not_worse_than_T']}/{e['ab_pairs']} no_regression={e['no_regression']} speedup={e['speedup']}"
            if e["confirmatory_rerun"] and c["confirmatory_rerun"]:
                line += " | fails only on the pair count: ONE confirmatory rerun of the whole A/B in a fresh session (protocol)"
            elif e["confirmatory_rerun"]:
                line += f" | fails only on the pair count, but {', '.join(c['median_failed'])} failed on its median: FAIL is final, no rerun"
        elif "verdict" in e:
            line += " | " + e["verdict"]
        if "position" in e:
            line += f" | position: second worse {e['position']['second_worse']}/{e['position']['pairs']}, median second/first {e['position']['median_second_over_first']:.4f}"
        print(line)
if lad: print("ladder (highest valid step):", out["ladder_highest_valid"])
print("noisy runs (recorded, never counted; the slot repeated when noise was the sole fault):", out["noisy_runs"])
for cell, e in out.get("perf_stat", {}).items():
    for m in ("instructions_u_per_frame", "cycles_u_per_frame"):
        print(f"perf stat U-{cell.upper()} {m}: median {e[m]['median']} new/base {e[m]['new_over_base']}")
PY
```
<!-- stand-s.sh end -->
