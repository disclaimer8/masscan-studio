# macOS feth evidence (macos_capture_schema 1)

Written by `rmasscan-lab macos-suite`; judged offline by `rmasscan-lab macos-verify --dir .`.

- `manifest.json`: suite, plan, commit, scanner binary hash, binding, stand, orchestrator build
- `fixtures/`: the C oracle's SYN captures for this binding
- `runs/<tag>.<nonce>/`: one directory per run; `runs_discarded/` and `runs_aborted/` keep what was set aside

Files of a run: `run.json` (scanner summary), `argv.json`, `meta.json`, `capture.json`, `status-pre.json`,
`status-post.json`, `listeners.json`, `peer.pcap` + `peer.err` (witness on the peer interface),
`uplink.pcap` + `uplink.err` (lab filter on the uplink; must hold zero frames), `peer-witness.json`, `peer-ready.json`,
`peer-ack.txt`, `injector.json`, `flood.json`, `linkloss.json`, `counters.json`, `checkpoint*.bin`, `forge-argv.json`,
`stdout.txt`, `stderr.txt`, `exit.txt`, `hashes-before-copy.txt` (sha256 of every other file, taken before the copy).

A permission run with BPF denied has no capture; its evidence is the scanner's refusal and `counters.json`.
