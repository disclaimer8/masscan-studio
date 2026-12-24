First pre-release of Masscan Studio for Linux and Windows: a desktop application for the `rmasscan` engine, a Rust port of [masscan](https://github.com/robertdavidgraham/masscan).

**Scan only networks that you own or are authorized to test.**

## What it does

- Scans IPv4 addresses and TCP ports on your own network adapter, up to 1,024 addresses per scan and 1,000 packets per second.
- Pauses and resumes a scan, also after Studio is restarted. History is stored in a local SQLite database.
- Wait time and number of retries can be set for each scan.
- Filters and sorts results, exports them to JSON and CSV, and saves scan profiles.
- **Simulation · no network packets** lets you try everything without administrator rights and without sending a packet.

IPv6, UDP, host names, VPN tunnels and several adapters at once are not available in Studio yet.

## Windows x64

1. Extract the whole ZIP and keep the files together, then start `studio-ui.exe`.
2. Real scans also need [Npcap](https://npcap.com/) and PowerShell 7 installed for all users. Neither is included.

This build is **not signed**. Windows can warn about an unknown publisher; compare the file with `SHA256SUMS.txt` before you run it.

## Ubuntu 24.04 and 26.04 (x86-64)

Download the `.deb` file and install it from its directory. `apt` adds everything Studio needs, and Masscan Studio appears in the application menu:

```sh
sudo apt install ./masscan-studio_0.1.0_amd64.deb
```

To remove it, run `sudo apt remove masscan-studio`. Scan history stays in `~/.local/share/masscan-studio`. If you installed the scanner helper from Studio, its copy stays in `/usr/local/libexec/masscan-studio`.

## Other Linux x86-64

The archive needs X11 and GLIBC 2.39 or newer. Extract it, install the runtime libraries (the attached list has the Ubuntu names), then start `studio-ui`:

```sh
sudo apt-get update
xargs -a ubuntu-24.04-x11-packages.txt sudo apt-get install -y --no-install-recommends
```

Real scans also need `pkexec`, `polkitd`, `binutils` and a desktop authentication agent. The `.deb` installs the first three.

## What has been checked

- The packages were built by GitHub Actions. On both systems the extracted package started and passed three Simulation checks: a full scan, pause and resume, and stop. The `.deb` was installed, started and removed on clean Ubuntu 24.04 and 26.04.
- Real scans with these exact packages have **not** been checked on physical network adapters under Windows or Linux. That is why this is a pre-release.
- There is no macOS package in this release.

## Licence

Masscan Studio and `rmasscan` are licensed under AGPL-3.0-only. The interface uses [Slint](https://slint.dev) under GPL-3.0-only. Each package contains the licence texts and notices of the libraries it uses.
