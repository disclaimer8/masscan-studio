# SMB streams for the live banners window

Server streams of the `t13_smb4` case (`rmasscan-lab banners-verify`), byte for byte:

- `smb1-epson.bin` — vector 1 of C `smb_selftest` (`src/proto-smb.c:1930-1991`):
  SMB1 Negotiate Response followed by SessionSetup Response with SPNEGO/NTLMSSP
  (EPSON Storage Server). The same bytes are pinned as `C_SELFTEST_EPSON` in the
  `rmasscan-proto` SMB unit tests.
- `smb1-s659c27d.bin` — vector 2 of the same C selftest (`src/proto-smb.c:1998-2011`):
  an SMB1 Negotiate Response without extended security (`domain=S659C27D`).
- `smb2-negotiate-seq0.bin`, `smb2-negotiate-seq1.bin`, `smb2-session-setup.bin` —
  the synthetic SMB2 dialogue built field by field in the `rmasscan-proto` unit
  test `smb2_negotiate_and_session_setup_with_ntlmssp`: Negotiate responses with
  GUID `12345678-9abc-def0-1122-334455667788`, current time 2014-01-12 22:08:34 UTC
  and boot time 2014-01-01 00:00:00 UTC, then a SessionSetup response whose
  SPNEGO blob carries the 56-byte NTLMSSP Type-2 message built there (version
  10.0.17763, `ntlm-ver=15`).

The `*-part1.bin`/`*-part2.bin` files are the two halves of their whole stream
for the split scenarios: `smb1-epson` at byte 200, `smb2-session-setup` at byte 70.
(The first live run split the first SMB2 Negotiate response instead; the C oracle
lost the dialogue there while the port completed it — that divergence is why the
split sits on the SessionSetup response.)

SHA-256:

- `smb1-epson.bin`: `74d9f3c7be23f64aae9604ae4fa203ad0b95def2b8f12e173c41ea9b9927dd1d`
- `smb1-s659c27d.bin`: `479d7466ad1b7402a909af043aefa5620e181d0200486ca49cbfe29aa563a395`
- `smb2-negotiate-seq0.bin`: `59b8f32b261f24891d54a313b0c533dbe3a94f44a391b95b857c8e7abd972194`
- `smb2-negotiate-seq1.bin`: `5d1d7666e7878e73fe3b5e4162257ff0c1145a447796f3bae3234541f7459316`
- `smb2-session-setup.bin`: `5fb1c175c4c24ccdee8de930472b82f2a400fa923432c395a90ee5bb1e7623ab`
