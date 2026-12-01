//! `--banner1 FILE` (AGPL-3.0): харнесс `banner1_test` C (`src/proto-banner1.c:661-703`,
//! вызов `src/main-conf.c:2760-2762`): открывает pcap (`pcapfile_openread`,
//! `src/rawsock-pcapfile.c:527-661`), читает кадры (`pcapfile_readframe`, :273-525) и
//! прогоняет их через preprocess без единого вывода; вызывающий в C после этого делает
//! `exit(1)` всегда, успех это или нет. Здесь воспроизведено видимое поведение байт в байт:
//! строки stderr открытия и чтения, ресинхронизация после порчи
//! (`smells_like_valid_packet`, :204-256) и `No valid packet found in chunk` в stdout.
//! Сам preprocess пропущен: его результат C выбрасывает, побочных эффектов нет.
//!
//! Отличия от C: (1) `perror` в ветках, где C читает устаревший `errno` (пустой
//! файл, короткий timestamp-peek, EOF в ресинке и в данных кадра), здесь печатает `ENOENT` —
//! именно его оракул C показал в каждом наблюдённом прогоне на этой платформе;
//! настоящие ошибки чтения (каталог и др.) несут свой `errno`. (2) В ресинке второй
//! заголовок, не помещающийся в остаток чанка, считается невалидным: C читает за
//! границей прочитанного в стековом буфере. (3) Падения C на злонамеренных кадрах в
//! preprocess не воспроизводятся.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

/// Устаревший `errno` веток без настоящей ошибки (см. шапку модуля): `ENOENT`.
const STALE_ERRNO: i32 = 2;

/// Текст `strerror(errno)` той C-библиотеки, что у оракула на этой ОС: общий перевод
/// [`crate::banner_settings::c_strerror`] (в Windows код Win32 сначала идёт через `_dosmaperr` в CRT).
fn strerror(errno: i32) -> String {
    crate::banner_settings::c_strerror(&std::io::Error::from_raw_os_error(errno))
}

/// `perror(name)` C: `name: <strerror>`, для пустого имени только текст ошибки.
fn perror(log: &mut dyn Write, name: &str, errno: i32) {
    if name.is_empty() {
        let _ = writeln!(log, "{}", strerror(errno));
    } else {
        let _ = writeln!(log, "{name}: {}", strerror(errno));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    Be,
    Le,
    Unknown,
}

/// `PCAP16` (`rawsock-pcapfile.c:167-175`); неизвестный порядок — `0xa3a3`.
fn pcap16(order: Order, buf: &[u8]) -> u32 {
    match order {
        Order::Be => u32::from(buf[0]) * 256 + u32::from(buf[1]),
        Order::Le => u32::from(buf[1]) * 256 + u32::from(buf[0]),
        Order::Unknown => 0xa3a3,
    }
}

/// `PCAP32` (`rawsock-pcapfile.c:178-185`); неизвестный порядок — тоже `0xa3a3`.
fn pcap32(order: Order, buf: &[u8]) -> u32 {
    match order {
        Order::Be => u32::from_be_bytes(buf[..4].try_into().unwrap()),
        Order::Le => u32::from_le_bytes(buf[..4].try_into().unwrap()),
        Order::Unknown => 0xa3a3,
    }
}

/// Читает до заполнения `buf`, EOF или ошибки (`fread` одним куском): (байтов, errno ошибки).
fn read_up_to(f: &mut File, buf: &mut [u8]) -> (usize, Option<i32>) {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return (n, e.raw_os_error()),
        }
    }
    (n, None)
}

struct Reader {
    f: File,
    name: String,
    order: Order,
    linktype: u32,
    frame_number: i64,
}

/// Выполняет `--banner1 <name>`: все строки C в `log` (stderr) и `out` (stdout).
/// Возвращаться некуда: вызывающий всегда завершает процесс кодом 1, как `exit(1)` C.
pub fn run_banner1(name: &str, out: &mut dyn Write, log: &mut dyn Write) {
    match open(name, log) {
        Some(mut r) => while r.read_frame(out, log) {},
        None => {
            let _ = writeln!(log, "{name}: can't open capture file");
        }
    }
}

/// `pcapfile_openread` (`rawsock-pcapfile.c:527-661`) без `stat`: размер файла нигде не виден.
fn open(name: &str, log: &mut dyn Write) -> Option<Reader> {
    let mut f = match File::open(name) {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(log, "{name}: could not open capture file");
            perror(log, name, e.raw_os_error().unwrap_or(STALE_ERRNO));
            return None;
        }
    };
    let mut buf = [0u8; 24];
    let (n, err) = read_up_to(&mut f, &mut buf);
    if n < 24 {
        if n == 0 {
            let _ = writeln!(log, "{name}: could not read PCAP header");
            perror(log, name, err.unwrap_or(STALE_ERRNO));
        } else {
            let _ = writeln!(log, "{name}: file too short");
        }
        return None;
    }
    let magic = u32::from_be_bytes(buf[..4].try_into().unwrap());
    let order = match magic {
        0xa1b2_c3d4 => Order::Be,
        0xd4c3_b2a1 => Order::Le,
        _ => {
            let _ = writeln!(log, "{name}: unknown byte-order in cap file");
            Order::Unknown
        }
    };
    let (major, minor) = (pcap16(order, &buf[4..]), pcap16(order, &buf[6..]));
    if major != 2 || minor != 4 {
        let _ = writeln!(log, "{name}: unknown version {major}.{minor}");
    }
    let mut linktype = pcap32(order, &buf[20..]);
    if linktype == 0 {
        linktype = 1;
    }
    if !matches!(linktype, 0x7f | 1 | 0x69 | 119) {
        let _ = writeln!(
            log,
            "{name}: unknown cap file linktype = {} (expected Ethernet or wifi)",
            linktype as i32
        );
        return None;
    }
    // Первый timestamp: прочитать 8 байт и откатиться (`:613-640`).
    let loc = match f.stream_position() {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(
                log,
                "{name}: ftell failed (file system error? seen with VMware HGFS bug)"
            );
            perror(log, name, e.raw_os_error().unwrap_or(STALE_ERRNO));
            return None;
        }
    };
    let mut ts = [0u8; 8];
    let (n, err) = read_up_to(&mut f, &mut ts);
    if n != 8 {
        perror(log, name, err.unwrap_or(STALE_ERRNO));
        return None;
    }
    if let Err(e) = f.seek(SeekFrom::Start(loc)) {
        let _ = writeln!(log, "{name}: fseek failed (file system error?)");
        perror(log, name, e.raw_os_error().unwrap_or(STALE_ERRNO));
        return None;
    }
    Some(Reader {
        f,
        name: name.to_string(),
        order,
        linktype,
        frame_number: 0,
    })
}

/// Проверки заголовка записи из `smells_like_valid_packet`: возвращает `captured_length`.
fn smell_header(px: &[u8], order: Order) -> Option<u32> {
    let secs = pcap32(order, px);
    let usecs = pcap32(order, &px[4..]);
    let captured = pcap32(order, &px[8..]);
    let original = pcap32(order, &px[12..]);
    if !(0x2600_0000..=0x5000_0000).contains(&secs)
        || usecs > 1_000_000
        || !(16..=10_000).contains(&captured)
        || original < captured
        || original > 10_000
    {
        return None;
    }
    Some(captured)
}

/// `smells_like_valid_packet` (`rawsock-pcapfile.c:204-256`): два заголовка подряд или,
/// когда второй не помещается, «ethernet»-байты самой записи (как у C, байты 12..15 кандидата).
fn smells_like_valid_packet(px: &[u8], order: Order, link_type: u32) -> bool {
    if px.len() < 16 {
        return false;
    }
    let Some(captured) = smell_header(px, order) else {
        return false;
    };
    if (captured as usize) + 16 < px.len() {
        let px2 = &px[captured as usize + 16..];
        // C читает поля второго заголовка и за границей прочитанного чанка (стековый буфер);
        // здесь неполный второй заголовок просто невалиден.
        px2.len() >= 16 && smell_header(px2, order).is_some()
    } else {
        link_type == 1 && px[12] == 0x08 && px[13] == 0x00 && px[14] == 0x45
    }
}

impl Reader {
    fn tell(&mut self, log: &mut dyn Write) -> Option<u64> {
        match self.f.stream_position() {
            Ok(p) => Some(p),
            Err(e) => {
                let _ = writeln!(
                    log,
                    "{}:{}: could not resolve file corruption (ftell)",
                    self.name, self.frame_number
                );
                perror(log, &self.name, e.raw_os_error().unwrap_or(STALE_ERRNO));
                let _ = self.f.seek(SeekFrom::End(0));
                None
            }
        }
    }

    /// Один кадр `pcapfile_readframe` (`rawsock-pcapfile.c:273-525`); `false` — конец или фатальное чтение.
    /// Рекурсия C после ресинка развёрнута в цикл `'again`.
    fn read_frame(&mut self, out: &mut dyn Write, log: &mut dyn Write) -> bool {
        'again: loop {
            let mut header = [0u8; 16];
            let (n, _) = read_up_to(&mut self.f, &mut header);
            if n < 16 {
                if n > 0 {
                    let _ = writeln!(log, "{}: premature end-of-file", self.name);
                }
                return false;
            }
            let mut secs = pcap32(self.order, &header);
            let mut usecs = pcap32(self.order, &header[4..]);
            let captured = pcap32(self.order, &header[8..]);
            let original = pcap32(self.order, &header[12..]);
            let mut corrupt = false;
            if usecs > 1_000_100 {
                if usecs > 0xFFFF_FF00 {
                    secs = secs.wrapping_sub(1);
                    usecs = usecs.wrapping_add(1_000_000);
                } else {
                    corrupt = true;
                }
            }
            if secs == 0 && usecs == 0 && original == 0 && captured == 0 {
                continue 'again;
            }
            // Буфер вызывающего C это `px[65536]` в `banner1_test`.
            if captured > 65_536 || original < captured || !(8..=160_000).contains(&original) {
                corrupt = true;
            }
            let mut resynced = false;
            if corrupt {
                'resync: loop {
                    let Some(position) = self.tell(log) else {
                        return false;
                    };
                    let _ = writeln!(
                        log,
                        "{}:{}: corruption found at 0x{position:08x} ({position})",
                        self.name, self.frame_number
                    );
                    let mut tmp = vec![0u8; 16_384];
                    let (got, err) = read_up_to(&mut self.f, &mut tmp);
                    if got == 0 {
                        let _ = writeln!(log, "{}: error at end of file", self.name);
                        perror(log, &self.name, err.unwrap_or(STALE_ERRNO));
                        return false;
                    }
                    tmp.truncate(got);
                    let found = (0..got)
                        .find(|&i| smells_like_valid_packet(&tmp[i..], self.order, self.linktype));
                    match found {
                        Some(i) => {
                            let pos = position + i as u64;
                            if let Err(e) = self.f.seek(SeekFrom::Start(pos)) {
                                let _ = writeln!(
                                    log,
                                    "{}: could not resolve file corruption (seek forward)",
                                    self.name
                                );
                                perror(log, &self.name, e.raw_os_error().unwrap_or(STALE_ERRNO));
                                let _ = self.f.seek(SeekFrom::End(0));
                                return false;
                            }
                            let pos2 = self.f.stream_position().unwrap_or(pos);
                            let _ = writeln!(
                                log,
                                "{}:{}: good packet found at 0x{pos2:08x} ({pos2})",
                                self.name, self.frame_number
                            );
                            resynced = true;
                            break 'resync;
                        }
                        None => {
                            let _ = writeln!(out, "No valid packet found in chunk");
                        }
                    }
                }
            }
            if resynced {
                continue 'again;
            }
            let mut data = vec![0u8; captured as usize];
            let (got, err) = read_up_to(&mut self.f, &mut data);
            if got < captured as usize {
                if got == 0 {
                    let _ = writeln!(
                        log,
                        "{}: could not read packet data, frame #{}",
                        self.name, self.frame_number
                    );
                    perror(log, &self.name, err.unwrap_or(STALE_ERRNO));
                } else {
                    let _ = writeln!(log, "{}: premature end of file", self.name);
                }
                return false;
            }
            self.frame_number += 1;
            return true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::Scratch;

    fn hdr(linktype: u32) -> Vec<u8> {
        let mut v = vec![0xd4, 0xc3, 0xb2, 0xa1];
        v.extend_from_slice(&2u16.to_le_bytes());
        v.extend_from_slice(&4u16.to_le_bytes());
        v.extend_from_slice(&[0; 8]);
        v.extend_from_slice(&262_144u32.to_le_bytes());
        v.extend_from_slice(&linktype.to_le_bytes());
        v
    }

    fn rec(secs: u32, usecs: u32, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        for x in [secs, usecs, data.len() as u32, data.len() as u32] {
            v.extend_from_slice(&x.to_le_bytes());
        }
        v.extend_from_slice(data);
        v
    }

    fn eth() -> Vec<u8> {
        let mut v = vec![
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x08, 0x00,
            0x45,
        ];
        v.resize(74, 0);
        v
    }

    fn run_at(path: &std::path::Path) -> (String, String) {
        let (mut out, mut log) = (Vec::new(), Vec::new());
        run_banner1(&path.display().to_string(), &mut out, &mut log);
        (
            String::from_utf8(out).unwrap(),
            String::from_utf8(log).unwrap(),
        )
    }

    /// Таксономия открытия и чтения как у C-оракула на той же матрице файлов (stderr байт в байт,
    /// `F` — путь файла): тихий успех, отказы открытия, обрезки, порча и ресинк.
    #[test]
    fn banner1_taxonomy_matches_c() {
        let s = Scratch::new();
        let case = |name: &str, bytes: &[u8], want_out: &str, want_log: &str| {
            let p = s.write(name, bytes);
            let f = p.display().to_string();
            let (out, log) = run_at(&p);
            assert_eq!(out, want_out, "{name} stdout");
            assert_eq!(
                log,
                want_log.replace("F:", &format!("{f}:")),
                "{name} stderr"
            );
        };
        // Хороший кадр и нулевой заголовок записи: тишина.
        let mut good = hdr(1);
        good.extend(rec(1_700_000_000, 123, &eth()));
        case("good.pcap", &good, "", "");
        let mut zero = hdr(1);
        zero.extend([0u8; 16]);
        case("zero.pcap", &zero, "", "");
        // Открытие: пустой, короткий, мусорная магия, чужой linktype, только заголовок (peek).
        case(
            "empty.pcap",
            b"",
            "",
            "F: could not read PCAP header\nF: No such file or directory\nF: can't open capture file\n",
        );
        case(
            "short.pcap",
            b"hello not pcap\n",
            "",
            "F: file too short\nF: can't open capture file\n",
        );
        let mut garbage = b"GARBAGEGARBAGEGARBAGE123".to_vec();
        garbage.extend([0u8; 16]);
        case(
            "garbage.pcap",
            &garbage,
            "",
            "F: unknown byte-order in cap file\nF: unknown version 41891.41891\nF: unknown cap file linktype = 41891 (expected Ethernet or wifi)\nF: can't open capture file\n",
        );
        let mut badlink = hdr(99);
        badlink.extend([0u8; 8]);
        case(
            "badlink.pcap",
            &badlink,
            "",
            "F: unknown cap file linktype = 99 (expected Ethernet or wifi)\nF: can't open capture file\n",
        );
        case(
            "hdronly.pcap",
            &hdr(1),
            "",
            "F: No such file or directory\nF: can't open capture file\n",
        );
        // Обрезки: заголовок записи, данные, нет данных.
        let mut c8 = hdr(1);
        c8.extend([0u8; 8]);
        case("c8.pcap", &c8, "", "F: premature end-of-file\n");
        let mut trunc = hdr(1);
        trunc.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        trunc.extend_from_slice(&0u32.to_le_bytes());
        trunc.extend_from_slice(&60u32.to_le_bytes());
        trunc.extend_from_slice(&60u32.to_le_bytes());
        trunc.extend([0u8; 10]);
        case("trunc.pcap", &trunc, "", "F: premature end of file\n");
        let mut nodata = hdr(1);
        nodata.extend_from_slice(&trunc[24..40]);
        case(
            "nodata.pcap",
            &nodata,
            "",
            "F: could not read packet data, frame #0\nF: No such file or directory\n",
        );
        // Порча без ресинка: чанк пуст, конец файла.
        let mut corrupt = hdr(1);
        corrupt.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        corrupt.extend_from_slice(&0u32.to_le_bytes());
        corrupt.extend_from_slice(&999_999u32.to_le_bytes());
        corrupt.extend_from_slice(&999_999u32.to_le_bytes());
        case(
            "corrupt.pcap",
            &corrupt,
            "",
            "F:0: corruption found at 0x00000028 (40)\nF: error at end of file\nF: No such file or directory\n",
        );
        // Порча с мусором: stdout про чанк, вторая строка порчи на EOF.
        let mut badus = hdr(1);
        badus.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        badus.extend_from_slice(&2_000_000u32.to_le_bytes());
        badus.extend_from_slice(&60u32.to_le_bytes());
        badus.extend_from_slice(&60u32.to_le_bytes());
        badus.extend([0u8; 60]);
        case(
            "badus.pcap",
            &badus,
            "No valid packet found in chunk\n",
            "F:0: corruption found at 0x00000028 (40)\nF:0: corruption found at 0x00000064 (100)\nF: error at end of file\nF: No such file or directory\n",
        );
        // Ресинк: метки времени в окне `smells_like_valid_packet` (1990–2012), два кадра подряд.
        let mut resync = hdr(1);
        resync.extend_from_slice(&1_200_000_000u32.to_le_bytes());
        resync.extend_from_slice(&0u32.to_le_bytes());
        resync.extend_from_slice(&999_999u32.to_le_bytes());
        resync.extend_from_slice(&999_999u32.to_le_bytes());
        resync.extend(rec(1_200_000_000, 5, &eth()));
        resync.extend(rec(1_200_000_001, 6, &eth()));
        case(
            "resync.pcap",
            &resync,
            "",
            "F:0: corruption found at 0x00000028 (40)\nF:0: good packet found at 0x00000028 (40)\n",
        );
        // Несуществующий файл и каталог: настоящий errno открытия/чтения.
        let missing = s.path("nope.pcap");
        let f = missing.display().to_string();
        let (out, log) = run_at(&missing);
        assert_eq!(out, "");
        assert_eq!(
            log,
            format!(
                "{f}: could not open capture file\n{f}: No such file or directory\n{f}: can't open capture file\n"
            )
        );
        let dir = s.dir().to_path_buf();
        let f = dir.display().to_string();
        let (out, log) = run_at(&dir);
        assert_eq!(out, "");
        // Unix `fopen` каталога успешен, а чтение даёт EISDIR; Windows `fopen` сразу даёт EACCES.
        let want = if cfg!(windows) {
            format!(
                "{f}: could not open capture file\n{f}: Permission denied\n{f}: can't open capture file\n"
            )
        } else {
            format!(
                "{f}: could not read PCAP header\n{f}: Is a directory\n{f}: can't open capture file\n"
            )
        };
        assert_eq!(log, want);
    }
}
