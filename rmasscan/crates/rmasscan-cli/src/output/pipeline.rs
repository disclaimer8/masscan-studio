//! Конвейер вывода (AGPL-3.0). Порт `output_create`/`output_report_status`/`close_rotate` (`output.c:389–515`,
//! `:746–880`, `:247–269`) masscan © Robert David Graham: фильтр show, интерактивная строка, счётчики, ленивый
//! заголовок при первой записи, запись, flush; подвал только если была хотя бы одна запись (Р7). Время записи это
//! Unix-секунды в момент обработки пачки (Р9). Перевод строки никогда не превращается в `\r\n`: байты одинаковы
//! на всех ОС. Записи баннеров идут своим путём (`output_report_banner`, `output.c:886-956`,
//! [`Pipeline::report_banner`]).

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::net::{SocketAddrV4, TcpStream};

use rmasscan_core::receive::Reply;
use rmasscan_proto::BannerRecord;

use super::formats::{Counts, FileCtx, Format, Formatter, formatter};
use super::record::{Proto, Record, Status};
use super::services::ServiceNames;
use super::{Sink, WriteTarget, banner_line, interactive_line, io_fail, write_failed};

/// Начало отказа открытия файла (`output.c:180–239`, `open_rotate`); `crate::error_text` печатает его как есть.
pub const OPEN_FAILURE_PREFIX: &str = "out: could not open file for ";

/// Часы стенки: Unix-время и смещение местного времени от UTC. Все `Backend` их реализуют.
pub trait Wall {
    fn unix_time(&self) -> u64;
    /// Секунды к UTC для местного времени в момент `unix` (подвал XML печатает местное время, как C).
    fn utc_offset_secs(&self, unix: u64) -> i32;
}

/// Назначение Redis (`--redis IP[:PORT]`, `--redis-pwd`; main-conf.c:2891-2922): IPv4 и порт
/// (по умолчанию 6379), пароль для AUTH. Без `--redis` формат redis целится в `0.0.0.0:0`, как C.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedisDest {
    pub addr: SocketAddrV4,
    pub password: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputOptions {
    pub format: Format,
    /// `-` значит stdout; у redis имя `<redis>`, как пишет C (`output.filename`).
    pub filename: Option<String>,
    pub redis: Option<RedisDest>,
    pub append: bool,
    pub flush: bool,
    pub show_open: bool,
    pub show_closed: bool,
    pub show_host: bool,
    pub interactive: bool,
    pub stylesheet: Option<String>,
}

impl Default for OutputOptions {
    /// Умолчания C (`main.c:1596`): показывать open, остальное выключено.
    fn default() -> Self {
        OutputOptions {
            format: Format::Default,
            filename: None,
            redis: None,
            append: false,
            flush: false,
            show_open: true,
            show_closed: false,
            show_host: false,
            interactive: false,
            stylesheet: None,
        }
    }
}

impl OutputOptions {
    /// Формат пишется в stdout (`-o… -`): `open_rotate` берёт `stdout` для имени `-` (`output.c:215–216`), а файл
    /// открывается только для формата с файлом (`output.c:479`).
    pub fn format_to_stdout(&self) -> bool {
        self.filename.as_deref() == Some("-") && formatter(self.format).is_some()
    }
}

pub struct OutputEnv<'a> {
    pub wall: &'a dyn Wall,
    pub services: ServiceNames,
    /// Диапазоны портов цели со сдвигами протоколов (`masscan->targets.ports`), для заголовка `-oG`.
    pub ports: Vec<(u32, u32)>,
    /// Начало скана; `None` значит «момент `open()`», `Some(0)` значит «из первой записи» (`--readscan`).
    pub scan_started: Option<u64>,
}

enum Target {
    /// Файл не открыт (или не нужен).
    Closed,
    Stdout,
    File(BufWriter<File>),
    Redis(RedisConn),
}

/// Соединение Redis (`out->redis`, `output.h:120-127`): сокет после рукопожатия в неблокирующем
/// режиме, счётчик неотвеченных SADD и остаток недополученной строки ответа.
struct RedisConn {
    stream: TcpStream,
    outstanding: usize,
    partial: Vec<u8>,
}

impl RedisConn {
    /// `open_rotate` для redis (`output.c:191-209`) + `redis_out_open` (`out-redis.c:167-209`):
    /// connect, AUTH при пароле, PING; ответы построчно. Ошибка connect у C не фатальна сама по себе
    /// (фатальна отправка после неё) — здесь сразу ошибка открытия с теми же двумя строками.
    fn connect(dest: &RedisDest) -> Result<RedisConn, String> {
        let mut stream = TcpStream::connect(dest.addr)
            .map_err(|e| format!("redis: connect() failed\nconnect: {e}"))?;
        let line = |stream: &mut TcpStream| -> Result<String, String> {
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                match stream.read(&mut byte) {
                    Ok(0) => return Err("redis: recv_line() failed".into()),
                    Ok(_) => {
                        buf.push(byte[0]);
                        if byte[0] == b'\n' || buf.len() >= 1024 {
                            return Ok(String::from_utf8_lossy(&buf).into_owned());
                        }
                    }
                    Err(e) => return Err(format!("redis: recv_line() failed: {e}")),
                }
            }
        };
        if let Some(pwd) = &dest.password {
            let auth = format!("*2\r\n$4\r\nAUTH\r\n${}\r\n{pwd}\r\n", pwd.len());
            stream
                .write_all(auth.as_bytes())
                .map_err(|_| "redis: error auth".to_string())?;
            let resp = line(&mut stream)?;
            if !resp.starts_with("+OK") {
                return Err(format!(
                    "redis: unexpected response from redis server: {}",
                    resp.trim_end()
                ));
            }
        }
        stream
            .write_all(b"PING\r\n")
            .map_err(|_| "redis: send(ping) failed".to_string())?;
        let resp = line(&mut stream)?;
        if !resp.starts_with("+PONG") {
            return Err(format!(
                "redis: unexpected response from redis server: {}",
                resp.trim_end()
            ));
        }
        stream
            .set_nonblocking(true)
            .map_err(|e| format!("redis: {e}"))?;
        Ok(RedisConn {
            stream,
            outstanding: 0,
            partial: Vec::new(),
        })
    }

    /// `clean_response_queue` + `parse_state_machine` (`out-redis.c:28-164`) в построчном виде: всё уже
    /// пришедшее разбирается без ожидания; целочисленные ответы уменьшают счётчик, `+PONG` игнорируется,
    /// остальное — ошибка. EOF это `redis:recv() failed` C.
    fn drain(&mut self) -> Result<(), String> {
        let mut buf = [0u8; 1024];
        loop {
            match self.stream.read(&mut buf) {
                Ok(0) => return Err("redis:recv() failed".into()),
                Ok(n) => {
                    self.partial.extend_from_slice(&buf[..n]);
                    while let Some(end) = self.partial.iter().position(|&b| b == b'\n') {
                        let line: Vec<u8> = self.partial.drain(..=end).collect();
                        let text = String::from_utf8_lossy(&line);
                        let text = text.trim_end();
                        if text.starts_with(':') {
                            if self.outstanding == 0 {
                                return Err("redis: out of sync".into());
                            }
                            self.outstanding -= 1;
                        } else if text != "+PONG" {
                            return Err(format!("redis: unexpected data: {text}"));
                        }
                    }
                    if n < buf.len() {
                        return Ok(());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(format!("redis:recv() failed: {e}")),
            }
        }
    }

    /// `redis_out_close` (`out-redis.c:214-235`): QUIT и строка ответа (`+OK` или `:0`). Ответы на ещё
    /// неотвеченные SADD могут стоять в очереди перед ней: C читает одну строку и его проверка пропускает
    /// любую 4-байтную (баг условия), здесь целочисленные ответы сначала честно дренируются по счётчику.
    fn quit(&mut self) -> Result<(), String> {
        let _ = self.stream.set_nonblocking(false);
        self.stream
            .write_all(b"QUIT\r\n")
            .map_err(|_| "redis: send(quit) failed".to_string())?;
        let mut buf = std::mem::take(&mut self.partial);
        loop {
            while !buf.contains(&b'\n') {
                let mut chunk = [0u8; 256];
                match self.stream.read(&mut chunk) {
                    Ok(0) => return Err("redis: recv_line() failed".into()),
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(e) => return Err(format!("redis: recv_line() failed: {e}")),
                }
            }
            let line = self.partial_line(&mut buf).expect("newline just checked");
            let text = String::from_utf8_lossy(&line);
            let text = text.trim_end();
            if text.starts_with(':') && self.outstanding > 0 {
                self.outstanding -= 1;
                continue;
            }
            if text.starts_with("+OK") || text == ":0" {
                return Ok(());
            }
            return Err(format!(
                "redis: unexpected response from redis server: {text}"
            ));
        }
    }

    /// Первая полная строка из буфера, если она уже целиком пришла.
    fn partial_line(&self, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
        let end = buf.iter().position(|&b| b == b'\n')?;
        Some(buf.drain(..=end).collect())
    }
}

/// Контекст файла формата в момент вызова (`time(0)` C): общий у записи статуса, баннера и подвала.
fn file_ctx<'b>(
    opts: &'b OutputOptions,
    env: &'b OutputEnv<'_>,
    counts: Counts,
    scan_started: u64,
    file_opened: u64,
) -> FileCtx<'b> {
    let now = env.wall.unix_time();
    FileCtx {
        now,
        utc_offset_secs: env.wall.utc_offset_secs(now),
        scan_started,
        file_opened,
        counts,
        stylesheet: opts.stylesheet.as_deref(),
        ports: &env.ports,
        services: &env.services,
    }
}

/// Писатель файла формата: stdout для имени `-` или открытый файл; `None`, если файла нет (`out->fp == NULL`).
fn file_writer<'b>(
    target: &'b mut Target,
    stdout: &'b mut dyn Write,
) -> Option<(&'b mut dyn Write, WriteTarget)> {
    match target {
        Target::Closed => None,
        Target::Stdout => Some((stdout, WriteTarget::Stdout)),
        Target::File(f) => Some((f, WriteTarget::File)),
        Target::Redis(c) => Some((&mut c.stream, WriteTarget::File)),
    }
}

pub struct Pipeline<'a> {
    opts: OutputOptions,
    stdout: &'a mut dyn Write,
    env: OutputEnv<'a>,
    formatter: Option<Box<dyn Formatter>>,
    target: Target,
    virgin: bool,
    counts: Counts,
    scan_started: u64,
    file_opened: u64,
    /// Время последней записи статуса ([`Sink::report`]): его получают баннеры этого ответа
    /// ([`Sink::report_reply_banner`]).
    reply_time: u64,
}

impl<'a> Pipeline<'a> {
    pub fn new(opts: OutputOptions, stdout: &'a mut dyn Write, env: OutputEnv<'a>) -> Pipeline<'a> {
        Pipeline {
            formatter: formatter(opts.format),
            scan_started: env.scan_started.unwrap_or(0),
            opts,
            stdout,
            env,
            target: Target::Closed,
            virgin: true,
            counts: Counts::default(),
            file_opened: 0,
            reply_time: 0,
        }
    }

    /// `out->when_scan_started = strtoul(..)` из заголовка `masscan/1.1.N` (`in-binary.c:531-532`): без проверки на ноль.
    pub fn set_scan_started(&mut self, ts: u64) {
        self.scan_started = ts;
    }

    /// `if (out->when_scan_started == 0) out->when_scan_started = record.timestamp` (`in-binary.c`).
    pub fn set_scan_started_if_unset(&mut self, ts: u64) {
        if self.scan_started == 0 {
            self.scan_started = ts;
        }
    }

    /// `exit(1)` C посреди вывода (`--readscan`, тип 4 без лишнего байта, `in-binary.c:597-600`): `output_destroy` не
    /// зовётся, подвала нет, а буферы stdio сбрасываются при выходе. Файл закрывается без подвала.
    pub fn abandon(&mut self) -> Result<(), String> {
        match std::mem::replace(&mut self.target, Target::Closed) {
            Target::File(mut f) => {
                f.flush().map_err(|e| write_failed(WriteTarget::File, e))?;
            }
            // Сокет просто закрывается броском: QUIT при аварийном выходе C не шлёт (`exit(1)`).
            Target::Redis(_) | Target::Closed | Target::Stdout => {}
        }
        self.stdout.flush().map_err(io_fail)
    }

    fn interactive_line(&self) -> bool {
        self.opts.interactive || matches!(self.opts.format, Format::Default | Format::Interactive)
    }

    /// `output_report_banner` (`output.c:886-956`, справка A1) для одной записи баннера. Флаг `is_banner`
    /// (`:898-899`) проверяет вызывающий: конвейер получает только баннеры, которые надо вывести. Отличия от записи
    /// статуса: нет фильтра show и счётчиков (`<hosts up=…>` `-oX` баннеры не считает), без файла запись молча
    /// теряется, без строк `no output file` (`:926-927`). Ротации у rmasscan нет (`:934-938`).
    pub fn report_banner(&mut self, b: &BannerRecord) -> Result<(), String> {
        if self.interactive_line() {
            // `:903-923`. C не делает здесь `fflush(stdout)`, но его stdout у терминала построчный, а наш stdout это
            // `BufWriter`: flush даёт тот же момент появления строки, байты те же.
            self.stdout
                .write_all(banner_line(b).as_bytes())
                .map_err(io_fail)?;
            self.stdout.flush().map_err(io_fail)?;
        }
        let Some(fm) = self.formatter.as_mut() else {
            return Ok(());
        };
        // `:926-927`: без файла запись молча теряется (контекст файла тогда не нужен).
        if matches!(self.target, Target::Closed) {
            return Ok(());
        }
        let cx = file_ctx(
            &self.opts,
            &self.env,
            self.counts,
            self.scan_started,
            self.file_opened,
        );
        let Some((w, to)) = file_writer(&mut self.target, &mut *self.stdout) else {
            return Ok(());
        };
        // `:943-946`: баннер тоже может записать ленивый заголовок, и после него подвал будет при закрытии.
        if self.virgin {
            fm.header(w, &cx).map_err(|e| write_failed(to, e))?;
            self.virgin = false;
        }
        if fm.banner_to_stdout() {
            // `certs`: PEM через `printf` в stdout (`src/out-certs.c:72-79`), файл остаётся для подвала.
            fm.banner(&mut *self.stdout, &cx, b).map_err(io_fail)?;
            self.stdout.flush().map_err(io_fail)?;
        } else {
            fm.banner(w, &cx, b).map_err(|e| write_failed(to, e))?;
        }
        // `:954-955`: `if (out->is_output_flush) fflush(fp);`.
        if self.opts.flush
            && let Some((w, to)) = file_writer(&mut self.target, &mut *self.stdout)
        {
            w.flush().map_err(|e| write_failed(to, e))?;
        }
        Ok(())
    }

    /// `output.c:746–880` (справка §2) для одной записи.
    pub fn report_record(&mut self, r: &Record) -> Result<(), String> {
        // `output.c:766–771`: фильтр только у open и closed, `up` (ARP) проходит всегда.
        let show = match r.status {
            Status::Open => self.opts.show_open,
            Status::Closed => self.opts.show_closed,
            Status::Arp => true,
        };
        if !show {
            return Ok(());
        }
        if self.interactive_line() {
            let line = interactive_line(r);
            self.stdout.write_all(line.as_bytes()).map_err(io_fail)?;
            self.stdout.flush().map_err(io_fail)?;
        }
        let Some(fm) = self.formatter.as_mut() else {
            return Ok(());
        };
        if matches!(self.target, Target::Closed) {
            // Реальный формат без файла: C молча теряет запись (`output.c:799–803`). Из `crate::run` сюда не дойти:
            // он отклоняет такие опции до скана и до чтения `--readscan`.
            return Ok(());
        }
        // `output.c:818–858`: счётчик TCP идёт в `<hosts up=…>` `-oX`; UDP, SCTP, ICMP и ARP считаются отдельно
        // и в XML не попадают (`out-xml.c:55–58`).
        if r.proto == Proto::Tcp {
            match r.status {
                Status::Open => self.counts.open += 1,
                Status::Closed => self.counts.closed += 1,
                Status::Arp => {}
            }
        }
        let cx = file_ctx(
            &self.opts,
            &self.env,
            self.counts,
            self.scan_started,
            self.file_opened,
        );
        let (w, to): (&mut dyn Write, WriteTarget) = match &mut self.target {
            Target::Stdout => (&mut *self.stdout, WriteTarget::Stdout),
            Target::File(f) => (f, WriteTarget::File),
            Target::Redis(c) => (&mut c.stream, WriteTarget::File),
            Target::Closed => return Ok(()),
        };
        let fail = |e: io::Error| write_failed(to, e);
        if self.virgin {
            fm.header(w, &cx).map_err(fail)?;
            self.virgin = false;
        }
        fm.record(w, &cx, r).map_err(fail)?;
        if self.opts.flush {
            w.flush().map_err(fail)?;
        }
        // `redis_out_status` в конце дренирует ответы без ожидания (`clean_response_queue`); запись это три SADD.
        if let Target::Redis(c) = &mut self.target {
            c.outstanding += 3;
            c.drain()?;
        }
        Ok(())
    }
}

impl Sink for Pipeline<'_> {
    fn open(&mut self) -> Result<(), String> {
        let now = self.env.wall.unix_time();
        if self.env.scan_started.is_none() {
            self.scan_started = now;
        }
        self.file_opened = now;
        // Redis открывается сокетом вместо файла (`open_rotate`, output.c:191-209); без `--redis` цель
        // `0.0.0.0:0`, как у C, и connect падает здесь же.
        if self.opts.format == Format::Redis {
            let dest = self.opts.redis.clone().unwrap_or(RedisDest {
                addr: SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0),
                password: None,
            });
            self.target = Target::Redis(RedisConn::connect(&dest)?);
            self.virgin = true;
            return Ok(());
        }
        let Some(name) = self.opts.filename.as_deref() else {
            return Ok(());
        };
        // `output.c:479`: для null_output файл не открывается.
        if self.formatter.is_none() {
            return Ok(());
        }
        self.target = if name == "-" {
            Target::Stdout
        } else {
            let mut o = OpenOptions::new();
            if self.opts.append {
                o.append(true).create(true);
            } else {
                o.write(true).create(true).truncate(true);
            }
            match o.open(name) {
                Ok(f) => Target::File(BufWriter::new(f)),
                Err(e) => {
                    let how = if self.opts.append {
                        "appending"
                    } else {
                        "writing"
                    };
                    return Err(format!("{OPEN_FAILURE_PREFIX}{how}\n{name}: {e}"));
                }
            }
        };
        self.virgin = true;
        Ok(())
    }

    fn report(&mut self, reply: &Reply) -> Result<(), String> {
        self.reply_time = self.env.wall.unix_time();
        let r = Record::from_reply(reply, self.reply_time);
        self.report_record(&r)
    }

    fn report_banner(&mut self, b: &BannerRecord) -> Result<(), String> {
        Pipeline::report_banner(self, b)
    }

    /// Время записи статуса ответа, а не новое чтение часов: оно могло перейти на следующую секунду. Запись приходит
    /// по значению, поэтому время ставится без копии нагрузки.
    fn report_reply_banner(&mut self, mut b: BannerRecord) -> Result<(), String> {
        b.timestamp = self.reply_time;
        Pipeline::report_banner(self, &b)
    }

    /// Время по часам приёмника в момент обработки (`global_now` при сбросе TCB, `src/stack-tcp-core.c:800-830`,
    /// справка B3), а не время последней записи статуса: соединение кончается позже, чем записан его `open`.
    fn report_connection_banner(&mut self, mut b: BannerRecord) -> Result<(), String> {
        b.timestamp = self.env.wall.unix_time();
        Pipeline::report_banner(self, &b)
    }

    /// `close_rotate` (`output.c:247–269`): подвал только если файл не пуст, затем flush и закрытие.
    fn finish(&mut self) -> Result<(), String> {
        let cx = file_ctx(
            &self.opts,
            &self.env,
            self.counts,
            self.scan_started,
            self.file_opened,
        );
        let virgin = std::mem::replace(&mut self.virgin, true);
        self.counts = Counts::default();
        match std::mem::replace(&mut self.target, Target::Closed) {
            Target::Closed => {}
            Target::Stdout => {
                if let (false, Some(fm)) = (virgin, self.formatter.as_mut()) {
                    fm.footer(&mut *self.stdout, &cx).map_err(io_fail)?;
                }
            }
            Target::File(mut f) => {
                let fail = |e: io::Error| write_failed(WriteTarget::File, e);
                if let (false, Some(fm)) = (virgin, self.formatter.as_mut()) {
                    fm.footer(&mut f, &cx).map_err(fail)?;
                }
                f.flush().map_err(fail)?;
            }
            // `redis_out_close`: QUIT и строка ответа; подвала у формата нет.
            Target::Redis(mut c) => c.quit()?,
        }
        self.stdout.flush().map_err(io_fail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::discovered_line;
    use crate::output::services;
    use crate::scratch::Scratch;
    use std::io;
    use std::net::Ipv4Addr;
    // Used only by the #[cfg(unix)] dead-FIFO child test below; unused on Windows.
    #[cfg(unix)]
    use std::path::PathBuf;

    struct FakeWall(u64);
    impl Wall for FakeWall {
        fn unix_time(&self) -> u64 {
            self.0
        }
        fn utc_offset_secs(&self, _: u64) -> i32 {
            3600
        }
    }

    fn env(wall: &FakeWall) -> OutputEnv<'_> {
        OutputEnv {
            wall,
            services: services::empty(),
            ports: Vec::new(),
            scan_started: None,
        }
    }

    fn open_rec() -> Record {
        Record {
            timestamp: 1_700_000_000,
            ip: Ipv4Addr::new(1, 2, 3, 4).into(),
            port: 80,
            proto: Proto::Tcp,
            status: Status::Open,
            reason: 0x12,
            ttl: 57,
            mac: None,
        }
    }

    fn closed_rec() -> Record {
        Record {
            timestamp: 1_700_000_000,
            ip: Ipv4Addr::new(10, 0, 0, 255).into(),
            port: 443,
            proto: Proto::Tcp,
            status: Status::Closed,
            reason: 0x14,
            ttl: 64,
            mac: None,
        }
    }

    /// `open`, записи, `finish`; возвращает stdout.
    fn run(opts: OutputOptions, recs: &[Record]) -> Vec<u8> {
        let wall = FakeWall(1_700_000_100);
        let mut out = Vec::new();
        {
            let mut p = Pipeline::new(opts, &mut out, env(&wall));
            p.open().unwrap();
            for r in recs {
                p.report_record(r).unwrap();
            }
            p.finish().unwrap();
        }
        out
    }

    fn opts(format: Format, filename: Option<&str>) -> OutputOptions {
        OutputOptions {
            format,
            filename: filename.map(str::to_string),
            ..OutputOptions::default()
        }
    }

    #[test]
    fn default_format_prints_discovered_only() {
        let out = run(OutputOptions::default(), &[open_rec(), closed_rec()]);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            discovered_line(Ipv4Addr::new(1, 2, 3, 4), 80)
        );
    }

    fn non_tcp(proto: Proto, status: Status, port: u16, ip: u8) -> Record {
        Record {
            timestamp: 1_700_000_000,
            ip: Ipv4Addr::new(192, 0, 2, ip).into(),
            port,
            proto,
            status,
            reason: 0,
            ttl: 0,
            mac: None,
        }
    }

    /// Интерактивные строки: UDP, SCTP, ICMP как у C `--readscan` (снято с `masscan 8e6b3b0`); ARP по
    /// `output.c:770–778`: адрес, MAC строчными через двоеточие, пробел, производитель, дополнение до 79.
    #[test]
    fn interactive_lines_cover_every_protocol_like_c() {
        let pad = |head: &str| format!("{head:<79}\n");
        let recs = [
            non_tcp(Proto::Udp, Status::Open, 53, 1),
            non_tcp(Proto::Sctp, Status::Open, 2905, 3),
            non_tcp(Proto::Icmp, Status::Open, 0, 4),
            Record {
                mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
                ..non_tcp(Proto::Arp, Status::Arp, 0, 9)
            },
            Record {
                mac: Some([0xb8, 0x27, 0xeb, 0x01, 0x02, 0x03]),
                ..non_tcp(Proto::Arp, Status::Arp, 0, 10)
            },
            non_tcp(Proto::Arp, Status::Arp, 0, 11),
        ];
        let out = String::from_utf8(run(OutputOptions::default(), &recs)).unwrap();
        let expect = [
            pad("Discovered open port 53/udp on 192.0.2.1"),
            pad("Discovered open port 2905/sctp on 192.0.2.3"),
            pad("Discovered open port 0/icmp on 192.0.2.4"),
            // OUI 00:11:22 в таблице C нет: после MAC остаётся пробел.
            pad("Discovered up port 0/arp on 192.0.2.9 (00:11:22:33:44:55) "),
            pad("Discovered up port 0/arp on 192.0.2.10 (b8:27:eb:01:02:03) RPi 12-03"),
            pad("Discovered up port 0/arp on 192.0.2.11 (00:00:00:00:00:00) "),
        ]
        .concat();
        assert_eq!(out, expect);
        assert!(out.lines().all(|l| l.len() == 79));
        // Закрытый UDP скрыт без `--show closed` и виден с ним; ARP (`up`) фильтром show не режется.
        let closed = non_tcp(Proto::Udp, Status::Closed, 5353, 2);
        assert!(run(OutputOptions::default(), &[closed]).is_empty());
        let o = OutputOptions {
            show_open: false,
            show_closed: true,
            ..OutputOptions::default()
        };
        let out =
            String::from_utf8(run(o, &[closed, non_tcp(Proto::Arp, Status::Arp, 0, 9)])).unwrap();
        assert_eq!(
            out,
            [
                pad("Discovered closed port 5353/udp on 192.0.2.2"),
                pad("Discovered up port 0/arp on 192.0.2.9 (00:00:00:00:00:00) ")
            ]
            .concat()
        );
    }

    /// `<hosts up=…>` `-oX` считает только TCP (`out-xml.c:55–58`, `output.c:818–858`); снято с C: файл из
    /// четырёх не-TCP и одной TCP open записей даёт `up="1" down="0" total="1"`.
    #[test]
    fn xml_hosts_count_only_tcp() {
        let o = OutputOptions {
            show_closed: true,
            ..opts(Format::Xml, Some("-"))
        };
        let recs = [
            non_tcp(Proto::Udp, Status::Open, 53, 1),
            non_tcp(Proto::Udp, Status::Closed, 5353, 2),
            non_tcp(Proto::Sctp, Status::Open, 2905, 3),
            non_tcp(Proto::Icmp, Status::Open, 0, 4),
            non_tcp(Proto::Arp, Status::Arp, 0, 9),
            open_rec(),
            closed_rec(),
        ];
        let out = String::from_utf8(run(o, &recs)).unwrap();
        assert!(
            out.contains("<hosts up=\"1\" down=\"1\" total=\"2\" />\r\n"),
            "{out}"
        );
        assert_eq!(out.matches("<host endtime=").count(), 7);
    }

    #[test]
    fn default_format_opens_no_file() {
        let scratch = Scratch::new();
        let path = scratch.path("default-nofile");
        let o = opts(Format::Default, path.to_str());
        run(o, &[open_rec()]);
        assert!(!path.exists());
    }

    #[test]
    fn closed_line_when_shown() {
        let o = OutputOptions {
            show_closed: true,
            ..OutputOptions::default()
        };
        let out = String::from_utf8(run(o, &[closed_rec()])).unwrap();
        let head = "Discovered closed port 443/tcp on 10.0.0.255";
        assert_eq!(out, format!("{head}{}\n", " ".repeat(79 - head.len())));
    }

    #[test]
    fn file_format_keeps_stdout_silent() {
        let scratch = Scratch::new();
        let path = scratch.path("silent.list");
        let o = opts(Format::List, path.to_str());
        assert!(run(o, &[open_rec()]).is_empty());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "#masscan\nopen tcp 80 1.2.3.4 1700000000\n# end\n"
        );
        let mut o = opts(Format::List, path.to_str());
        o.interactive = true;
        let out = run(o, &[open_rec()]);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            discovered_line(Ipv4Addr::new(1, 2, 3, 4), 80)
        );
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("open tcp 80")
        );
    }

    #[test]
    fn grepable_and_unicornscan_create_their_files() {
        for (f, name, head) in [
            (
                Format::Grepable,
                "g.gnmap",
                "# Masscan 1.3.9-integration scan initiated",
            ),
            (Format::Unicornscan, "u.txt", "#masscan\n"),
        ] {
            let scratch = Scratch::new();
            let path = scratch.path(name);
            std::fs::write(&path, "stale").unwrap();
            let o = opts(f, path.to_str());
            assert!(run(o, &[open_rec()]).is_empty());
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(text.starts_with(head), "{text}");
            assert!(!text.contains("stale"));
        }
    }

    #[test]
    fn stdout_dash_writes_the_format_to_stdout() {
        let out = run(opts(Format::List, Some("-")), &[open_rec()]);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "#masscan\nopen tcp 80 1.2.3.4 1700000000\n# end\n"
        );
    }

    #[test]
    fn header_is_lazy_and_footer_needs_a_record() {
        let scratch = Scratch::new();
        let path = scratch.path("lazy.json");
        run(opts(Format::Json, path.to_str()), &[]);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        run(opts(Format::Json, path.to_str()), &[open_rec()]);
        let t = std::fs::read_to_string(&path).unwrap();
        assert!(t.starts_with("[\n{   \"ip\": \"1.2.3.4\""));
        assert!(t.ends_with("} ] }\n]\n"));
        assert!(run(opts(Format::Json, Some("-")), &[]).is_empty());
    }

    #[test]
    fn show_filters_before_counting() {
        let mut o = opts(Format::Xml, Some("-"));
        o.show_open = false;
        o.show_closed = true;
        let out = String::from_utf8(run(o, &[open_rec(), closed_rec()])).unwrap();
        assert!(
            out.contains("<hosts up=\"0\" down=\"1\" total=\"1\" />"),
            "{out}"
        );
        assert!(!out.contains("portid=\"80\""));
        // now = 1_700_000_100, смещение 3600, file_opened = now.
        assert!(
            out.contains("timestr=\"2023-11-14 23:15:00\" elapsed=\"0\""),
            "{out}"
        );
    }

    struct Counting {
        bytes: Vec<u8>,
        flushes: usize,
    }
    impl Write for Counting {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn flush_option_flushes_each_record() {
        let wall = FakeWall(1_700_000_100);
        for (flush, expect) in [(true, 3), (false, 0)] {
            let mut w = Counting {
                bytes: Vec::new(),
                flushes: 0,
            };
            let mut o = opts(Format::Hostonly, Some("-"));
            o.flush = flush;
            let mut p = Pipeline::new(o, &mut w, env(&wall));
            p.open().unwrap();
            for _ in 0..3 {
                p.report_record(&open_rec()).unwrap();
            }
            drop(p);
            assert_eq!(w.flushes, expect);
            assert_eq!(w.bytes, b"1.2.3.4\n1.2.3.4\n1.2.3.4\n");
        }
    }

    #[test]
    fn append_reopens_and_writes_header_again() {
        let scratch = Scratch::new();
        let path = scratch.path("append.list");
        let mut o = opts(Format::List, path.to_str());
        o.append = true;
        run(o.clone(), &[open_rec()]);
        run(o, &[open_rec()]);
        let one = "#masscan\nopen tcp 80 1.2.3.4 1700000000\n# end\n";
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{one}{one}")
        );
        // Без append файл усекается.
        run(opts(Format::List, path.to_str()), &[open_rec()]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), one);
    }

    #[test]
    fn open_failure_message_matches_c() {
        let scratch = Scratch::new();
        let dir = scratch.dir();
        let wall = FakeWall(1);
        for (append, word) in [(false, "writing"), (true, "appending")] {
            let mut out = Vec::new();
            let mut o = opts(Format::List, dir.to_str());
            o.append = append;
            let mut p = Pipeline::new(o, &mut out, env(&wall));
            let e = p.open().unwrap_err();
            let mut lines = e.lines();
            assert_eq!(
                lines.next(),
                Some(format!("out: could not open file for {word}").as_str())
            );
            assert!(lines.next().unwrap().starts_with(dir.to_str().unwrap()));
        }
    }

    #[cfg(unix)]
    const FIFO_CHILD_ENV: &str = "RMASSCAN_DEAD_FIFO_CHILD";

    /// Работает только в дочернем процессе `a_dead_fifo_reader_is_a_write_error`: файл вывода это FIFO, читатель
    /// которого ушёл до первой записи. Запись и заголовок лежат в буфере, `finish` пишет подвал и flush получает
    /// EPIPE. Итог `finish` печатается в stdout; тихий `exit(0)` внутри не напечатает ничего.
    #[cfg(unix)]
    #[test]
    fn dead_fifo_reader_child() {
        let Some(path) = std::env::var_os(FIFO_CHILD_ENV) else {
            return;
        };
        let path = PathBuf::from(path);
        let reader = {
            let path = path.clone();
            // Открытие FIFO на чтение ждёт писателя; читатель сразу закрывает свой конец.
            std::thread::spawn(move || drop(File::open(path).unwrap()))
        };
        let wall = FakeWall(1_700_000_100);
        let mut out = Vec::new();
        let mut p = Pipeline::new(opts(Format::List, path.to_str()), &mut out, env(&wall));
        p.open().unwrap();
        reader.join().unwrap();
        p.report_record(&open_rec()).unwrap();
        let r = p.finish();
        println!("finish: {r:?}");
    }

    /// FIFO (или `/dev/fd/N`), читатель которого ушёл, это обычная ошибка записи (`write failed: …`, скан
    /// останавливается, код 1), а не тихий выход с 0, как у закрытого stdout.
    #[cfg(unix)]
    #[test]
    fn a_dead_fifo_reader_is_a_write_error() {
        let scratch = Scratch::new();
        let path = scratch.path("dead-reader.fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(made.success(), "mkfifo {}", path.display());
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "output::pipeline::tests::dead_fifo_reader_child",
                "--nocapture",
            ])
            .env(FIFO_CHILD_ENV, &path)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("finish: Err(\"write failed: Broken pipe"),
            "{stdout}"
        );
    }

    #[test]
    fn sink_report_uses_wall_time_and_reply_fields() {
        let wall = FakeWall(1_700_000_042);
        let mut out = Vec::new();
        {
            let mut p = Pipeline::new(opts(Format::List, Some("-")), &mut out, env(&wall));
            p.open().unwrap();
            p.report(&Reply {
                remote_ip: u32::from(Ipv4Addr::new(1, 2, 3, 4)),
                remote_port: 80,
                local_ip: 0,
                local_port: 0,
                status: rmasscan_core::receive::PortStatus::Open,
                tcp_flags: 0x12,
                ttl: 57,
                ip_proto: 6,
                mac: None,
                ip6: None,
            })
            .unwrap();
            p.finish().unwrap();
        }
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "#masscan\nopen tcp 80 1.2.3.4 1700000042\n# end\n"
        );
    }

    // ---- Записи баннеров: путь `output_report_banner` (`src/output.c:886-956`, справка A1). ----

    use rmasscan_proto::{BannerRecord, app_id};

    fn dns_banner() -> BannerRecord {
        BannerRecord {
            timestamp: 1_700_000_000,
            ip: Ipv4Addr::new(192, 0, 2, 1).into(),
            ip_proto: 17,
            port: 53,
            app: app_id::DNS_VERSIONBIND,
            ttl: 57,
            payload: b"9.18.24".to_vec(),
        }
    }

    fn http_banner() -> BannerRecord {
        BannerRecord {
            ip: Ipv4Addr::new(1, 2, 3, 4).into(),
            ip_proto: 6,
            port: 80,
            app: app_id::HTTP,
            payload: b"HTTP/1.0 200 OK".to_vec(),
            ..dns_banner()
        }
    }

    enum Item {
        S(Record),
        B(BannerRecord),
    }

    /// `open`, записи статуса и баннеров в порядке прихода, `finish`; возвращает stdout.
    fn run_items(opts: OutputOptions, items: &[Item]) -> String {
        let wall = FakeWall(1_700_000_100);
        let mut out = Vec::new();
        {
            let mut p = Pipeline::new(opts, &mut out, env(&wall));
            p.open().unwrap();
            for i in items {
                match i {
                    Item::S(r) => p.report_record(r).unwrap(),
                    Item::B(b) => p.report_banner(b).unwrap(),
                }
            }
            p.finish().unwrap();
        }
        String::from_utf8(out).unwrap()
    }

    fn pad79(head: &str) -> String {
        format!("{head:<79}\n")
    }

    /// `src/output.c:903-923`: `Banner on port %u/%s on %s: [%s] %s`, пробелы до 79 символов, если строка короче 80,
    /// затем `\n`. Условие то же, что у статуса: формат по умолчанию, `interactive` или `--interactive`.
    #[test]
    fn console_banner_line_padded_to_79() {
        let head = "Banner on port 53/udp on 192.0.2.1: [dns-ver] 9.18.24";
        let out = run_items(OutputOptions::default(), &[Item::B(dns_banner())]);
        assert_eq!(out, format!("{head}{}\n", " ".repeat(79 - head.len())));
        assert_eq!(out.len(), 80);
        // Строка ровно в 79 и в 80 символов не дополняется; экранирование `normalize_string`.
        let base = "Banner on port 53/udp on 192.0.2.1: [dns-ver] ".len();
        for n in [79 - base, 80 - base, 200] {
            let b = BannerRecord {
                payload: vec![b'x'; n],
                ..dns_banner()
            };
            let out = run_items(OutputOptions::default(), &[Item::B(b)]);
            assert_eq!(out.len(), base + n + 1, "{n}");
            assert!(out.ends_with("x\n"), "{n}");
        }
        let odd = BannerRecord {
            ip: std::net::IpAddr::V6("2001:db8::1".parse().unwrap()),
            ip_proto: 99,
            app: 40,
            payload: b"\r\n".to_vec(),
            ..dns_banner()
        };
        assert_eq!(
            run_items(OutputOptions::default(), &[Item::B(odd)]),
            pad79("Banner on port 53/err on 2001:db8::1: [(40)] \\x0d\\x0a")
        );
        // `--output-format interactive` печатает, `none` нет; формат файла печатает только с `--interactive`.
        assert_eq!(
            run_items(opts(Format::Interactive, None), &[Item::B(dns_banner())]),
            pad79(head)
        );
        assert!(run_items(opts(Format::None, None), &[Item::B(dns_banner())]).is_empty());
        let scratch = Scratch::new();
        let path = scratch.path("console.list");
        assert!(run_items(opts(Format::List, path.to_str()), &[Item::B(dns_banner())]).is_empty());
        let mut o = opts(Format::List, path.to_str());
        o.interactive = true;
        assert_eq!(run_items(o, &[Item::B(dns_banner())]), pad79(head));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "#masscan\nbanner udp 53 192.0.2.1 1700000000 dns-ver 9.18.24\n# end\n"
        );
        // Статус и баннер вперемешку в порядке прихода.
        let out = run_items(
            OutputOptions::default(),
            &[Item::S(open_rec()), Item::B(http_banner())],
        );
        assert_eq!(
            out,
            [
                discovered_line(Ipv4Addr::new(1, 2, 3, 4), 80),
                pad79("Banner on port 80/tcp on 1.2.3.4: [http] HTTP/1.0 200 OK"),
            ]
            .concat()
        );
    }

    /// Справка A1.3-4: у баннера нет фильтра show (`--noshow open` его не прячет) и нет счётчиков (`<hosts up=…>`
    /// `-oX` баннеры не считает, даже TCP).
    #[test]
    fn banner_ignores_show_filter_and_counts() {
        let noshow = |o: OutputOptions| OutputOptions {
            show_open: false,
            ..o
        };
        let out = run_items(
            noshow(OutputOptions::default()),
            &[Item::S(open_rec()), Item::B(dns_banner())],
        );
        assert_eq!(
            out,
            pad79("Banner on port 53/udp on 192.0.2.1: [dns-ver] 9.18.24")
        );
        let out = run_items(
            noshow(opts(Format::Xml, Some("-"))),
            &[
                Item::S(open_rec()),
                Item::B(dns_banner()),
                Item::B(http_banner()),
            ],
        );
        assert_eq!(out.matches("<host endtime=").count(), 2, "{out}");
        assert!(!out.contains("reason_ttl=\"57\"/>"), "{out}");
        assert!(
            out.contains("<hosts up=\"0\" down=\"0\" total=\"0\" />"),
            "{out}"
        );
        let out = run_items(
            opts(Format::Xml, Some("-")),
            &[
                Item::S(open_rec()),
                Item::B(http_banner()),
                Item::B(http_banner()),
            ],
        );
        assert_eq!(out.matches("<host endtime=").count(), 3, "{out}");
        assert!(
            out.contains("<hosts up=\"1\" down=\"0\" total=\"1\" />"),
            "{out}"
        );
    }

    /// Справка A1.7: без файла баннер молча теряется (`if (fp == NULL) return;`), без строк `no output file`.
    #[test]
    fn banner_without_file_is_silent() {
        assert!(run_items(opts(Format::List, None), &[Item::B(dns_banner())]).is_empty());
        assert!(run_items(opts(Format::Binary, None), &[Item::B(dns_banner())]).is_empty());
        // Формат без файла (`null_output`) файл не открывает: только строка консоли.
        let scratch = Scratch::new();
        let path = scratch.path("default-banner");
        assert_eq!(
            run_items(
                opts(Format::Default, path.to_str()),
                &[Item::B(dns_banner())]
            ),
            pad79("Banner on port 53/udp on 192.0.2.1: [dns-ver] 9.18.24")
        );
        assert!(run_items(opts(Format::None, path.to_str()), &[Item::B(dns_banner())]).is_empty());
        assert!(!path.exists());
    }

    /// Справка A1.9: баннер может открыть файл (ленивый заголовок) и делает его «не девственным», поэтому подвал
    /// пишется, даже когда запись формата пуста или выброшена (`-oB` от 16 370 байт).
    #[test]
    fn banner_triggers_lazy_header() {
        let scratch = Scratch::new();
        let path = scratch.path("banner.list");
        assert!(run_items(opts(Format::List, path.to_str()), &[Item::B(dns_banner())]).is_empty());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "#masscan\nbanner udp 53 192.0.2.1 1700000000 dns-ver 9.18.24\n# end\n"
        );
        assert_eq!(
            run_items(opts(Format::Json, Some("-")), &[Item::B(dns_banner())]),
            "[\n{   \"ip\": \"192.0.2.1\",   \"timestamp\": \"1700000000\", \"ports\": [ {\"port\": 53, \"proto\": \"udp\", \"service\": {\"name\": \"dns-ver\", \"banner\": \"9.18.24\"} } ] }\n]\n"
        );
        let xml = run_items(opts(Format::Xml, Some("-")), &[Item::B(dns_banner())]);
        assert!(xml.starts_with("<?xml version=\"1.0\"?>\r\n"), "{xml}");
        assert!(
            xml.contains("reason=\"syn-ack\" reason_ttl=\"57\" />"),
            "{xml}"
        );
        assert!(
            xml.ends_with(
                "<hosts up=\"0\" down=\"0\" total=\"0\" />\r\n</runstats>\r\n</nmaprun>\r\n"
            ),
            "{xml}"
        );
        let bin_path = scratch.path("dropped.bin");
        let huge = BannerRecord {
            payload: vec![b'A'; 16_370],
            ..dns_banner()
        };
        run_items(opts(Format::Binary, bin_path.to_str()), &[Item::B(huge)]);
        let bin = std::fs::read(&bin_path).unwrap();
        let mut want = b"masscan/1.1\ns:1700000100\n".to_vec();
        want.resize(99, 0);
        let mut foot = b"masscan/1.1".to_vec();
        foot.resize(99, 0);
        want.extend_from_slice(&foot);
        assert_eq!(bin, want);
    }

    /// `src/out-unicornscan.c:61-79`: запись баннера пуста, но файл из одних баннеров получает заголовок и подвал.
    #[test]
    fn unicornscan_banner_only_file_is_header_footer() {
        let scratch = Scratch::new();
        let path = scratch.path("u.txt");
        assert!(
            run_items(
                opts(Format::Unicornscan, path.to_str()),
                &[Item::B(dns_banner()), Item::B(http_banner())]
            )
            .is_empty()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "#masscan\n# end\n");
    }

    fn pem(body: &[u8]) -> String {
        let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
        for c in body.chunks(72) {
            s.push_str(std::str::from_utf8(c).unwrap());
            s.push('\n');
        }
        s + "-----END CERTIFICATE-----\n"
    }

    /// `src/out-certs.c`: PEM каждого баннера (любого app) идёт в stdout, файл получает только `{finished: 1}\n` при
    /// закрытии, если его коснулась хоть одна запись; статус ничего не пишет.
    #[test]
    fn certs_prints_pem_to_stdout_and_finished_to_file() {
        let scratch = Scratch::new();
        let path = scratch.path("certs.out");
        let body: Vec<u8> = (0..100u32).map(|i| b'a' + (i % 26) as u8).collect();
        let mut payload = b"cert:".to_vec();
        payload.extend_from_slice(&body);
        let cert = BannerRecord {
            ip_proto: 6,
            port: 443,
            app: app_id::X509_CERT,
            payload,
            ..dns_banner()
        };
        let o = opts(Format::Certs, path.to_str());
        let out = run_items(
            o.clone(),
            &[
                Item::S(open_rec()),
                Item::B(cert.clone()),
                Item::B(dns_banner()),
            ],
        );
        assert_eq!(out, pem(&body) + &pem(b"9.18.24"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{finished: 1}\n");
        // Только статус: stdout пуст (формат не консольный), файл тронут, подвал есть.
        assert!(run_items(o.clone(), &[Item::S(open_rec())]).is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{finished: 1}\n");
        // Ни одной записи: файл пуст.
        assert!(run_items(o.clone(), &[]).is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        // `--interactive`: строка консоли раньше PEM (`src/output.c:903-952`).
        let mut oi = o;
        oi.interactive = true;
        assert_eq!(
            run_items(oi, &[Item::B(dns_banner())]),
            pad79("Banner on port 53/udp on 192.0.2.1: [dns-ver] 9.18.24") + &pem(b"9.18.24")
        );
        // Файл `-` это тот же stdout: PEM, затем подвал.
        assert_eq!(
            run_items(opts(Format::Certs, Some("-")), &[Item::B(cert)]),
            pem(&body) + "{finished: 1}\n"
        );
    }

    /// `if (out->is_output_flush) fflush(fp);` (`src/output.c:954-955`): flush файла после каждой записи баннера.
    #[test]
    fn banner_flushes_file_with_output_flush() {
        let wall = FakeWall(1_700_000_100);
        for (flush, expect) in [(true, 2), (false, 0)] {
            let mut w = Counting {
                bytes: Vec::new(),
                flushes: 0,
            };
            let mut o = opts(Format::Hostonly, Some("-"));
            o.flush = flush;
            let mut p = Pipeline::new(o, &mut w, env(&wall));
            p.open().unwrap();
            p.report_banner(&dns_banner()).unwrap();
            Sink::report_banner(&mut p, &http_banner()).unwrap();
            drop(p);
            assert_eq!(w.flushes, expect);
            assert_eq!(w.bytes, b"192.0.2.1\n1.2.3.4\n");
        }
    }

    /// Тот же `fflush(fp)` (`src/output.c:954-955`) для настоящего файла (`BufWriter`): с `--output-flush` запись
    /// баннера на диске сразу, до `finish`; без него она ждёт в буфере.
    #[test]
    fn banner_flushes_a_real_file_with_output_flush() {
        let wall = FakeWall(1_700_000_100);
        let scratch = Scratch::new();
        for flush in [true, false] {
            let path = scratch.path(if flush { "flush.txt" } else { "buffered.txt" });
            let mut o = opts(Format::List, Some(path.to_str().unwrap()));
            o.flush = flush;
            let mut out = Vec::new();
            let mut p = Pipeline::new(o, &mut out, env(&wall));
            p.open().unwrap();
            Sink::report_banner(&mut p, &dns_banner()).unwrap();
            let line = "#masscan\nbanner udp 53 192.0.2.1 1700000000 dns-ver 9.18.24\n";
            let on_disk = std::fs::read_to_string(&path).unwrap();
            assert_eq!(on_disk, if flush { line } else { "" }, "flush {flush}");
            p.finish().unwrap();
            drop(p);
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                format!("{line}# end\n")
            );
            assert!(out.is_empty());
        }
    }

    /// Живой скан: баннер ответа получает время записи статуса этого ответа (`Sink::report_reply_banner`), даже если
    /// часы между ними ушли вперёд; в `-oL` и в записях типа 9 `-oB`. `report_banner` (`--readscan`) время записи
    /// не трогает.
    #[test]
    fn reply_banner_takes_the_time_of_its_status_record() {
        struct Ticking(std::cell::Cell<u64>);
        impl Wall for Ticking {
            fn unix_time(&self) -> u64 {
                let t = self.0.get();
                self.0.set(t + 1);
                t
            }
            fn utc_offset_secs(&self, _: u64) -> i32 {
                0
            }
        }
        let run = |format: Format| {
            let wall = Ticking(std::cell::Cell::new(1_800_000_000));
            let mut out = Vec::new();
            {
                let env = OutputEnv {
                    wall: &wall,
                    services: services::empty(),
                    ports: Vec::new(),
                    scan_started: None,
                };
                let mut p = Pipeline::new(opts(format, Some("-")), &mut out, env);
                p.open().unwrap();
                let reply = Reply {
                    remote_ip: 0xC000_0201,
                    remote_port: 53,
                    local_ip: 0xC000_0205,
                    local_port: 40000,
                    status: rmasscan_core::receive::PortStatus::Open,
                    tcp_flags: 0,
                    ttl: 57,
                    ip_proto: 17,
                    mac: None,
                    ip6: None,
                };
                p.report(&reply).unwrap();
                let live = BannerRecord {
                    timestamp: 0,
                    ..dns_banner()
                };
                p.report_reply_banner(live.clone()).unwrap();
                p.report_reply_banner(live).unwrap();
                p.report_banner(&dns_banner()).unwrap();
                p.finish().unwrap();
            }
            out
        };
        let list = String::from_utf8(run(Format::List)).unwrap();
        let times: Vec<&str> = list.lines().filter_map(|l| l.split(' ').nth(4)).collect();
        assert_eq!(
            times,
            ["1800000001", "1800000001", "1800000001", "1700000000"],
            "{list}"
        );
        // `-oB`: запись типа 9 (`binary_out_banner`, `src/out-binary.c:293-355`), длина тела 14 + 7, затем время BE.
        let bin = run(Format::Binary);
        let banner9 = |ts: u32| [&[9u8, 21][..], &ts.to_be_bytes(), &[192, 0, 2, 1]].concat();
        let count = |rec: &[u8]| bin.windows(rec.len()).filter(|w| *w == rec).count();
        assert_eq!(count(&banner9(1_800_000_001)), 2, "{bin:?}");
        assert_eq!(count(&banner9(1_700_000_000)), 1, "{bin:?}");
        assert_eq!(count(&banner9(0)), 0, "{bin:?}");
    }

    /// Баннер соединения TCP (`Sink::report_connection_banner`) к записи статуса не привязан: время записи это часы
    /// приёмника в момент обработки (`global_now` C при сбросе TCB, `banner_flush`, `src/stack-tcp-core.c:800-830`,
    /// справка B3), а не время последней записи статуса и не 0 от движка; так в `-oL` и в записи типа 9 `-oB`.
    #[test]
    fn connection_banner_stamped_at_processing() {
        // Часы, которые двигает только тест: сколько раз их читает конвейер, не важно.
        struct Manual(std::cell::Cell<u64>);
        impl Wall for Manual {
            fn unix_time(&self) -> u64 {
                self.0.get()
            }
            fn utc_offset_secs(&self, _: u64) -> i32 {
                0
            }
        }
        let run = |format: Format| {
            let wall = Manual(std::cell::Cell::new(1_800_000_000));
            let mut out = Vec::new();
            {
                let env = OutputEnv {
                    wall: &wall,
                    services: services::empty(),
                    ports: Vec::new(),
                    scan_started: None,
                };
                let mut p = Pipeline::new(opts(format, Some("-")), &mut out, env);
                p.open().unwrap();
                let reply = Reply {
                    remote_ip: 0x0102_0304,
                    remote_port: 80,
                    local_ip: 0xC000_0205,
                    local_port: 40000,
                    status: rmasscan_core::receive::PortStatus::Open,
                    tcp_flags: 0x12,
                    ttl: 57,
                    ip_proto: 6,
                    mac: None,
                    ip6: None,
                };
                wall.0.set(1_800_000_010);
                p.report(&reply).unwrap();
                let conn = BannerRecord {
                    timestamp: 0,
                    ..http_banner()
                };
                wall.0.set(1_800_000_020);
                p.report_connection_banner(conn.clone()).unwrap();
                wall.0.set(1_800_000_030);
                p.report_connection_banner(conn).unwrap();
                p.finish().unwrap();
            }
            out
        };
        let list = String::from_utf8(run(Format::List)).unwrap();
        let times = |kind: &str| -> Vec<String> {
            list.lines()
                .filter(|l| l.starts_with(kind))
                .filter_map(|l| l.split(' ').nth(4).map(str::to_string))
                .collect()
        };
        assert_eq!(times("open "), ["1800000010"], "{list}");
        assert_eq!(times("banner "), ["1800000020", "1800000030"], "{list}");
        // `-oB`: запись типа 9 (`src/out-binary.c:293-355`) несёт время BE, затем адрес.
        let bin = run(Format::Binary);
        let at = |ts: u32| {
            let rec = [&ts.to_be_bytes()[..], &[1, 2, 3, 4]].concat();
            bin.windows(rec.len()).filter(|w| *w == rec).count()
        };
        assert_eq!((at(1_800_000_020), at(1_800_000_030)), (1, 1), "{bin:?}");
        assert_eq!(at(0), 0, "{bin:?}");
    }

    /// Redis целиком на локальном слушателе: AUTH, PING, три SADD на запись с ответами `:1`, QUIT.
    /// В песочнице без сети bind запрещён — тест тогда пропускается (как живые тесты lab в CI идут вне её).
    #[test]
    fn redis_pipeline_handshakes_sadd_and_quit() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut rd = BufReader::new(stream.try_clone().unwrap());
            let mut w = stream;
            let mut got: Vec<String> = Vec::new();
            let mut sadd_left = 0usize;
            loop {
                let mut line = String::new();
                if rd.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let t = line.trim_end().to_string();
                got.push(t.clone());
                if t == "AUTH" {
                    // Две строки аргумента пароля: $<len> и сам пароль.
                    for _ in 0..2 {
                        let mut skip = String::new();
                        rd.read_line(&mut skip).unwrap();
                        got.push(skip.trim_end().to_string());
                    }
                    w.write_all(b"+OK\r\n").unwrap();
                } else if t == "PING" {
                    w.write_all(b"+PONG\r\n").unwrap();
                } else if t == "*3" {
                    sadd_left = 6;
                } else if sadd_left > 0 {
                    sadd_left -= 1;
                    if sadd_left == 0 {
                        w.write_all(b":1\r\n").unwrap();
                    }
                } else if t == "QUIT" {
                    w.write_all(b"+OK\r\n").unwrap();
                    break;
                }
            }
            got
        });
        let wall = FakeWall(1_700_000_000);
        let mut out: Vec<u8> = Vec::new();
        let opts = OutputOptions {
            format: Format::Redis,
            filename: Some("<redis>".into()),
            redis: Some(RedisDest {
                addr: match addr {
                    std::net::SocketAddr::V4(a) => a,
                    _ => unreachable!(),
                },
                password: Some("secret".into()),
            }),
            ..OutputOptions::default()
        };
        {
            let mut p = Pipeline::new(opts, &mut out, env(&wall));
            p.open().unwrap();
            p.report_record(&open_rec()).unwrap();
            p.finish().unwrap();
        }
        let got = server.join().unwrap();
        assert!(got.iter().any(|l| l == "AUTH"), "{got:?}");
        assert!(got.iter().any(|l| l == "secret"), "{got:?}");
        assert_eq!(got.iter().filter(|l| *l == "SADD").count(), 3, "{got:?}");
        assert!(got.iter().any(|l| l == "1700000000:1:18:57"), "{got:?}");
        assert_eq!(got.last().map(String::as_str), Some("QUIT"));
        assert!(out.is_empty(), "redis writes nothing to stdout");
    }

    /// Недоступный Redis это ошибка открытия до скана с текстом C, а не тихая потеря записей.
    #[test]
    fn redis_connect_failure_is_an_open_error() {
        let wall = FakeWall(1_700_000_000);
        let mut out: Vec<u8> = Vec::new();
        let opts = OutputOptions {
            format: Format::Redis,
            filename: Some("<redis>".into()),
            redis: Some(RedisDest {
                addr: "127.0.0.1:1".parse().unwrap(),
                password: None,
            }),
            ..OutputOptions::default()
        };
        let mut p = Pipeline::new(opts, &mut out, env(&wall));
        let err = p.open().unwrap_err();
        assert!(err.starts_with("redis: connect() failed"), "{err}");
    }
}
