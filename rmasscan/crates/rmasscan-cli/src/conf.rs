//! `paused.conf` и разбор файлов конфигурации (AGPL-3.0). Порт
//! `masscan_save_state` (`main-conf.c:395-416`), `masscan_echo` (`:3636-3780`),
//! `masscan_echo_nic` (`:294-389`), `masscan_read_config_file` (`:3883-3924`)
//! и ключей `resume`/`conf`/`includefile` (`:2926-2928`, `:2825-2836`) из
//! masscan © Robert David Graham (github.com/robertdavidgraham/masscan,
//! HEAD 8e6b3b0).

use std::fmt::Write as _;
use std::path::Path;

use rmasscan_core::config::{
    ConfLineBuffer, ConfigError, EchoExtras, ScanConfig, apply_core_conf_kv, apply_core_kv,
    echo_with, normalize_key, parse_bool,
};
use rmasscan_core::massip::MassIp;
use rmasscan_core::ranges6::{Ipv6Range, parse_ipv6_record_at};
use rmasscan_core::targets::{TEMPL_OPROTO_FIRST, TEMPL_TCP, TEMPL_UDP, parse_ports_with};

use crate::output::Format;

/// Ключи вывода, которые `paused.conf` хранит между двумя `SPACE`.
#[derive(Debug, Clone, Default)]
pub struct OutputConfPatch {
    pub format: Option<Format>,
    pub filename: Option<String>,
    /// Адрес и пароль redis из ключей `redis`/`redis-pwd` файла; в `paused.conf` C их не пишет
    /// (только `output-format`/`output-filename`), поэтому в секцию вывода они не попадают.
    pub redis: Option<crate::output::RedisDest>,
    pub append: Option<bool>,
    pub flush: Option<bool>,
    pub stylesheet: Option<String>,
    pub show_open: Option<bool>,
    pub show_closed: Option<bool>,
    pub show_host: Option<bool>,
    /// Группы вывода (`format`, `filename`, `append`, `flush`, `style`, `show`), которые задал последний применённый
    /// файл; [`crate::args::Cli`] очищает список перед каждым файлом и переносит его в `file_pos`.
    pub(crate) touched: Vec<&'static str>,
    /// Позиция в `argv` последнего файла, задавшего группу: опция командной строки правее неё побеждает файл.
    pub(crate) file_pos: std::collections::BTreeMap<&'static str, usize>,
}

/// Сравниваются только данные `paused.conf`; учёт позиций файлов (`touched`, `file_pos`) в сравнении не участвует.
impl PartialEq for OutputConfPatch {
    fn eq(&self, o: &Self) -> bool {
        (
            self.format,
            &self.filename,
            self.append,
            self.flush,
            &self.stylesheet,
            self.show_open,
            self.show_closed,
            self.show_host,
        ) == (
            o.format,
            &o.filename,
            o.append,
            o.flush,
            &o.stylesheet,
            o.show_open,
            o.show_closed,
            o.show_host,
        )
    }
}

impl Eq for OutputConfPatch {}

impl OutputConfPatch {
    fn touch(&mut self, group: &'static str) {
        if !self.touched.contains(&group) {
            self.touched.push(group);
        }
    }
}

/// Всё, что попадает в `paused.conf`.
#[derive(Debug, Clone, Default)]
pub struct FullConf {
    pub scan: ScanConfig,
    pub output: OutputConfPatch,
    pub pcap_filename: Option<String>,
    pub ndjson_status: bool,
    /// Префикс по умолчанию для строки `ports = …` файла (`0` это TCP, иначе `TEMPL_UDP` или `TEMPL_SCTP`): тип скана,
    /// заданный в `argv` левее файла (main-conf.c:2663–2674, C разбирает файл на его месте в `argv`). Ставит
    /// [`crate::args::Cli`] перед каждым файлом; в `paused.conf` не пишется.
    pub port_default: u32,
    /// Первый `--banner1`/`banner1 = …` в общем порядке argv и файлов (C выполняет его на месте и
    /// выходит, main-conf.c:2760-2762); в `paused.conf` не пишется.
    pub banner1: Option<String>,
    /// Позиция clap этого `banner1` (для файла — позиция его маркера `-c`): порядок против `--nmap`.
    pub banner1_pos: Option<usize>,
    /// Ключ `benchmark` файла (`Operation_Benchmark`, main-conf.c:2976-2978); argv-флаг держит `Cli`.
    pub benchmark: bool,
}

/// Глубина вложенности `conf =` / `resume =` / `includefile =` (Р7): больше
/// 16 значит цикл, и это ошибка (в C бесконечная рекурсия).
pub const MAX_CONF_DEPTH: usize = 16;

fn format_name(f: Format) -> Option<&'static str> {
    // main-conf.c:1665-1690: `Output_Default` без echo_all ничего не печатает.
    Some(match f {
        Format::Default => return None,
        Format::Interactive => "interactive",
        Format::List => "list",
        Format::Json => "json",
        Format::Ndjson => "ndjson",
        Format::Grepable => "grepable",
        Format::Xml => "xml",
        Format::Binary => "binary",
        Format::Hostonly => "hostonly",
        Format::Unicornscan => "unicornscan",
        Format::Certs => "certs",
        Format::Redis => "redis",
        Format::None => "none",
    })
}

/// Секция вывода между двумя `SPACE` (main-conf.c:2402-2422): `output-filename`,
/// `output-format`, `output-append`, `output-flush`, `stylesheet`. `show` и
/// `noshow` C печатает только в `echo_all`, поэтому здесь их нет.
fn output_section(o: &OutputConfPatch) -> String {
    let mut s = String::new();
    // SET_output_filename (:1643) и SET_output_stylesheet (:2092) при формате 0 ставят XML.
    let format = o
        .format
        .unwrap_or(if o.filename.is_some() || o.stylesheet.is_some() {
            Format::Xml
        } else {
            Format::Default
        });
    if let Some(f) = o.filename.as_deref().filter(|f| !f.is_empty()) {
        let _ = writeln!(s, "output-filename = {f}");
    }
    if let Some(name) = format_name(format) {
        let _ = writeln!(s, "output-format = {name}");
    }
    if o.append == Some(true) {
        s.push_str("output-append = true\n");
    }
    if o.flush == Some(true) {
        s.push_str("output-flush = true\n");
    }
    if let Some(x) = o.stylesheet.as_deref().filter(|x| !x.is_empty()) {
        let _ = writeln!(s, "stylesheet = {x}");
    }
    s
}

/// Содержимое `paused.conf` (`masscan_save_state` -> `masscan_echo`,
/// main-conf.c:395-416, :3636-3780). `resume_index` это нормализованная база
/// возобновления `min_k(my_index - nic_offset)`, а не сырой индекс
/// (`ProbeCursor::resume_base`): `cursor_for_nic` прибавляет смещение
/// шарда/адаптера заново.
pub fn format_paused_conf(conf: &FullConf, resume_index: u64) -> String {
    let mut scan = conf.scan.clone();
    scan.resume_index = resume_index;
    let section = output_section(&conf.output);
    let extras = EchoExtras {
        pcap_filename: conf.pcap_filename.as_deref(),
        ndjson_status: conf.ndjson_status,
        output_section: &section,
        nic_vlan: true,
    };
    let mut out = String::new();
    echo_with(&scan, false, &extras, &mut out);
    out
}

fn parse_format(value: &str) -> Result<Format, String> {
    // main-conf.c:1692-1708.
    let v = value.to_ascii_lowercase();
    Ok(match v.as_str() {
        "unknown(0)" | "interactive" => Format::Interactive,
        "list" => Format::List,
        "unicornscan" => Format::Unicornscan,
        "xml" => Format::Xml,
        "binary" => Format::Binary,
        "greppable" | "grepable" => Format::Grepable,
        "json" => Format::Json,
        "ndjson" => Format::Ndjson,
        "none" => Format::None,
        "hostonly" => Format::Hostonly,
        "certs" => Format::Certs,
        "redis" => Format::Redis,
        _ => return Err(format!("FAIL: unknown output-format: {value}")),
    })
}

/// `output-show` / `output-noshow` (main-conf.c:1715-1790): список через запятую.
fn apply_show(o: &mut OutputConfPatch, list: &str, on: bool, key: &str) -> Result<(), String> {
    for item in list.split(',').filter(|i| !i.is_empty()) {
        let v = Some(on);
        match item.to_ascii_lowercase().as_str() {
            "open" => o.show_open = v,
            "closed" | "close" => o.show_closed = v,
            "host" => o.show_host = v,
            "all" => (o.show_open, o.show_closed, o.show_host) = (v, v, v),
            _ => return Err(format!("FAIL: unknown '{key}' spec: {item}")),
        }
    }
    Ok(())
}

/// Читает вложенный файл. `true` значит, что файл пришёл через `resume` и его надо проверить
/// ([`crate::resume_file::read`]).
pub type Loader<'a> = &'a mut dyn FnMut(&Path, bool) -> Result<String, String>;

fn load(loader: Loader<'_>, path: &str) -> Result<String, String> {
    loader(Path::new(path), false).map_err(|e| format!("{path}: {e}"))
}

/// Начало текста отказа `--banner-types`: [`crate::error_text`] печатает его как есть.
pub const BAD_BANNER_APP: &str = "FAIL: bad banner app: ";

/// Значение `--banner-types` и ключей `banner-type(s)`, `banner-app(s)` (`src/main-conf.c:2683-2697`):
/// `masscan_string_to_app` (`src/masscan-app.c:61-112`, регистр важен, одно имя). Неизвестное имя (и `unknown`,
/// `error`, у которых номер 0 или нет имени в таблице разбора) это `LOG(0, "FAIL: bad banner app: %s\n", value);
/// fprintf(stderr, "err\n"); exit(1);`: текст отказа это обе строки.
pub fn banner_app(value: &str) -> Result<u16, String> {
    rmasscan_proto::app_from_name(value).ok_or_else(|| format!("{BAD_BANNER_APP}{value}\nerr"))
}

/// Индекс имени `ключ[N]` по правилу C: `masscan_set_parameter` (`src/main-conf.c:2437-2441`) берёт `ARRAY(name)`
/// (:881-890: цифры сразу за первой `[`, `parseInt` без знака с переносом по модулю 2^64, затем `unsigned`) и при
/// значении от 65536 печатает `"%s: bad index\n"` и выходит с кодом 1, до сравнения имени, то есть у любого ключа.
/// Имя без `[` и `[` без цифр это индекс 0, как у C.
pub(crate) fn check_c_index(name: &str) -> Result<(), String> {
    let Some((_, rest)) = name.split_once('[') else {
        return Ok(());
    };
    let n = rest
        .bytes()
        .take_while(u8::is_ascii_digit)
        .fold(0u64, |n, d| {
            n.wrapping_mul(10).wrapping_add(u64::from(d - b'0'))
        });
    if n % (1u64 << 32) >= 65536 {
        return Err(format!("{name}: bad index"));
    }
    Ok(())
}

/// Применяет одну пару `name = value` в позиции разбора (ключи правее
/// переопределяют ключи левее, как в `masscan_set_parameter`, main-conf.c:2429).
/// `line` это буфер строки C, если пара пришла из файла конфигурации (его читает
/// короткое написание `http-header`, [`apply_core_conf_kv`]); у файлов argv
/// (`-c`, `--resume`) его нет.
/// Отличия от C: неизвестный ключ и нечитаемый файл возвращают `Err` (C на
/// `conf`/`resume` молча продолжает, :3889-3900).
pub fn apply_conf_key(
    name: &str,
    value: &str,
    base: &mut FullConf,
    include_loader: Loader<'_>,
    depth: usize,
    line: Option<&ConfLineBuffer>,
) -> Result<(), String> {
    check_c_index(name)?;
    let o = &mut base.output;
    match normalize_key(name).as_str() {
        "conf" | "config" => {
            let text = load(include_loader, value)?;
            parse_conf_str(&text, base, include_loader, depth + 1)?;
        }
        "resume" => {
            // main-conf.c:2926-2928: читаем файл, затем `output-append = true`.
            // Сам файл и всё, что он подключает, читаются с проверкой владельца и прав.
            let mut strict = |p: &Path, _: bool| include_loader(p, true);
            let text = load(&mut strict, value)?;
            parse_conf_str(&text, base, &mut strict, depth + 1)?;
            base.output.append = Some(true);
            base.output.touch("append");
        }
        "includefile" => {
            // main-conf.c:2825-2836, `massip_parse_file`.
            let text = load(include_loader, value)?;
            parse_include_text(text.as_bytes(), value, &mut base.scan.targets)?;
        }
        // main-conf.c:2663–2674: порты без префикса получают префикс типа скана, заданного левее файла
        // (`FullConf::port_default`), а не всегда TCP.
        "ports" | "port" => {
            parse_ports_with(base.scan.targets.ports_mut(), value, base.port_default)
                .map_err(|e| ConfigError::from(e).to_string())?
        }
        // main-conf.c:2642-2662: фиксированный префикс ключа, как у ядра; `exclude-ports` (:2698-2714) берёт
        // префикс типа скана левее файла, как `ports` выше (`FullConf::port_default`).
        "tcpports" | "tcpport" => parse_ports_with(base.scan.targets.ports_mut(), value, TEMPL_TCP)
            .map_err(|e| ConfigError::from(e).to_string())?,
        "udpports" | "udpport" => parse_ports_with(base.scan.targets.ports_mut(), value, TEMPL_UDP)
            .map_err(|e| ConfigError::from(e).to_string())?,
        "oprotos" | "oproto" => {
            parse_ports_with(base.scan.targets.ports_mut(), value, TEMPL_OPROTO_FIRST)
                .map_err(|e| ConfigError::from(e).to_string())?
        }
        "excludeports" | "excludeport" => {
            parse_ports_with(base.scan.excludes.ports_mut(), value, base.port_default)
                .map_err(|e| ConfigError::from(e).to_string())?
        }
        "pcapfilename" | "pcap" => base.pcap_filename = Some(value.to_string()),
        // main-conf.c:2760-2762: C выполняет `banner1_test` при чтении строки и выходит; здесь только
        // первый в общем порядке запоминается, выполняет его `run` (строки правее в C недостижимы,
        // здесь по-прежнему применяются).
        "banner1" => {
            if base.banner1.is_none() {
                base.banner1 = Some(value.to_string());
            }
        }
        // main-conf.c:2976-2978: значение не читается, операция ставится всегда.
        "benchmark" => base.benchmark = true,
        "bannertypes" | "bannertype" | "bannerapps" | "bannerapp" => {
            base.scan.banner_types.insert(banner_app(value)?);
        }
        // `SET_hello_file` (`src/main-conf.c:1207-1254`): файл читает слой CLI и дальше это `hello-string[PORT]`;
        // набранное имя ключа несёт индекс, как в argv.
        "hellofile" | "hellofilename" => {
            crate::banner_settings::apply_hello_file(&mut base.scan, name, value)?;
        }
        "ndjsonstatus" | "statusndjson" => base.ndjson_status = parse_bool(value),
        // `SET_status_json` (main-conf.c:1519-1531): две строки C; C отбрасывает CONF_ERR и продолжает,
        // здесь отказ (Р17), как у argv в `refuse_json_status`.
        "jsonstatus" | "statusjson" => {
            return Err(format!(
                "[-] FAIL: {name} not supported, use --status-ndjson\n    hint: new-line delimited JSON status is what we use"
            ));
        }
        "outputfilename" | "outputfile" => {
            if o.format.is_none() {
                o.format = Some(Format::Xml);
            }
            o.filename = Some(value.to_string());
            o.touch("filename");
        }
        "outputformat" => {
            o.format = Some(parse_format(value)?);
            o.touch("format");
        }
        // main-conf.c:2891-2922: адрес ставит формат redis и имя `<redis>`, пароль хранится для AUTH.
        "redis" => {
            let mut dest = crate::args::parse_redis_dest(value)?;
            if let Some(prev) = &o.redis {
                dest.password.clone_from(&prev.password);
            }
            o.redis = Some(dest);
            o.format = Some(Format::Redis);
            o.filename = Some("<redis>".to_string());
            o.touch("format");
            o.touch("filename");
        }
        "redispwd" => {
            let dest = o.redis.get_or_insert_with(|| crate::output::RedisDest {
                addr: std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0),
                password: None,
            });
            dest.password = Some(value.to_string());
        }
        "outputshow" | "outputstatus" | "show" => {
            apply_show(o, value, true, "show")?;
            o.touch("show");
        }
        "outputnoshow" | "noshow" => {
            apply_show(o, value, false, "noshow")?;
            o.touch("show");
        }
        "outputshowopen" | "open" | "openonly" => {
            (o.show_open, o.show_closed, o.show_host) = (Some(true), Some(false), Some(false));
            o.touch("show");
        }
        "outputappend" | "appendoutput" => {
            o.append = Some(parse_bool(value));
            o.touch("append");
        }
        "outputflush" => {
            o.flush = Some(parse_bool(value));
            o.touch("flush");
        }
        // main-conf.c:2888-2890: `is_reason` в C никто не читает и эхо не печатает — принимается без эффекта.
        "reason" => {}
        "stylesheet" => {
            if o.format.is_none() {
                o.format = Some(Format::Xml);
            }
            o.stylesheet = Some(value.to_string());
            o.touch("style");
        }
        // Ротация вывода не поддерживается: отказ тем же текстом, что у ключей argv
        // (`Cli::output_options`), а не молчаливое игнорирование. Смягчённый читатель
        // `read_paused_conf` в core эти ключи по-прежнему пропускает: paused.conf от C
        // может их нести, а на содержание скана они не влияют.
        "rotate" | "outputrotate" | "rotateoutput" | "rotatetime" => {
            return Err("--rotate is not supported (output files are not rotated)".into());
        }
        "rotatedir" | "outputrotatedir" | "rotatedirectory" => {
            return Err("--rotate-dir is not supported (output files are not rotated)".into());
        }
        "rotateoffset" | "outputrotateoffset" => {
            return Err("--rotate-offset is not supported (output files are not rotated)".into());
        }
        "rotatesize" | "outputrotatefilesize" | "rotatefilesize" => {
            return Err("--rotate-size is not supported (output files are not rotated)".into());
        }
        _ => {
            let taken = match line {
                Some(line) => apply_core_conf_kv(&mut base.scan, name, value, line),
                None => apply_core_kv(&mut base.scan, name, value),
            }
            .map_err(|e| e.to_string())?;
            if !taken {
                return Err(format!("CONF: unknown config option: {name}={value}"));
            }
        }
    }
    Ok(())
}

/// Разбор текста файла конфигурации (`masscan_read_config_file`,
/// main-conf.c:3883-3924) поверх `base`: строки применяются по порядку.
/// `include_loader` читает вложенные файлы (`conf`, `resume`, `includefile`);
/// `depth` это текущая глубина, больше [`MAX_CONF_DEPTH`] даёт `Err`.
pub fn parse_conf_str(
    text: &str,
    base: &mut FullConf,
    include_loader: Loader<'_>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_CONF_DEPTH {
        return Err(format!(
            "configuration files nested deeper than {MAX_CONF_DEPTH} levels (a conf/resume cycle?)"
        ));
    }
    // Один буфер строки C на файл (`char line[65536]` кадра `masscan_read_config_file`, main-conf.c:3886).
    let mut line = ConfLineBuffer::default();
    for raw in text.split_inclusive('\n') {
        if let Some((name, value)) = line.feed(raw) {
            apply_conf_key(name, value, base, include_loader, depth, Some(&line))?;
        }
    }
    Ok(())
}

/// Сообщение об ошибке файла целей в форме C: `[-] file:line:col: invalid IP address on line #line`
/// (`massip_parse_file`, `massip-parse.c:880-891`); номер столбца считает и сбойный байт (`char_number++`).
fn include_error(file: &str, line: u64, col: u64) -> String {
    format!("{file}:{line}:{col}: invalid IP address on line #{line}")
}

/// Файл целей `-iL` / `includefile = FILE` (`massip_parse_file`, `massip-parse.c:822-947`, конечный автомат
/// `_parser_next` :171-770): записи разделяются пробелом, табуляцией, `\r`, `\n` и запятой; в начале записи
/// `#`, `;`, `/` и `-` начинают комментарий до конца строки; запись это `a.b.c.d`, `a.b.c.d-e.f.g.h` (дефис, байт
/// `0x96` или юникодные тире U+2010-2015) или `a.b.c.d/n`; октет не длиннее трёх цифр и не больше 255, префикс
/// не больше 32. Запись, начатая шестнадцатеричной буквой, `:`, `[` или числом, которое не помещается в октет либо
/// продолжается буквой или `:` (`_switch_to_ipv6`, :150-165), это IPv6: `a`, `a-b` или `a/n`, со скобками или без
/// ([`parse_ipv6_record_at`]). Последняя запись без `\n` принимается (C дописывает `\n` сам, :925-950).
///
/// Уже, чем C (Р1 стиля `--excludefile`, README): пустой октет
/// (`1..2.3`), завершающая точка (`1.2.3.`), пустой префикс (`1.2.3.4/`) и перевёрнутый диапазон отказывают, а C
/// молча читает их как `1.0.2.3`, `1.2.3.0` и `/0`; смешанная запись
/// `1.2.3.4-abcd::` и девять групп IPv6 отказывают, как в `--range`. Файл `-` (stdin) не поддерживается.
pub fn parse_include_text(text: &[u8], file: &str, out: &mut MassIp) -> Result<(), String> {
    let mut p = Include {
        b: text,
        i: 0,
        line: 1,
        col: 0,
        file,
    };
    while let Some(c) = p.peek() {
        match c {
            b' ' | b'\t' | b'\r' => p.bump(),
            b'\n' => p.newline(),
            b'#' | b';' | b'/' | b'-' => {
                while let Some(c) = p.peek() {
                    if c == b'\n' {
                        p.newline();
                        break;
                    }
                    p.bump();
                }
            }
            b'0'..=b'9' if !p.is_ipv6() => {
                let (begin, end) = p.record()?;
                out.ipv4_mut().add_range(begin, end);
            }
            b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b':' | b'[' => {
                let r = p.record6()?;
                out.ipv6_mut().add(r.begin, r.end);
            }
            _ => return Err(p.fail()),
        }
    }
    Ok(())
}

struct Include<'a> {
    b: &'a [u8],
    i: usize,
    line: u64,
    col: u64,
    file: &'a str,
}

impl Include<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn bump(&mut self) {
        self.i += 1;
        self.col += 1;
    }

    fn newline(&mut self) {
        self.i += 1;
        self.line += 1;
        self.col = 0;
    }

    /// Ошибка на следующем (ещё не прочитанном) байте; в конце файла это дописанный `\n`.
    fn fail(&self) -> String {
        include_error(self.file, self.line, self.col + 1)
    }

    /// Запись, начатая цифрой, это IPv6 (состояние `NUMBER0`, :643-670 и :745): число длиннее трёх цифр или больше
    /// 255, либо за ним шестнадцатеричная буква или `:`. Смотрит вперёд не дальше четырёх цифр.
    fn is_ipv6(&self) -> bool {
        let (mut v, mut digits) = (0u32, 0);
        for &c in &self.b[self.i..] {
            match c {
                b'0'..=b'9' => {
                    v = v * 10 + u32::from(c - b'0');
                    digits += 1;
                    if digits > 3 || v > 255 {
                        return true;
                    }
                }
                b'a'..=b'f' | b'A'..=b'F' | b':' => return true,
                _ => return false,
            }
        }
        false
    }

    /// Запись IPv6 вместе с разделителем.
    fn record6(&mut self) -> Result<Ipv6Range, String> {
        let r = parse_ipv6_record_at(self.b, &mut self.i, &mut self.col)
            .map_err(|_| include_error(self.file, self.line, self.col))?;
        if self.b[self.i - 1] == b'\n' {
            self.line += 1;
            self.col = 0;
        }
        Ok(r)
    }

    /// Десятичный октет: 1..=3 цифры, значение не больше 255.
    fn octet(&mut self) -> Result<u32, String> {
        let (mut v, mut digits) = (0u32, 0);
        while let Some(c @ b'0'..=b'9') = self.peek() {
            v = v * 10 + u32::from(c - b'0');
            digits += 1;
            if digits > 3 || v > 255 {
                self.bump();
                return Err(include_error(self.file, self.line, self.col));
            }
            self.bump();
        }
        if digits == 0 {
            return Err(self.fail());
        }
        Ok(v)
    }

    fn address(&mut self) -> Result<u32, String> {
        let mut a = self.octet()?;
        for _ in 0..3 {
            if self.peek() != Some(b'.') {
                return Err(self.fail());
            }
            self.bump();
            a = (a << 8) | self.octet()?;
        }
        Ok(a)
    }

    /// Разделитель после записи (`','`, пробел, табуляция, `\r`, `\n`, `':'`); конец файла это дописанный `\n`.
    fn terminator(&mut self) -> Result<(), String> {
        match self.peek() {
            Some(b',' | b' ' | b'\t' | b'\r' | b':') => self.bump(),
            Some(b'\n') => self.newline(),
            None => {}
            Some(_) => return Err(self.fail()),
        }
        Ok(())
    }

    /// Дефис диапазона: `-`, байт `0x96` или U+2010..U+2015 (`E2 80 90..95`), :540-555 и :593-620.
    fn dash(&mut self) -> bool {
        match (self.peek(), self.b.get(self.i + 1), self.b.get(self.i + 2)) {
            (Some(b'-' | 0x96), _, _) => self.bump(),
            (Some(0xe2), Some(0x80), Some(0x90..=0x95)) => {
                self.bump();
                self.bump();
                self.bump();
            }
            _ => return false,
        }
        true
    }

    fn record(&mut self) -> Result<(u32, u32), String> {
        let begin = self.address()?;
        if self.dash() {
            let end = self.address()?;
            if end < begin {
                return Err(self.fail());
            }
            self.terminator()?;
            return Ok((begin, end));
        }
        if self.peek() == Some(b'/') {
            self.bump();
            let (mut prefix, mut digits) = (0u32, 0);
            while let Some(c @ b'0'..=b'9') = self.peek() {
                prefix = prefix * 10 + u32::from(c - b'0');
                digits += 1;
                self.bump();
                if digits > 3 || prefix > 32 {
                    return Err(include_error(self.file, self.line, self.col));
                }
            }
            if digits == 0 {
                return Err(self.fail());
            }
            // `_ipv4_apply_cidr`: маска старших `prefix` бит, хвост заполняется единицами.
            let mask = (0xffff_ffff_0000_0000u64 >> prefix) as u32;
            let first = begin & mask;
            self.terminator()?;
            return Ok((first, first | !mask));
        }
        self.terminator()?;
        Ok((begin, begin))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmasscan_core::config::NicConfig;
    use rmasscan_core::scan::Shard;
    use rmasscan_core::targets::{add_target_string, parse_ports};

    fn no_include(_: &Path, _: bool) -> Result<String, String> {
        Err("no includes in this test".into())
    }

    /// `output-format = certs` читается (`main-conf.c:1701`) и пишется обратно (`main-conf.c:1676`); redis
    /// читается, пишется обратно и разбирает адрес с текстами отказов C.
    #[test]
    fn certs_output_format_roundtrips() {
        let mut base = FullConf::default();
        parse_conf_str(
            "output-format = certs\noutput-filename = c.out\n",
            &mut base,
            &mut no_include,
            0,
        )
        .unwrap();
        assert_eq!(base.output.format, Some(Format::Certs));
        assert!(output_section(&base.output).contains("output-format = certs\n"));
        // redis читается и пишется обратно; адрес из `redis =` ставит формат и имя `<redis>`.
        let mut other = FullConf::default();
        parse_conf_str(
            "redis = 127.0.0.1:6380\nredis-pwd = secret\n",
            &mut other,
            &mut no_include,
            0,
        )
        .unwrap();
        assert_eq!(other.output.format, Some(Format::Redis));
        assert_eq!(other.output.filename.as_deref(), Some("<redis>"));
        let dest = other.output.redis.as_ref().unwrap();
        assert_eq!(dest.addr.to_string(), "127.0.0.1:6380");
        assert_eq!(dest.password.as_deref(), Some("secret"));
        assert!(output_section(&other.output).contains("output-format = redis\n"));
        assert!(output_section(&other.output).contains("output-filename = <redis>\n"));
        // Плохой адрес — текст C (main-conf.c:2899, два пробела после `FAIL:`).
        let mut bad = FullConf::default();
        assert_eq!(
            parse_conf_str("redis = 999.1.1.1\n", &mut bad, &mut no_include, 0).unwrap_err(),
            "FAIL:  bad redis IP address: 999.1.1.1"
        );
    }

    /// Ротация в файле конфигурации отказывает тем же текстом, что ключи argv
    /// (`rotate_is_refused` в args.rs), а не молча игнорируется.
    #[test]
    fn rotate_keys_in_conf_are_refused_like_argv() {
        for (key, canonical) in [
            ("rotate", "--rotate"),
            ("output-rotate", "--rotate"),
            ("rotate-time", "--rotate"),
            ("rotate-dir", "--rotate-dir"),
            ("output-rotate-dir", "--rotate-dir"),
            ("rotate-directory", "--rotate-dir"),
            ("rotate-offset", "--rotate-offset"),
            ("rotate-size", "--rotate-size"),
            ("output-rotate-filesize", "--rotate-size"),
        ] {
            let mut base = FullConf::default();
            let err = parse_conf_str(&format!("{key} = 3600\n"), &mut base, &mut no_include, 0)
                .unwrap_err();
            assert_eq!(
                err,
                format!("{canonical} is not supported (output files are not rotated)"),
                "{key}"
            );
        }
    }

    /// Семейства портов в файле (main-conf.c:2642-2662, :2698-2714): фиксированные префиксы ключей и
    /// `exclude-ports` с префиксом типа скана левее файла (`port_default`), как у `ports =`.
    #[test]
    fn port_family_keys_in_conf_follow_c() {
        let mut base = FullConf {
            port_default: rmasscan_core::targets::TEMPL_UDP,
            ..FullConf::default()
        };
        parse_conf_str(
            "tcp-ports = 80\nudp-ports = 53\noprotos = 47\nexclude-ports = 53\n",
            &mut base,
            &mut no_include,
            0,
        )
        .unwrap();
        // Порты целей лежат сдвигами семейств; исключение 53 при UDP-умолчании это UDP 53, а не TCP 53:
        // после применения исключений остаются TCP 80 и oproto 47.
        base.scan.seed = 1;
        rmasscan_core::targets::add_target_string(base.scan.targets.ipv4_mut(), "10.0.0.1")
            .unwrap();
        let eff =
            rmasscan_core::config::validate(&base.scan, rmasscan_core::config::Operation::List)
                .unwrap();
        assert_eq!(eff.range(), 2);
    }

    fn sample() -> FullConf {
        let mut scan = ScanConfig {
            seed: 42,
            max_rate: 1000.0,
            retries: 2,
            shard: Shard { one: 2, of: 4 },
            ..ScanConfig::default()
        };
        add_target_string(scan.targets.ipv4_mut(), "198.18.0.0/24").unwrap();
        parse_ports(scan.targets.ports_mut(), "80,443").unwrap();
        add_target_string(scan.excludes.ipv4_mut(), "198.18.0.1").unwrap();
        scan.adapter_name = Some("eth0".into());
        scan.adapter_ip = Some(0xc612_0001);
        scan.adapter_mac = Some([2, 0, 0, 0, 0, 1]);
        scan.router_mac = Some([2, 0, 0, 0, 0, 2]);
        scan.nics = vec![
            NicConfig {
                adapter_name: Some("eth0".into()),
                adapter_ip: Some((0xc612_0001, 0xc612_0001)),
                adapter_mac: Some([2, 0, 0, 0, 0, 1]),
                router_mac_ipv4: Some([2, 0, 0, 0, 0, 2]),
                router_mac_ipv6: Some([2, 0, 0, 0, 0, 2]),
                ..NicConfig::default()
            },
            NicConfig {
                adapter_name: Some("eth1".into()),
                adapter_ip: Some((0xc612_0002, 0xc612_0002)),
                adapter_mac: Some([2, 0, 0, 0, 0, 3]),
                ..NicConfig::default()
            },
        ];
        FullConf {
            scan,
            output: OutputConfPatch {
                format: Some(Format::Json),
                filename: Some("scan.json".into()),
                ..OutputConfPatch::default()
            },
            pcap_filename: Some("cap.pcap".into()),
            ndjson_status: true,
            port_default: 0,
            banner1: None,
            banner1_pos: None,
            benchmark: false,
        }
    }

    /// Порядок секций `masscan_echo` (main-conf.c:3636-3780) с таблицей
    /// `config_parameters[]` (:2369): resume, seed, rate, shard, retries,
    /// pcap-filename, ndjson-status, двойной nocapture, SPACE, вывод, SPACE,
    /// адаптеры, цели.
    #[test]
    fn paused_conf_section_order_and_roundtrip_match_c() {
        let conf = sample();
        let text = format_paused_conf(&conf, 420);
        let expected = "\n# resume information\nresume-index = 420\nseed = 42\n\
rate = 1000      \nshard = 2/4\nretries = 2\n\
pcap-filename = cap.pcap\nndjson-status = true\n\
nocapture = servername\nnocapture = servername\n\
\n\
output-filename = scan.json\noutput-format = json\n\
\n\
adapter[0] = eth0\nadapter-ip[0] = 198.18.0.1\nadapter-mac[0] = 02-00-00-00-00-01\n\
router-mac-ipv4[0] = 02-00-00-00-00-02\nrouter-mac-ipv6[0] = 02-00-00-00-00-02\n\
adapter[1] = eth1\nadapter-ip[1] = 198.18.0.2\nadapter-mac[1] = 02-00-00-00-00-03\n\
# TARGET SELECTION (IP, PORTS, EXCLUDES)\nports = 80,443\n\
range = 198.18.0.0\nrange = 198.18.0.2-198.18.0.255\n";
        assert_eq!(text, expected);

        let mut back = FullConf::default();
        parse_conf_str(&text, &mut back, &mut no_include, 0).unwrap();
        assert_eq!(back.scan.resume_index, 420);
        assert_eq!(back.scan.shard, Shard { one: 2, of: 4 });
        assert_eq!(back.scan.retries, 2);
        assert_eq!(back.pcap_filename.as_deref(), Some("cap.pcap"));
        assert!(back.ndjson_status);
        assert_eq!(back.output.filename.as_deref(), Some("scan.json"));
        assert_eq!(back.output.format, Some(Format::Json));
        assert_eq!(back.scan.nics, conf.scan.nics);
        assert_eq!(format_paused_conf(&back, 420), text);
    }

    /// `adapter-vlan` есть в `paused.conf`, когда задан, и читается обратно; `--echo`, как у C, его не печатает.
    #[test]
    fn paused_conf_keeps_vlan_and_echo_does_not() {
        let mut conf = sample();
        conf.scan.nics[1].vlan_id = Some(42);
        let text = format_paused_conf(&conf, 420);
        assert!(text.contains("\nadapter-vlan[1] = 42\n"), "{text}");
        assert!(!text.contains("adapter-vlan[0]"), "{text}");
        let mut back = FullConf::default();
        parse_conf_str(&text, &mut back, &mut no_include, 0).unwrap();
        assert_eq!(back.scan.nics, conf.scan.nics);

        conf.scan.nics.remove(0);
        let text = format_paused_conf(&conf, 420);
        assert!(text.contains("\nadapter-vlan = 42\n"), "{text}");
        let mut echo = String::new();
        echo_with(&conf.scan, false, &EchoExtras::default(), &mut echo);
        assert!(!echo.contains("vlan"), "{echo}");
    }

    /// Review Focus 2: C сам пишет `adapter-port` из 17 портов (main.c:1318);
    /// `--resume` читает такой файл, принудительно ставит `output-append`
    /// (main-conf.c:2926-2928), а ключи правее переопределяют файл.
    #[test]
    fn reads_c_paused_conf_with_17_port_quirk_and_cli_overrides() {
        let c_text = "\n# resume information\nresume-index = 77\nseed = 9\nrate = 250.000000\n\
shard = 1/1\nnocapture = servername\nnocapture = servername\n\n\
output-filename = a.json\noutput-format = json\n\n\
adapter = lo\nadapter-ip = 10.0.0.2\nadapter-mac = 02-00-00-00-00-01\n\
router-mac-ipv4 = 02-00-00-00-00-02\nrouter-mac-ipv6 = 02-00-00-00-00-02\n\
adapter-port = 41234-41250\n\
# TARGET SELECTION (IP, PORTS, EXCLUDES)\nports = 80\nrange = 10.0.0.0/30\n";
        let mut base = FullConf::default();
        let mut loader = |p: &Path, _: bool| -> Result<String, String> {
            assert_eq!(p, Path::new("paused.conf"));
            Ok(c_text.to_string())
        };
        parse_conf_str(
            "resume = paused.conf\nrate = 500\n",
            &mut base,
            &mut loader,
            0,
        )
        .unwrap();

        assert_eq!(base.scan.source_port, Some((41234, 41250)));
        assert!(base.scan.nics[0].legacy_c_17_port_mask);
        assert_eq!(base.scan.resume_index, 77);
        assert_eq!(base.output.filename.as_deref(), Some("a.json"));
        assert_eq!(base.output.append, Some(true));
        // `rate = 500` стоит правее `resume` и переопределяет файл.
        assert_eq!(base.scan.max_rate, 500.0);
        assert_eq!(base.scan.seed, 9);
    }

    #[test]
    fn conf_include_resume_and_depth_limit() {
        // `conf = self` обрывается на глубине > 16 (Р7).
        let mut base = FullConf::default();
        let mut selfref =
            |_: &Path, _: bool| -> Result<String, String> { Ok("conf = self.conf\n".into()) };
        let err = parse_conf_str("conf = self.conf\n", &mut base, &mut selfref, 0).unwrap_err();
        assert!(err.contains("nested deeper than 16"), "{err}");
        // includefile добавляет цели; позднее значение правее переопределяет файл.
        let mut loader = |p: &Path, _: bool| -> Result<String, String> {
            if p == Path::new("t.txt") {
                Ok("10.0.0.0/30 # net\n\n".into())
            } else {
                Err("missing".into())
            }
        };
        let mut base = FullConf::default();
        parse_conf_str(
            "includefile = t.txt\nports = 80\nunknown-key = 1\n",
            &mut base,
            &mut loader,
            0,
        )
        .unwrap_err();
        assert_eq!(base.scan.targets.ipv4().len(), 1);
        let err = parse_conf_str("resume = gone.conf\n", &mut base, &mut loader, 0).unwrap_err();
        assert!(err.contains("gone.conf"), "{err}");
    }

    /// T2 M-6: `-iL` разбирает файл как `massip_parse_file` (`massip-parse.c:171-880`): токены через пробелы,
    /// табуляции, `\r`, `\n` и запятую; комментарий (`#`, `;`, `/`, `-`) в начале токена до конца строки; адрес,
    /// `a.b.c.d-e.f.g.h` (в том числе юникодные тире), `a.b.c.d/n`; октеты до 255 и трёх цифр, префикс до 32.
    #[test]
    fn includefile_grammar_follows_massip_parse_file() {
        let parse = |text: &str| -> Result<Vec<(u32, u32)>, String> {
            let mut base = FullConf::default();
            parse_include_text(text.as_bytes(), "t.txt", &mut base.scan.targets)?;
            let mut v: Vec<(u32, u32)> = base
                .scan
                .targets
                .ipv4()
                .as_slice()
                .iter()
                .map(|r| (r.begin, r.end))
                .collect();
            v.sort_unstable();
            Ok(v)
        };
        let ip = |a: u8, b: u8, c: u8, d: u8| u32::from_be_bytes([a, b, c, d]);
        // Несколько записей в строке через запятую и пробелы, комментарии всех видов, без завершающей строки.
        let got = parse(
            "198.18.0.1,198.18.0.3  198.18.1.0/24\t# comment\n; semi\n// slash\n- dash\r\n\n198.18.2.5-198.18.2.9\n198.18.3.7",
        )
        .unwrap();
        assert_eq!(
            got,
            [
                (ip(198, 18, 0, 1), ip(198, 18, 0, 1)),
                (ip(198, 18, 0, 3), ip(198, 18, 0, 3)),
                (ip(198, 18, 1, 0), ip(198, 18, 1, 255)),
                (ip(198, 18, 2, 5), ip(198, 18, 2, 9)),
                (ip(198, 18, 3, 7), ip(198, 18, 3, 7)),
            ]
        );
        // CIDR маскирует хвост адреса (`_ipv4_apply_cidr`), /0 и /32 допустимы.
        assert_eq!(
            parse("198.18.2.3/16").unwrap(),
            [(ip(198, 18, 0, 0), ip(198, 18, 255, 255))]
        );
        assert_eq!(
            parse("1.2.3.4/32").unwrap(),
            [(ip(1, 2, 3, 4), ip(1, 2, 3, 4))]
        );
        // Юникодное тире U+2013 (E2 80 93) и байт 0x96 как дефис в диапазоне.
        assert_eq!(
            parse("198.18.0.1\u{2013}198.18.0.4\n").unwrap(),
            [(ip(198, 18, 0, 1), ip(198, 18, 0, 4))]
        );
        // Ошибки с номером строки и столбца, как `[-] file:line:col: invalid IP address on line #line`.
        for (text, line, col) in [
            ("198.18.0.1\n198.18.0.256\n", 2, 12),
            ("198.18.0.1\n\n1.2.3.4/33\n", 3, 10),
            ("1.2.3\n", 1, 6),
            ("1.2.3.4x\n", 1, 8),
            ("1.2.3.4-5.6.7.8-9\n", 1, 16),
            (",1.2.3.4\n", 1, 1),
            ("1.2.3.4,,5.6.7.8\n", 1, 9),
            ("1.2.3.4#c\n", 1, 8),
        ] {
            let e = parse(text).unwrap_err();
            assert_eq!(
                e,
                format!("t.txt:{line}:{col}: invalid IP address on line #{line}"),
                "{text:?}"
            );
        }
        // Осознанно уже C: пустой октет, завершающая точка, пустой префикс, перевёрнутый диапазон.
        for text in [
            "1..2.3\n",
            "1.2.3.\n",
            "1.2.3.4/\n",
            "198.18.0.9-198.18.0.1\n",
        ] {
            assert!(parse(text).is_err(), "{text:?}");
        }
    }

    /// IPv6 в файле целей: оба списка из одного файла, разделители и комментарии общие с IPv4. Каждый успешный и
    /// ошибочный случай (кроме последних трёх) сверен с бинарником C 8e6b3b0 (`-iL FILE -p80 --echo`).
    #[test]
    fn includefile_takes_ipv6_like_massip_parse_file() {
        let parse = |text: &str| -> Result<(usize, Vec<String>), String> {
            let mut base = FullConf::default();
            parse_include_text(text.as_bytes(), "t.txt", &mut base.scan.targets)?;
            let t = &base.scan.targets;
            let v6 = t.ipv6().as_slice().iter();
            let v6 = v6.map(|r| format!("{:x}-{:x}", r.begin, r.end)).collect();
            Ok((t.ipv4().as_slice().len(), v6))
        };
        let (v4, v6) = parse(
            "198.18.0.1,2001:db8::1\t[2001:db8::]/120 # c\n; ::9\n[::5]-[::7]\r\nfe80::a\n256::1 198.18.3.7\n::/126:FD00::1",
        )
        .unwrap();
        assert_eq!(v4, 2);
        assert_eq!(
            v6,
            [
                // Соседняя запись внутри предыдущей сливается с ней (`range6list_add_range`).
                "20010db8000000000000000000000000-20010db80000000000000000000000ff",
                "5-7",
                "fe80000000000000000000000000000a-fe80000000000000000000000000000a",
                "2560000000000000000000000000001-2560000000000000000000000000001",
                "0-3",
                "fd000000000000000000000000000001-fd000000000000000000000000000001",
            ]
        );
        // Столбец это `p->char_number` C: возвращённый автоматом байт (`i--`) считается дважды.
        for (text, line, col) in [
            ("abc\n", 1, 5),
            ("1234\n", 1, 6),
            ("256.1.1.1\n", 1, 4),
            ("::1%eth0\n", 1, 4),
            ("198.18.0.1\n1::2::3\n", 2, 7),
            ("::1/129\n", 1, 8),
            ("::1/", 1, 6),
            ("25g\n", 1, 3),
            ("25:g\n", 1, 5),
            ("::1 ::1 zz\n", 1, 11),
            ("::1\n::1]\n", 2, 4),
            ("::ffff:1.2.3.4\n", 1, 9),
            // Уже C: перевёрнутый диапазон, девять групп (там запись за границу массива), смешанная запись.
            ("::5-::2\n", 1, 10),
            ("1:2:3:4:5:6:7:8:9\n", 1, 20),
            ("1.2.3.4-abcd::\n", 1, 9),
        ] {
            let e = parse(text).unwrap_err();
            assert_eq!(
                e,
                format!("t.txt:{line}:{col}: invalid IP address on line #{line}"),
                "{text:?}"
            );
        }
        // Ключ `includefile` файла конфигурации идёт тем же путём.
        let mut base = FullConf::default();
        let mut load = |_: &Path, _: bool| Ok("2001:db8::1\n198.18.0.1\n".to_string());
        parse_conf_str("includefile = t.txt\n", &mut base, &mut load, 0).unwrap();
        assert_eq!(base.scan.targets.ipv4().as_slice().len(), 1);
        assert_eq!(base.scan.targets.ipv6().len(), 1);
    }
}
