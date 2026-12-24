//! Шаблон TCP SYN и заполнение цели (AGPL-3.0). Порт `src/templ-pkt.c`
//! (`default_tcp_template` :30, `_template_init` :1218, `template_set_target_ipv4`
//! :877), masscan © Robert David Graham (github.com/robertdavidgraham/masscan,
//! HEAD 8e6b3b0). Кадры должны совпадать побайтно с C.

use crate::checksum::{
    checksum_ipv6, fold, ip_header_checksum, sctp_crc32c, tcp_ipv4_partial, udp_ipv4_checksum,
    word_sum,
};
use crate::cookie::{icmp_echo_cookie, icmp6_echo_cookie};
use crate::payloads::PayloadEntry;
use crate::targets::TEMPL_ICMP_ECHO;

/// Тип канального уровня (спека §4.8): `PCAP_DLT_ETHERNET` 1, `PCAP_DLT_NULL` 0,
/// `PCAP_DLT_RAW` 12.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkType {
    Ethernet,
    Null,
    Raw,
}

/// `default_tcp_template`, templ-pkt.c:30-53: Ethernet 14 + IP 20 + TCP 20 +
/// опция MSS 1460 (`02 04 05 b4`), всего 58 байт.
pub const DEFAULT_TCP_TEMPLATE: &[u8] = &[
    // Ethernet: dst, src, ethertype IPv4
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x08, 0x00,
    // IP: 0x45, tos, total length 0x2c, id, flags/frag, TTL 255, proto TCP, checksum, src, dst
    0x45, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0xff, 0x06, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0,
    // TCP: ports, seqno, ack, header length 0x60, SYN, window 1024, checksum, urgent
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x60, 0x02, 0x04, 0x01, 0xff, 0xff, 0x00, 0x00,
    // опция MSS 1460
    0x02, 0x04, 0x05, 0xb4,
];

/// main-conf.c:2143 `default_mss`.
pub const DEFAULT_TCP_MSS: u16 = 1460;
/// main-conf.c:2201 `default_value`.
pub const DEFAULT_TCP_WSCALE: u8 = 3;
/// main-conf.c:2254 `default_value`.
pub const DEFAULT_TCP_TSECHO: u32 = 0x1234_5678;

/// Опции TCP SYN (templ-tcp-hdr.c:1066-1119, main-conf.c:2141-2345).
/// `Default`: MSS 1460 включён, остальное выключено. Порядок опций в
/// кадре: `mss -> sackok -> wscale -> tsecho`. Один тип на `config` и `packet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeaderOptions {
    pub mss: Option<u16>,
    pub sackok: bool,
    pub wscale: Option<u8>,
    pub tsecho: Option<u32>,
}

impl Default for TcpHeaderOptions {
    fn default() -> Self {
        TcpHeaderOptions {
            mss: Some(DEFAULT_TCP_MSS),
            sackok: false,
            wscale: None,
            tsecho: None,
        }
    }
}

/// Параметры зонда поверх шаблона: `--ttl`, `--badsum` и опции TCP.
/// `Default` даёт байты `DEFAULT_TCP_TEMPLATE` (TTL 255, MSS 1460).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketModifiers {
    pub ttl: u8,
    pub badsum: bool,
    pub tcp: TcpHeaderOptions,
}

impl Default for PacketModifiers {
    fn default() -> Self {
        PacketModifiers {
            ttl: 255,
            badsum: false,
            tcp: TcpHeaderOptions::default(),
        }
    }
}

/// Байты опций TCP SYN: все четыре опции занимают 19 байт, с выравниванием 20, поэтому `doff <= 10`.
struct TcpOptionBytes {
    buf: [u8; 20],
    len: usize,
}

impl TcpOptionBytes {
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Байты опций TCP, дополненные нулями (EOL) до границы 4 байт
/// (templ-tcp-hdr.c:1066-1119 `templ_tcp_apply_options`, :843 `tcp_add_opt`).
/// Буфер нулевой, поэтому дополнение это округление длины вверх до кратной 4.
fn tcp_option_bytes(o: &TcpHeaderOptions) -> TcpOptionBytes {
    let mut buf = [0u8; 20];
    let mut len = 0;
    let mut put = |bytes: &[u8]| {
        buf[len..len + bytes.len()].copy_from_slice(bytes);
        len += bytes.len();
    };
    if let Some(mss) = o.mss {
        // kind 2, len 4.
        put(&[2, 4]);
        put(&mss.to_be_bytes());
    }
    if o.sackok {
        // kind 4, len 2.
        put(&[4, 2]);
    }
    if let Some(ws) = o.wscale {
        // kind 3, len 3.
        put(&[3, 3, ws]);
    }
    if let Some(ts) = o.tsecho {
        // kind 8, len 10: TSval и нулевой TSecr. Все 4 байта значения (Р9:
        // C затирает `field[2]` на :1111-1112 и теряет `ts >> 8`).
        put(&[8, 10]);
        put(&ts.to_be_bytes());
        put(&[0; 4]);
    }
    TcpOptionBytes {
        buf,
        len: len.next_multiple_of(4),
    }
}

/// DATALINK KLUDGE, templ-pkt.c:1342-1360, общий для четырёх шаблонов IPv4: Ethernet остаётся как есть, у `DLT_NULL`
/// 14 байт Ethernet заменяет 4-байтный `linkproto` (см. [`TcpSynTemplate::new`]), у `DLT_RAW` кадр начинается с IP.
/// Возвращает пакет и новые смещения IP и L4.
fn relink(
    px: Vec<u8>,
    link: LinkType,
    offset_ip: usize,
    offset_l4: usize,
) -> (Vec<u8>, usize, usize) {
    match link {
        LinkType::Ethernet => (px, offset_ip, offset_l4),
        LinkType::Null => {
            let mut p = 2u32.to_ne_bytes().to_vec();
            p.extend_from_slice(&px[offset_ip..]);
            (p, 4, offset_l4 - (offset_ip - 4))
        }
        LinkType::Raw => (px[offset_ip..].to_vec(), 0, offset_l4 - offset_ip),
    }
}

/// `template_set_vlan`, templ-pkt.c:1491-1522: вставить `81 00` и младшие 16 бит `vlan`
/// после MAC источника Ethernet-кадра и сдвинуть смещения IP/L4 на 4. Кадр короче 14 байт
/// C пропускает без изменений.
fn set_vlan(px: &mut Vec<u8>, offset_ip: &mut usize, offset_l4: &mut usize, vlan: u32) {
    if px.len() < 14 {
        return;
    }
    px.splice(12..12, [0x81, 0x00, (vlan >> 8) as u8, vlan as u8]);
    *offset_ip += 4;
    *offset_l4 += 4;
}

/// Заголовок длиной `N` с байта `at`: шаблоны держат заголовки IP и L4 целиком, поэтому паники здесь не бывает.
fn header<const N: usize>(out: &mut [u8], at: usize) -> &mut [u8; N] {
    out[at..]
        .first_chunk_mut::<N>()
        .expect("the template holds the whole header")
}

/// Поля IPv4-заголовка, которые `template_set_target_ipv4` пишет в каждый кадр (templ-pkt.c:942-988): полная длина,
/// ID, адреса и сумма. Сумма идёт приращением от `base` вместо полного пересчёта (:988): `base` это сумма заголовка
/// шаблона при нулевых ID, сумме и адресах (у UDP вызывающий прибавляет к ней полную длину: она зависит от нагрузки),
/// к ней прибавляются младшие 16 бит `ip_id` и 16-битные половины адресов. Результат равен полному пересчёту для
/// любых входов: обе суммы положительны (слово `0x45xx` есть всегда) и равны по модулю 0xFFFF, а свёртка
/// положительного числа даёт представителя в 1..=0xFFFF.
fn write_ipv4_header(
    ip: &mut [u8; 20],
    base: u64,
    total_length: u16,
    ip_id: u32,
    ip_me: u32,
    ip_them: u32,
) {
    ip[2..4].copy_from_slice(&total_length.to_be_bytes());
    ip[4..6].copy_from_slice(&(ip_id as u16).to_be_bytes());
    ip[12..16].copy_from_slice(&ip_me.to_be_bytes());
    ip[16..20].copy_from_slice(&ip_them.to_be_bytes());
    let sum = base
        + u64::from(ip_id & 0xFFFF)
        + u64::from(ip_me >> 16)
        + u64::from(ip_me & 0xFFFF)
        + u64::from(ip_them >> 16)
        + u64::from(ip_them & 0xFFFF);
    ip[10..12].copy_from_slice(&(!fold(sum)).to_be_bytes());
}

/// Заведомо неверная TCP-сумма для `--badsum` (Р9): `csum - 1`. Для 0 нужна
/// единица: `0xFFFF` это тот же ноль в арифметике дополнения до единицы и
/// сумма осталась бы верной.
fn corrupt_tcp_checksum(csum: u16) -> u16 {
    if csum == 0 { 1 } else { csum - 1 }
}

/// Готовый шаблон с частичными суммами (`struct TemplatePacket.ipv4`).
#[derive(Clone, Debug)]
pub struct TcpSynTemplate {
    packet: Vec<u8>,
    offset_ip: usize,
    offset_tcp: usize,
    checksum_ip: u16,
    checksum_tcp: u16,
    badsum: bool,
}

impl TcpSynTemplate {
    /// `_template_init` для TCP, templ-pkt.c:1218-1352.
    ///
    /// Значение `linkproto` для `DLT_NULL`: C пишет литерал `int linkproto = 2;
    /// /* AF_INET */` (templ-pkt.c:1343), а не системную константу, и копирует `int`
    /// в порядке байт хоста (:1349). Порт делает то же: 2 в порядке байт хоста
    /// (`to_ne_bytes`), на всех целевых платформах (LE) это `02 00 00 00`. Значения
    /// `AF_INET` на Linux и macOS оба равны 2; расхождение есть только у `AF_INET6`
    /// (:1100 `#define AF_INET6 23`, :1161), к IPv4 это не относится.
    pub fn new(source_mac: [u8; 6], router_mac: [u8; 6], link: LinkType) -> Self {
        Self::new_with_options(source_mac, router_mac, link, &PacketModifiers::default())
    }

    /// [`TcpSynTemplate::new`] с `--ttl`, `--badsum` и опциями TCP
    /// (templ-pkt.c:1474-1488 `template_set_ttl`, templ-tcp-hdr.c:1066-1119).
    /// При `PacketModifiers::default()` байты равны `DEFAULT_TCP_TEMPLATE`.
    pub fn new_with_options(
        source_mac: [u8; 6],
        router_mac: [u8; 6],
        link: LinkType,
        mods: &PacketModifiers,
    ) -> Self {
        // Базовые 54 байта и опции TCP отдельно.
        let mut px = DEFAULT_TCP_TEMPLATE[..54].to_vec();
        px.extend_from_slice(tcp_option_bytes(&mods.tcp).as_slice());
        let (offset_ip, offset_tcp, offset_app) = (14usize, 34usize, px.len());
        // Длина IP и смещение данных TCP под новые опции.
        let tcp_len = offset_app - offset_tcp;
        px[offset_ip + 2..offset_ip + 4]
            .copy_from_slice(&((offset_app - offset_ip) as u16).to_be_bytes());
        px[offset_tcp + 12] = ((tcp_len / 4) as u8) << 4;
        // templ-pkt.c:1483 `px[offset+8] = ttl`; сумма IP пересчитывается ниже.
        px[offset_ip + 8] = mods.ttl;

        // MAC-адреса, templ-pkt.c:1272-1273.
        px[0..6].copy_from_slice(&router_mac);
        px[6..12].copy_from_slice(&source_mac);

        // Обнулить поля, которые заполнит build_syn, templ-pkt.c:1290-1292:
        // IP ID, checksum, адреса.
        px[offset_ip + 4..offset_ip + 6].fill(0);
        px[offset_ip + 10..offset_ip + 12].fill(0);
        px[offset_ip + 12..offset_ip + 20].fill(0);
        let checksum_ip = ip_header_checksum(&px, offset_ip, px.len());

        // templ-pkt.c:1317-1318: байты TCP 0..8 (порты и seqno; комментарий C
        // говорит только о порте назначения, но memset покрывает оба) и checksum.
        px[offset_tcp..offset_tcp + 8].fill(0);
        px[offset_tcp + 16..offset_tcp + 18].fill(0);
        let checksum_tcp = tcp_ipv4_partial(&px, offset_ip, offset_tcp, offset_app);

        // DATALINK KLUDGE, templ-pkt.c:1342-1360.
        let (packet, offset_ip, offset_tcp) = relink(px, link, offset_ip, offset_tcp);
        Self {
            packet,
            offset_ip,
            offset_tcp,
            checksum_ip,
            checksum_tcp,
            badsum: mods.badsum,
        }
    }

    /// `tmpl->proto == Proto_TCP` (templ-pkt.c:1319, selftest :1524).
    pub fn proto_is_tcp(&self) -> bool {
        self.packet.get(self.offset_ip + 9) == Some(&6)
    }

    /// `template_set_vlan` для этого шаблона: тег 802.1Q перед EtherType (только Ethernet).
    pub fn set_vlan(&mut self, vlan: u32) {
        if self.offset_ip == 14 {
            set_vlan(
                &mut self.packet,
                &mut self.offset_ip,
                &mut self.offset_tcp,
                vlan,
            );
        }
    }

    /// Частичная IP-сумма шаблона, templ-pkt.c:1293.
    pub fn checksum_ip(&self) -> u16 {
        self.checksum_ip
    }

    /// Байты шаблона (канал, IPv4, TCP с опциями SYN) и смещения IP и TCP: кадры стека копируют шаблон целиком
    /// (`memcpy(px + 0, tmpl->ipv4.packet, ...)`, templ-pkt.c:445) и пишут поверх свои поля
    /// ([`crate::tcp_frame::TcpFrameBuilder`]).
    pub(crate) fn frame_template(&self) -> (&[u8], usize, usize) {
        (&self.packet, self.offset_ip, self.offset_tcp)
    }

    /// `template_set_target_ipv4`, ветка `Proto_TCP`, templ-pkt.c:942-1021.
    /// `out` очищается и получает кадр целиком.
    pub fn build_syn(
        &self,
        ip_them: u32,
        port_them: u16,
        ip_me: u32,
        port_me: u16,
        seqno: u32,
        out: &mut Vec<u8>,
    ) {
        out.clear();
        out.extend_from_slice(&self.packet);
        let (oi, ot) = (self.offset_ip, self.offset_tcp);
        let ip_id = ip_them ^ u32::from(port_them) ^ seqno; // :942
        let total_length = (self.packet.len() - oi) as u16;
        // :988 приращением; длина постоянна и уже в `checksum_ip`.
        let base = u64::from(self.checksum_ip);
        write_ipv4_header(header(out, oi), base, total_length, ip_id, ip_me, ip_them);

        let tcp = header::<20>(out, ot);
        tcp[0..2].copy_from_slice(&port_me.to_be_bytes());
        tcp[2..4].copy_from_slice(&port_them.to_be_bytes());
        tcp[4..8].copy_from_slice(&seqno.to_be_bytes());

        // :1009-1018: сумма в uint64_t, три свёртки, инверсия.
        let xsum = u64::from(self.checksum_tcp)
            + u64::from(ip_me)
            + u64::from(ip_them)
            + u64::from(port_me)
            + u64::from(port_them)
            + u64::from(seqno);
        let mut csum = !fold(xsum);
        if self.badsum {
            // Р9: IPv4-сумма остаётся верной, портится только L4.
            csum = corrupt_tcp_checksum(csum);
        }
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    }
}

/// `AF_INET6` хоста, как его пишет C в первые 4 байта кадра DLT_NULL (`*(int*)buf = AF_INET6`, templ-pkt.c:1160-1162,
/// в порядке байт хоста). :1100 задаёт 23 только для Windows, на остальных платформах подставляется значение из
/// `<sys/socket.h>`: macOS 30, FreeBSD и DragonFly 28, OpenBSD и NetBSD 24, Linux и Android 10. У IPv4 в той же ветке
/// стоит литерал 2 (:1343), поэтому там платформа не важна.
#[cfg(windows)]
const AF_INET6: u32 = 23;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
const AF_INET6: u32 = 30;
#[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
const AF_INET6: u32 = 28;
#[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
const AF_INET6: u32 = 24;
#[cfg(not(any(
    windows,
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
const AF_INET6: u32 = 10;

/// Кадр шаблона IPv6 (`_template_init_ipv6`, templ-pkt.c:1110-1202) вокруг готового сегмента L4 `segment`: канальный
/// заголовок, 40 байт IPv6 (версия 6, класс трафика и метка потока 0, `payload_length`, `next`, hop limit `ttl`, адреса
/// нулевые) и сегмент. Возвращает кадр и смещения IP и L4. Общий для TCP, UDP, SCTP и ICMPv6.
fn ipv6_template(
    source_mac: [u8; 6],
    router_mac_ipv6: [u8; 6],
    link: LinkType,
    next: u8,
    ttl: u8,
    segment: &[u8],
) -> (Vec<u8>, usize, usize) {
    let mut packet = Vec::new();
    match link {
        LinkType::Ethernet => {
            packet.extend_from_slice(&router_mac_ipv6);
            packet.extend_from_slice(&source_mac);
            packet.extend_from_slice(&[0x86, 0xdd]);
        }
        LinkType::Null => packet.extend_from_slice(&AF_INET6.to_ne_bytes()),
        LinkType::Raw => {}
    }
    let offset_ip = packet.len();
    packet.extend_from_slice(&[0x60, 0, 0, 0]);
    packet.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    packet.extend_from_slice(&[next, ttl]);
    packet.extend_from_slice(&[0u8; 32]);
    let offset_l4 = packet.len();
    packet.extend_from_slice(segment);
    (packet, offset_ip, offset_l4)
}

/// Поля заголовка IPv6, которые `template_set_target_ipv6` пишет в каждый кадр (templ-pkt.c:747-786): `payload_length` по
/// готовому кадру и адреса. Суммы у заголовка IPv6 нет.
fn write_ipv6_header(out: &mut [u8], offset_ip: usize, ip_me: u128, ip_them: u128) {
    let payload_length = (out.len() - offset_ip - 40) as u16;
    let ip = header::<40>(out, offset_ip);
    ip[4..6].copy_from_slice(&payload_length.to_be_bytes());
    ip[8..24].copy_from_slice(&ip_me.to_be_bytes());
    ip[24..40].copy_from_slice(&ip_them.to_be_bytes());
}

/// Шаблон TCP SYN поверх IPv6 (`struct TemplatePacket.ipv6`): 78 байт (Ethernet 14 + IPv6 40 + TCP 20 + MSS 4)
/// по умолчанию, 64 у Raw, 68 у Null.
///
/// C строит его из уже готового IPv4-шаблона (`_template_init_ipv6`, templ-pkt.c:1110-1202): копирует TCP-сегмент
/// (с опциями; порты, seqno и сумма обнулены `_template_init`, :1317-1318) за 40-байтный заголовок IPv6 (`memmove`
/// :1149, `memset` :1155), пишет `0x60` (:1178), `payload_length = ipv4.length - offset_tcp` (:1135, :1184-1185),
/// Next Header из IPv4-протокола, 6 (:1189) и hop limit `0xFF` (:1199). Ethernet: dst это `router_mac_ipv6`, ethertype
/// `86 dd` (:1163-1172), src MAC остаётся `source_mac` (:1273).
///
/// Hop limit берётся из `mods.ttl` (по умолчанию `0xFF`; исправляет баг C в `template_set_ttl`,
/// `templ-pkt.c:1473-1488`, который правил только `ipv4.packet`, баг B5). `--badsum` и опции TCP
/// действуют как у IPv4-шаблона ([`TcpSynTemplate`]).
#[derive(Clone, Debug)]
pub struct Tcp6SynTemplate {
    packet: Vec<u8>,
    offset_ip: usize,
    offset_tcp: usize,
    badsum: bool,
}

impl Tcp6SynTemplate {
    /// Шаблон с параметрами по умолчанию (MSS 1460, hop limit 255, без `--badsum`).
    pub fn new(source_mac: [u8; 6], router_mac_ipv6: [u8; 6], link: LinkType) -> Self {
        Self::new_with_options(
            source_mac,
            router_mac_ipv6,
            link,
            &PacketModifiers::default(),
        )
    }

    /// [`Tcp6SynTemplate::new`] с `--ttl` (hop limit), `--badsum` и опциями TCP.
    pub fn new_with_options(
        source_mac: [u8; 6],
        router_mac_ipv6: [u8; 6],
        link: LinkType,
        mods: &PacketModifiers,
    ) -> Self {
        // TCP-сегмент IPv4-шаблона: базовые 20 байт и опции; порты, seqno и сумма нулевые (:1317-1318).
        let mut tcp = DEFAULT_TCP_TEMPLATE[34..54].to_vec();
        tcp.extend_from_slice(tcp_option_bytes(&mods.tcp).as_slice());
        tcp[12] = ((tcp.len() / 4) as u8) << 4;
        tcp[0..8].fill(0);
        tcp[16..18].fill(0);

        let (packet, offset_ip, offset_tcp) =
            ipv6_template(source_mac, router_mac_ipv6, link, 6, mods.ttl, &tcp);
        Self {
            packet,
            offset_ip,
            offset_tcp,
            badsum: mods.badsum,
        }
    }

    /// `tmpl->proto == Proto_TCP`: Next Header шаблона это 6.
    pub fn proto_is_tcp(&self) -> bool {
        self.packet.get(self.offset_ip + 6) == Some(&6)
    }

    /// Байты шаблона и смещения IP и TCP, как у [`TcpSynTemplate`] (`memcpy(px, tmpl->ipv6.packet, ...)`,
    /// templ-pkt.c:527).
    pub(crate) fn frame_template(&self) -> (&[u8], usize, usize) {
        (&self.packet, self.offset_ip, self.offset_tcp)
    }

    /// `template_set_target_ipv6`, ветка `Proto_TCP`, templ-pkt.c:662-804 (payload_length :747, адреса :748-786, порты
    /// и seqno :789-796, сумма :800 `checksum_ipv6(px + offset_ip + 8, px + offset_ip + 24, 6, length - offset_tcp, ..)`).
    /// Источник идёт первым (`offset_ip + 8` это `ip_me`, `+ 24` это `ip_them`). `out` очищается и получает кадр.
    pub fn build_syn(
        &self,
        ip_them: u128,
        port_them: u16,
        ip_me: u128,
        port_me: u16,
        seqno: u32,
        out: &mut Vec<u8>,
    ) {
        out.clear();
        out.extend_from_slice(&self.packet);
        let (oi, ot) = (self.offset_ip, self.offset_tcp);
        write_ipv6_header(out, oi, ip_me, ip_them);
        out[ot..ot + 2].copy_from_slice(&port_me.to_be_bytes());
        out[ot + 2..ot + 4].copy_from_slice(&port_them.to_be_bytes());
        out[ot + 4..ot + 8].copy_from_slice(&seqno.to_be_bytes());
        // Поле суммы в шаблоне нулевое; `checksum_ipv6` вычитает его всё равно (util-checksum.c:136-143).
        let mut csum = checksum_ipv6(ip_me, ip_them, 6, &out[ot..]);
        if self.badsum {
            // Р9, как у IPv4: портится только сумма L4.
            csum = corrupt_tcp_checksum(csum);
        }
        out[ot + 16..ot + 18].copy_from_slice(&csum.to_be_bytes());
    }
}

/// `default_icmp_ping_template`, templ-pkt.c:105-136: Ethernet 14 + IP 20 (`ip_len = 76`, TTL 255, proto 1) + ICMP
/// Echo Request 8 (`08 00`, сумма 0, `[id|seq]` 0) + 48 байт паттерна `0x08..=0x37`, всего 90 байт.
pub const DEFAULT_ICMP_PING_TEMPLATE: &[u8] = &[
    // Ethernet: dst, src, ethertype IPv4
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x08, 0x00,
    // IP: 0x45, tos, total length 0x4c, id, flags/frag, TTL 255, proto ICMP, checksum, src, dst
    0x45, 0x00, 0x00, 0x4c, 0x00, 0x00, 0x00, 0x00, 0xff, 0x01, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0,
    // ICMP: type 8, code 0, checksum, id, seqno
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // паттерн 0x08..=0x37
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
];

/// Шаблон ICMP Echo Request (`Proto_ICMP_ping`) с частичными суммами.
#[derive(Clone, Debug)]
pub struct IcmpEchoTemplate {
    packet: Vec<u8>,
    offset_ip: usize,
    offset_icmp: usize,
    /// Сумма IP-заголовка шаблона при нулевых ID, сумме и адресах (как `checksum_ip` у TCP).
    ip_base: u16,
    /// Сумма ICMP-сообщения без инверсии при нулевых `[id|seq]`: `icmp_checksum2`, templ-pkt.c:320-336.
    checksum_icmp: u16,
}

impl IcmpEchoTemplate {
    /// `_template_init` для ICMP, templ-pkt.c:1285-1313; `--ttl` как `template_set_ttl` (:1474-1488).
    /// Опции TCP и `--badsum` к ICMP не относятся (в C `badsum` ни на что не влияет: main-conf.c:2758).
    pub fn new(source_mac: [u8; 6], router_mac: [u8; 6], link: LinkType, ttl: u8) -> Self {
        let mut px = DEFAULT_ICMP_PING_TEMPLATE.to_vec();
        let (offset_ip, offset_icmp) = (14usize, 34usize);
        px[0..6].copy_from_slice(&router_mac);
        px[6..12].copy_from_slice(&source_mac);
        px[offset_ip + 8] = ttl;
        // :1290-1292: ID, сумма и адреса обнуляются перед частичной суммой.
        px[offset_ip + 4..offset_ip + 6].fill(0);
        px[offset_ip + 10..offset_ip + 12].fill(0);
        px[offset_ip + 12..offset_ip + 20].fill(0);
        let ip_base = ip_header_checksum(&px, offset_ip, px.len());
        // icmp_checksum2: сумма слов всего сообщения (поле суммы и [id|seq] нулевые), три свёртки.
        let checksum_icmp = fold(word_sum(&px[offset_icmp..]));
        // DATALINK KLUDGE, templ-pkt.c:1342-1360 (как у TCP).
        let (packet, offset_ip, offset_icmp) = relink(px, link, offset_ip, offset_icmp);
        Self {
            packet,
            offset_ip,
            offset_icmp,
            ip_base,
            checksum_icmp,
        }
    }

    /// `template_set_vlan` для этого шаблона (только Ethernet).
    pub fn set_vlan(&mut self, vlan: u32) {
        if self.offset_ip == 14 {
            set_vlan(
                &mut self.packet,
                &mut self.offset_ip,
                &mut self.offset_icmp,
                vlan,
            );
        }
    }

    /// `template_set_target_ipv4`, ветка `Proto_ICMP_ping`, templ-pkt.c:942-988 и :1065-1080. `seqno` вызывающего
    /// потока (cookie с реальным `port_me`) идёт только в `ip_id`; `[id|seq]` это `icmp_echo_cookie` с
    /// `port_me = 0`. `out` очищается и получает кадр целиком.
    pub fn build_echo(
        &self,
        ip_them: u32,
        ip_me: u32,
        seqno: u32,
        entropy: u64,
        out: &mut Vec<u8>,
    ) {
        out.clear();
        out.extend_from_slice(&self.packet);
        let (oi, oc) = (self.offset_ip, self.offset_icmp);
        // :942: `port_them` здесь индекс Templ_ICMP_echo (196608), в ip_id берутся младшие 16 бит.
        let ip_id = ip_them ^ TEMPL_ICMP_ECHO ^ seqno;
        let total_length = (self.packet.len() - oi) as u16;
        // :988 приращением; длина постоянна и уже в `ip_base`.
        let base = u64::from(self.ip_base);
        write_ipv4_header(header(out, oi), base, total_length, ip_id, ip_me, ip_them);

        // :1067-1079: cookie в [id|seq], сумма = ~fold(checksum_tcp + cookie) в uint64_t.
        let cookie = icmp_echo_cookie(ip_them, ip_me, entropy);
        let csum = !fold(u64::from(self.checksum_icmp) + u64::from(cookie));
        let icmp = header::<8>(out, oc);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        icmp[4..8].copy_from_slice(&cookie.to_be_bytes());
    }
}

/// `default_udp_template`, templ-pkt.c:56-74: Ethernet 14 + IP 20 (`ip_len = 28`, TTL 255, proto 17) + UDP 8
/// (порт источника `0xfedc`, длина 8, сумма 0), всего 42 байта без нагрузки.
pub const DEFAULT_UDP_TEMPLATE: &[u8] = &[
    // Ethernet: dst, src, ethertype IPv4
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x08, 0x00,
    // IP: 0x45, tos, total length 28, id, flags/frag, TTL 255, proto UDP, checksum, src, dst
    0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0xff, 0x11, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0,
    // UDP: порт источника, порт назначения, длина 8, сумма
    0xfe, 0xdc, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00,
];

/// Шаблон UDP (`Proto_UDP`). Нагрузка подставляется при сборке кадра (`udp_payload_fixup`, templ-pkt.c:618), поэтому
/// частичной суммы UDP в шаблоне нет: она считается по готовой датаграмме.
#[derive(Clone, Debug)]
pub struct UdpTemplate {
    packet: Vec<u8>,
    offset_ip: usize,
    offset_udp: usize,
    /// Сумма IP-заголовка шаблона при нулевых ID, сумме, адресах и полной длине: длина зависит от нагрузки.
    ip_base: u16,
}

impl UdpTemplate {
    /// `_template_init` для UDP, templ-pkt.c:1285-1313; `--ttl` как `template_set_ttl` (:1474-1488). Опции TCP и
    /// `--badsum` к UDP не относятся (в C `badsum` ни на что не влияет: main-conf.c:2758).
    pub fn new(source_mac: [u8; 6], router_mac: [u8; 6], link: LinkType, ttl: u8) -> Self {
        let mut px = DEFAULT_UDP_TEMPLATE.to_vec();
        let (offset_ip, offset_udp) = (14usize, 34usize);
        px[0..6].copy_from_slice(&router_mac);
        px[6..12].copy_from_slice(&source_mac);
        px[offset_ip + 8] = ttl;
        // :1290-1292: ID, сумма и адреса обнуляются; :1311-1313 сумма UDP тоже.
        px[offset_ip + 4..offset_ip + 6].fill(0);
        px[offset_ip + 10..offset_ip + 12].fill(0);
        px[offset_ip + 12..offset_ip + 20].fill(0);
        px[offset_udp + 6..offset_udp + 8].fill(0);
        // База суммы по копии заголовка с нулевой длиной; в шаблоне длина остаётся 28, кадр её перезаписывает.
        let mut ip = [0u8; 20];
        ip.copy_from_slice(&px[offset_ip..offset_ip + 20]);
        ip[2..4].fill(0);
        let ip_base = ip_header_checksum(&ip, 0, ip.len());
        // DATALINK KLUDGE, templ-pkt.c:1342-1360 (как у TCP).
        let (packet, offset_ip, offset_udp) = relink(px, link, offset_ip, offset_udp);
        Self {
            packet,
            offset_ip,
            offset_udp,
            ip_base,
        }
    }

    /// `template_set_vlan` для этого шаблона (только Ethernet).
    pub fn set_vlan(&mut self, vlan: u32) {
        if self.offset_ip == 14 {
            set_vlan(
                &mut self.packet,
                &mut self.offset_ip,
                &mut self.offset_udp,
                vlan,
            );
        }
    }

    /// `template_set_target_ipv4`, ветка `Proto_UDP`, templ-pkt.c:903-906, :942-988 и :1023-1047. `port_them`
    /// 16-битный (`port_them &= 0xFFFF`, :905), `ip_id = ip_them ^ port_them ^ seqno`. Нагрузка `payload` (если есть)
    /// берётся с мутацией cookie по `seqno`; без записи уходит 0 байт (:630). Длины IP и UDP считаются по итоговому кадру.
    /// Сумма UDP это RFC 768; результат 0 уходит как `0xFFFF` (C пишет 0). `out` очищается и получает кадр целиком.
    pub fn build_udp(
        &self,
        (ip_them, port_them): (u32, u16),
        (ip_me, port_me): (u32, u16),
        seqno: u32,
        payload: Option<&PayloadEntry>,
        out: &mut Vec<u8>,
    ) {
        out.clear();
        out.extend_from_slice(&self.packet);
        if let Some(e) = payload {
            e.append_with_cookie(seqno, out);
        }
        let (oi, ou) = (self.offset_ip, self.offset_udp);
        let ip_id = ip_them ^ u32::from(port_them) ^ seqno; // :942
        let total_length = (out.len() - oi) as u16;
        // :988 приращением; длины в `ip_base` нет, она зависит от нагрузки.
        let base = u64::from(self.ip_base) + u64::from(total_length);
        write_ipv4_header(header(out, oi), base, total_length, ip_id, ip_me, ip_them);

        let udp_length = (out.len() - ou) as u16; // :1030 `length - offset_app + 8`
        let udp = header::<8>(out, ou);
        udp[0..2].copy_from_slice(&port_me.to_be_bytes());
        udp[2..4].copy_from_slice(&port_them.to_be_bytes());
        udp[4..6].copy_from_slice(&udp_length.to_be_bytes());
        udp[6..8].fill(0);
        let csum = udp_ipv4_checksum(ip_me, ip_them, &out[ou..]);
        header::<8>(out, ou)[6..8].copy_from_slice(&csum.to_be_bytes());
    }
}

/// Шаблон UDP поверх IPv6 (`tmpl->ipv6` у `Proto_UDP`): 62 байта Ethernet без нагрузки. Нагрузка подставляется при сборке
/// кадра, как у [`UdpTemplate`]. Hop limit это `--ttl` (у C всегда 255, см. [`Tcp6SynTemplate`]); тега 802.1Q у шаблонов
/// IPv6 нет, как в C.
#[derive(Clone, Debug)]
pub struct Udp6Template {
    packet: Vec<u8>,
    offset_ip: usize,
    offset_udp: usize,
}

impl Udp6Template {
    /// `_template_init_ipv6` поверх шаблона UDP (templ-pkt.c:1110-1202): Next Header 17.
    pub fn new(source_mac: [u8; 6], router_mac_ipv6: [u8; 6], link: LinkType, ttl: u8) -> Self {
        let (packet, offset_ip, offset_udp) = ipv6_template(
            source_mac,
            router_mac_ipv6,
            link,
            17,
            ttl,
            &DEFAULT_UDP_TEMPLATE[34..42],
        );
        Self {
            packet,
            offset_ip,
            offset_udp,
        }
    }

    /// `template_set_target_ipv6`, ветка `Proto_UDP`, templ-pkt.c:805-820, с `udp_payload_fixup` (:618-657): нагрузка
    /// `payload` с мутацией cookie по `seqno`, без записи 0 байт. Длина UDP и `payload_length` считаются по готовому кадру.
    /// Сумма это RFC 8200 §8.1 с псевдозаголовком IPv6.
    ///
    /// Отличие от C: сумма, получившаяся 0, уходит как `0xFFFF`. C пишет 0, а датаграмму UDP с нулевой суммой по IPv6
    /// получатель обязан отбросить (RFC 8200 §8.1), и цель молча пропала бы из результатов.
    pub fn build_udp(
        &self,
        (ip_them, port_them): (u128, u16),
        (ip_me, port_me): (u128, u16),
        seqno: u32,
        payload: Option<&PayloadEntry>,
        out: &mut Vec<u8>,
    ) {
        out.clear();
        out.extend_from_slice(&self.packet);
        if let Some(e) = payload {
            e.append_with_cookie(seqno, out);
        }
        write_ipv6_header(out, self.offset_ip, ip_me, ip_them);
        let ou = self.offset_udp;
        let udp_length = (out.len() - ou) as u16;
        let udp = header::<8>(out, ou);
        udp[0..2].copy_from_slice(&port_me.to_be_bytes());
        udp[2..4].copy_from_slice(&port_them.to_be_bytes());
        udp[4..6].copy_from_slice(&udp_length.to_be_bytes());
        udp[6..8].fill(0);
        let csum = match checksum_ipv6(ip_me, ip_them, 17, &out[ou..]) {
            0 => 0xffff,
            c => c,
        };
        header::<8>(out, ou)[6..8].copy_from_slice(&csum.to_be_bytes());
    }
}

/// Шаблон SCTP INIT поверх IPv6 (`tmpl->ipv6` у `Proto_SCTP`): 86 байт Ethernet. Hop limit и теги как у
/// [`Udp6Template`].
#[derive(Clone, Debug)]
pub struct Sctp6Template {
    packet: Vec<u8>,
    offset_ip: usize,
    offset_sctp: usize,
}

impl Sctp6Template {
    /// `_template_init_ipv6` поверх шаблона SCTP (templ-pkt.c:1110-1202): Next Header 132.
    pub fn new(source_mac: [u8; 6], router_mac_ipv6: [u8; 6], link: LinkType, ttl: u8) -> Self {
        let (packet, offset_ip, offset_sctp) = ipv6_template(
            source_mac,
            router_mac_ipv6,
            link,
            132,
            ttl,
            &DEFAULT_SCTP_INIT_TEMPLATE[34..],
        );
        Self {
            packet,
            offset_ip,
            offset_sctp,
        }
    }

    /// `template_set_target_ipv6`, ветка `Proto_SCTP`, templ-pkt.c:821-838: порты, `initiate_tag = seqno`, CRC-32C
    /// сегмента. Псевдозаголовка у SCTP нет, поэтому сегмент тот же, что по IPv4.
    pub fn build_init(
        &self,
        (ip_them, port_them): (u128, u16),
        (ip_me, port_me): (u128, u16),
        seqno: u32,
        out: &mut Vec<u8>,
    ) {
        out.clear();
        out.extend_from_slice(&self.packet);
        write_ipv6_header(out, self.offset_ip, ip_me, ip_them);
        let o = self.offset_sctp;
        let sctp = header::<20>(out, o);
        sctp[0..2].copy_from_slice(&port_me.to_be_bytes());
        sctp[2..4].copy_from_slice(&port_them.to_be_bytes());
        sctp[16..20].copy_from_slice(&seqno.to_be_bytes());
        let crc = sctp_crc32c(&out[o..]);
        header::<12>(out, o)[8..12].copy_from_slice(&crc.to_be_bytes());
    }
}

/// Шаблон ICMPv6 Echo Request (`tmpl->ipv6` у `Proto_ICMP_ping`): 110 байт Ethernet, тело то же, что по IPv4. Hop limit
/// и теги как у [`Udp6Template`].
#[derive(Clone, Debug)]
pub struct Icmp6EchoTemplate {
    packet: Vec<u8>,
    offset_ip: usize,
    offset_icmp: usize,
}

impl Icmp6EchoTemplate {
    /// `_template_init_ipv6` поверх шаблона ICMP (templ-pkt.c:1110-1202): Next Header 58, тип 8 становится 128
    /// (:1190-1195).
    pub fn new(source_mac: [u8; 6], router_mac_ipv6: [u8; 6], link: LinkType, ttl: u8) -> Self {
        let mut segment = DEFAULT_ICMP_PING_TEMPLATE[34..].to_vec();
        segment[0] = 128;
        let (packet, offset_ip, offset_icmp) =
            ipv6_template(source_mac, router_mac_ipv6, link, 58, ttl, &segment);
        Self {
            packet,
            offset_ip,
            offset_icmp,
        }
    }

    /// `template_set_target_ipv6`, ветка `Proto_ICMP_ping`, templ-pkt.c:839-852: `[id|seq]` это [`icmp6_echo_cookie`],
    /// сумма с псевдозаголовком IPv6 (RFC 4443 §2.3).
    pub fn build_echo(&self, ip_them: u128, ip_me: u128, entropy: u64, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(&self.packet);
        write_ipv6_header(out, self.offset_ip, ip_me, ip_them);
        let o = self.offset_icmp;
        let cookie = icmp6_echo_cookie(ip_them, ip_me, entropy);
        header::<8>(out, o)[4..8].copy_from_slice(&cookie.to_be_bytes());
        let csum = checksum_ipv6(ip_me, ip_them, 58, &out[o..]);
        header::<8>(out, o)[2..4].copy_from_slice(&csum.to_be_bytes());
    }
}

/// `default_sctp_template`, templ-pkt.c:76-102: Ethernet 14 + IP 20 (`ip_len = 52`, TTL 255, proto 132) + общий
/// заголовок SCTP 12 (порты и vtag 0) + чанк INIT 20 (`01 00 00 14`, initiate_tag, a_rwnd `0x00008000`, исходящих
/// потоков 10, входящих 2048, initial TSN `0x461adf3d`), всего 66 байт. Сумма и initiate_tag шаблона (`58e45d36`,
/// `9e8d5225`) при сборке кадра перезаписываются.
pub const DEFAULT_SCTP_INIT_TEMPLATE: &[u8] = &[
    // Ethernet: dst, src, ethertype IPv4
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x08, 0x00,
    // IP: 0x45, tos, total length 0x34, id, flags/frag, TTL 255, proto SCTP, checksum, src, dst
    0x45, 0x00, 0x00, 0x34, 0x00, 0x00, 0x00, 0x00, 0xff, 0x84, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
    // SCTP: порт источника, порт назначения, verification tag, CRC-32C
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x58, 0xe4, 0x5d, 0x36,
    // чанк INIT: тип 1, флаги 0, длина 20, initiate tag, a_rwnd, outbound 10, inbound 2048, initial TSN
    0x01, 0x00, 0x00, 0x14, 0x9e, 0x8d, 0x52, 0x25, 0x00, 0x00, 0x80, 0x00, 0x00, 0x0a, 0x08, 0x00,
    0x46, 0x1a, 0xdf, 0x3d,
];

/// Шаблон SCTP INIT (`Proto_SCTP`). Частичной суммы SCTP нет: CRC-32C считается по готовому пакету (32 байта).
#[derive(Clone, Debug)]
pub struct SctpTemplate {
    packet: Vec<u8>,
    offset_ip: usize,
    offset_sctp: usize,
    /// Сумма IP-заголовка шаблона при нулевых ID, сумме и адресах (как `checksum_ip` у TCP).
    ip_base: u16,
}

impl SctpTemplate {
    /// `_template_init` для SCTP, templ-pkt.c:1285-1313 и :1330-1335; `--ttl` как `template_set_ttl`
    /// (:1474-1488). Опции TCP и `--badsum` к SCTP не относятся.
    pub fn new(source_mac: [u8; 6], router_mac: [u8; 6], link: LinkType, ttl: u8) -> Self {
        let mut px = DEFAULT_SCTP_INIT_TEMPLATE.to_vec();
        let (offset_ip, offset_sctp) = (14usize, 34usize);
        px[0..6].copy_from_slice(&router_mac);
        px[6..12].copy_from_slice(&source_mac);
        px[offset_ip + 8] = ttl;
        // :1290-1292: ID, сумма и адреса обнуляются.
        px[offset_ip + 4..offset_ip + 6].fill(0);
        px[offset_ip + 10..offset_ip + 12].fill(0);
        px[offset_ip + 12..offset_ip + 20].fill(0);
        let ip_base = ip_header_checksum(&px, offset_ip, px.len());
        // DATALINK KLUDGE, templ-pkt.c:1342-1360 (как у TCP).
        let (packet, offset_ip, offset_sctp) = relink(px, link, offset_ip, offset_sctp);
        Self {
            packet,
            offset_ip,
            offset_sctp,
            ip_base,
        }
    }

    /// `template_set_vlan` для этого шаблона (только Ethernet).
    pub fn set_vlan(&mut self, vlan: u32) {
        if self.offset_ip == 14 {
            set_vlan(
                &mut self.packet,
                &mut self.offset_ip,
                &mut self.offset_sctp,
                vlan,
            );
        }
    }

    /// `template_set_target_ipv4`, ветка `Proto_SCTP`, templ-pkt.c:907-910, :942-988 и :1048-1064. `port_them`
    /// 16-битный (`port_them &= 0xFFFF`, :909), `ip_id = ip_them ^ port_them ^ seqno`, `seqno` (cookie с индексом
    /// `Templ_SCTP + порт`) идёт в `initiate_tag`, verification tag остаётся 0. CRC-32C пишется так, как его пишет C
    /// (значение `sctp_checksum` big-endian: на проводе стандартный CRC-32C little-endian). `out` очищается и
    /// получает кадр целиком.
    pub fn build_init(
        &self,
        (ip_them, port_them): (u32, u16),
        (ip_me, port_me): (u32, u16),
        seqno: u32,
        out: &mut Vec<u8>,
    ) {
        out.clear();
        out.extend_from_slice(&self.packet);
        let (oi, os) = (self.offset_ip, self.offset_sctp);
        let ip_id = ip_them ^ u32::from(port_them) ^ seqno; // :942
        let total_length = (self.packet.len() - oi) as u16;
        // :988 приращением; длина постоянна и уже в `ip_base`.
        let base = u64::from(self.ip_base);
        write_ipv4_header(header(out, oi), base, total_length, ip_id, ip_me, ip_them);

        // Общий заголовок SCTP 12 байт и начало чанка INIT: initiate_tag на 16..20.
        let sctp = header::<20>(out, os);
        sctp[0..2].copy_from_slice(&port_me.to_be_bytes());
        sctp[2..4].copy_from_slice(&port_them.to_be_bytes());
        sctp[16..20].copy_from_slice(&seqno.to_be_bytes());
        let xsum = sctp_crc32c(&out[os..]);
        header::<20>(out, os)[8..12].copy_from_slice(&xsum.to_be_bytes());
    }
}

/// `default_arp_template`, templ-pkt.c:162-176: Ethernet 14 (адресат `ff..ff`, тип `0x0806`) + ARP 28 (hardware 1,
/// protocol `0x0800`, длины 6 и 4, opcode 1 = request, `sha`/`spa`/`tha`/`tpa` нулевые), всего 42 байта.
pub const DEFAULT_ARP_TEMPLATE: &[u8] = &[
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // Ethernet: адресат
    0, 0, 0, 0, 0, 0, // Ethernet: источник
    0x08, 0x06, // тип Ethernet: ARP
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00,
    0x01, // hardware, protocol, длины, opcode = request
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // sha, spa
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // tha, tpa
];

/// Шаблон ARP who-has (`Proto_ARP`, `--arp`). Всегда Ethernet, широковещание: в C адресат шаблона это
/// `router_mac_ipv4`, а `--arpscan` ставит его в `ff-ff-ff-ff-ff-ff` (main-conf.c:1099), и шлюз при этом не
/// резолвится (main-initadapter.c:170). У ARP нет IP-заголовка, поэтому нет ни TTL, ни сумм, ни вариантов
/// `DLT_NULL`/`DLT_RAW`.
#[derive(Clone, Debug)]
pub struct ArpTemplate {
    packet: Vec<u8>,
    offset_arp: usize,
}

impl ArpTemplate {
    /// `_template_init` для ARP, templ-pkt.c:1272-1281: MAC источника попадает и в Ethernet, и в `sha`.
    pub fn new(source_mac: [u8; 6]) -> Self {
        let mut packet = DEFAULT_ARP_TEMPLATE.to_vec();
        packet[6..12].copy_from_slice(&source_mac);
        packet[22..28].copy_from_slice(&source_mac);
        Self {
            packet,
            offset_arp: 14,
        }
    }

    /// `template_set_vlan` для этого шаблона: тег 802.1Q перед EtherType.
    pub fn set_vlan(&mut self, vlan: u32) {
        if self.offset_arp == 14 {
            let mut l4 = self.offset_arp;
            set_vlan(&mut self.packet, &mut self.offset_arp, &mut l4, vlan);
        }
    }

    /// `template_set_target_ipv4`, ветка `Templ_ARP`, templ-pkt.c:914-928: `spa = ip_me`, `tpa = ip_them`.
    /// `out` очищается и получает кадр целиком.
    pub fn build_arp(&self, ip_them: u32, ip_me: u32, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(&self.packet);
        out[self.offset_arp + 14..self.offset_arp + 18].copy_from_slice(&ip_me.to_be_bytes());
        out[self.offset_arp + 24..self.offset_arp + 28].copy_from_slice(&ip_them.to_be_bytes());
    }
}

/// Независимая проверка TCP-суммы Ethernet-кадра (RFC 1071): псевдозаголовок +
/// весь сегмент, включая поле checksum, должны свернуться в 0xFFFF.
#[cfg(test)]
pub(crate) fn tcp_checksum_is_valid(f: &[u8]) -> bool {
    let seg = &f[34..];
    let mut sum: u32 = 6 + seg.len() as u32;
    for c in f[26..34].chunks(2).chain(seg.chunks(2)) {
        sum += u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum == 0xFFFF
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum;
    use crate::cookie::syn_cookie_ipv4;

    fn hex6(s: &str) -> [u8; 6] {
        let mut o = [0u8; 6];
        for i in 0..6 {
            o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        o
    }
    fn hexv(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }
    fn tmpl(link: LinkType) -> TcpSynTemplate {
        TcpSynTemplate::new(hex6("001122334455"), hex6("665544332211"), link)
    }

    #[test]
    fn default_template_is_58_bytes() {
        assert_eq!(DEFAULT_TCP_TEMPLATE.len(), 58);
    }

    #[test]
    fn syn_frame_fixed_fields() {
        let t = tmpl(LinkType::Ethernet);
        let mut f = Vec::new();
        t.build_syn(0x0a00_0001, 80, 0xc0a8_0101, 40000, 0x1234_5678, &mut f);
        assert_eq!(f.len(), 58);
        assert_eq!(&f[0..6], &hex6("665544332211"));
        assert_eq!(&f[6..12], &hex6("001122334455"));
        assert_eq!(&f[12..14], &[0x08, 0x00]);
        assert_eq!(f[14], 0x45);
        assert_eq!(f[22], 0xff);
        assert_eq!(f[23], 0x06);
        let ip_id = (0x0a00_0001u32 ^ 80 ^ 0x1234_5678) as u16;
        assert_eq!(&f[18..20], &ip_id.to_be_bytes());
        assert_eq!(&f[26..30], &0xc0a8_0101u32.to_be_bytes());
        assert_eq!(&f[30..34], &0x0a00_0001u32.to_be_bytes());
        assert_eq!(&f[34..36], &40000u16.to_be_bytes());
        assert_eq!(&f[36..38], &80u16.to_be_bytes());
        assert_eq!(&f[38..42], &0x1234_5678u32.to_be_bytes());
        assert_eq!(f[46], 0x60);
        assert_eq!(f[47], 0x02);
        assert_eq!(&f[48..50], &[0x04, 0x01]);
        assert_eq!(&f[54..58], &[0x02, 0x04, 0x05, 0xb4]);
    }

    #[test]
    fn syn_frame_checksums_validate() {
        let t = tmpl(LinkType::Ethernet);
        let mut f = Vec::new();
        t.build_syn(0x0808_0808, 443, 0x0a00_0002, 12345, 0xdead_beef, &mut f);
        assert_eq!(checksum::ip_header_checksum(&f, 14, 34), 0xffff);
        assert!(tcp_checksum_is_valid(&f));
        // Независимо через checksum_ipv4: вычитает текущее поле и инвертирует.
        let c = checksum::checksum_ipv4(0x0a00_0002, 0x0808_0808, 6, &f[34..]);
        assert_eq!(&f[50..52], &c.to_be_bytes());
    }

    #[test]
    fn vlan_tag_is_inserted_before_ethertype() {
        // template_set_vlan (templ-pkt.c:1491-1522): тег после MAC источника, остальной кадр
        // сдвигается на 4 байта без изменения IP/TCP и их сумм (суммы от L2 не зависят).
        let mut t = tmpl(LinkType::Ethernet);
        let mut plain = Vec::new();
        t.build_syn(
            0x0808_0808,
            443,
            0x0a00_0002,
            12345,
            0xdead_beef,
            &mut plain,
        );
        t.set_vlan(0x1234);
        let mut tagged = Vec::new();
        t.build_syn(
            0x0808_0808,
            443,
            0x0a00_0002,
            12345,
            0xdead_beef,
            &mut tagged,
        );
        assert_eq!(tagged.len(), plain.len() + 4);
        assert_eq!(&tagged[..12], &plain[..12]);
        assert_eq!(&tagged[12..16], &[0x81, 0x00, 0x12, 0x34]);
        assert_eq!(&tagged[16..], &plain[12..]);
        assert_eq!(checksum::ip_header_checksum(&tagged, 18, 38), 0xffff);
        // DLT_NULL: тега нет (set_vlan смотрит смещение Ethernet).
        let mut n = tmpl(LinkType::Null);
        let mut before = Vec::new();
        n.build_syn(0x0808_0808, 443, 0x0a00_0002, 12345, 7, &mut before);
        n.set_vlan(9);
        let mut after = Vec::new();
        n.build_syn(0x0808_0808, 443, 0x0a00_0002, 12345, 7, &mut after);
        assert_eq!(before, after);
        // ARP: тело сдвигается целиком, spa/tpa пишутся по сдвинутому смещению.
        let mut a = ArpTemplate::new(hex6("020000000001"));
        let mut plain = Vec::new();
        a.build_arp(0xc612_0002, 0xc612_0001, &mut plain);
        a.set_vlan(42);
        let mut tagged = Vec::new();
        a.build_arp(0xc612_0002, 0xc612_0001, &mut tagged);
        assert_eq!(tagged.len(), plain.len() + 4);
        assert_eq!(&tagged[12..16], &[0x81, 0x00, 0x00, 0x2a]);
        assert_eq!(&tagged[16..], &plain[12..]);
    }

    #[test]
    fn syn_checksums_validate_when_u64_sum_exceeds_2_pow_32() {
        // checksum_tcp + ip_me + ip_them + ports + seqno > 2^32: свёртка через
        // u32 дала бы другой результат.
        let t = tmpl(LinkType::Ethernet);
        let (me, them, seq) = (0xC0A8_0101u32, 0xFFFF_FFFEu32, 0xFFFF_FFFFu32);
        assert!(u64::from(me) + u64::from(them) + u64::from(seq) > 1 << 32);
        let mut f = Vec::new();
        t.build_syn(them, 0xFFFF, me, 0xFFFF, seq, &mut f);
        assert!(tcp_checksum_is_valid(&f));
        assert_eq!(checksum::ip_header_checksum(&f, 14, 34), 0xffff);
        t.build_syn(0xFFFF_FFFF, 65535, 0xFFFF_FFFF, 65535, 0xFFFF_FFFF, &mut f);
        assert!(tcp_checksum_is_valid(&f));
    }

    #[test]
    fn template_proto_detection() {
        assert!(tmpl(LinkType::Ethernet).proto_is_tcp());
        assert!(tmpl(LinkType::Null).proto_is_tcp());
        assert!(tmpl(LinkType::Raw).proto_is_tcp());
    }

    #[test]
    fn null_and_raw_are_trimmed_ethernet_frames() {
        let (them, pt, me, pm, seq) = (0x0a00_0001, 80, 0xc0a8_0101, 40000, 0x1234_5678);
        let (mut e, mut n, mut r) = (Vec::new(), Vec::new(), Vec::new());
        tmpl(LinkType::Ethernet).build_syn(them, pt, me, pm, seq, &mut e);
        tmpl(LinkType::Null).build_syn(them, pt, me, pm, seq, &mut n);
        tmpl(LinkType::Raw).build_syn(them, pt, me, pm, seq, &mut r);
        assert_eq!(r.len(), 44);
        assert_eq!(n.len(), 48);
        assert_eq!(&r[..], &e[14..]);
        assert_eq!(&n[4..], &e[14..]);
        // templ-pkt.c:1343,1349: литерал 2 в порядке байт хоста (LE).
        assert_eq!(&n[0..4], &2u32.to_ne_bytes());
        #[cfg(target_endian = "little")]
        assert_eq!(&n[0..4], &[2, 0, 0, 0]);
    }

    /// Кадры из настоящего C (templ-pkt.c:1290-1352, :942-1021 дословно):
    /// кадры посчитаны харнесом ревьюера (не закоммичен); воспроизводятся
    /// линковкой немодифицированного templ-pkt.c (8e6b3b0).
    /// seqno = (unsigned)syn_cookie_ipv4 (main.c:402), энтропия 0x1122334455667788.
    /// (link, ip_them, port_them, ip_me, port_me, seqno, кадр). Первые три строки:
    /// принудительный seqno 0xFFFFFFFF и сумма u64 > 2^32.
    const C_FRAMES: &[(u8, u32, u16, u32, u16, u32, &str)] = &[
        (
            0,
            4294967294,
            65535,
            3232235777,
            65535,
            4294967295,
            "66554433221100112233445508004500002cfffe0000ff06fa24c0a80101fffffffeffffffffffffffff0000000060020401d27d0000020405b4",
        ),
        (
            1,
            4294967294,
            65535,
            3232235777,
            65535,
            4294967295,
            "020000004500002cfffe0000ff06fa24c0a80101fffffffeffffffffffffffff0000000060020401d27d0000020405b4",
        ),
        (
            2,
            4294967294,
            65535,
            3232235777,
            65535,
            4294967295,
            "4500002cfffe0000ff06fa24c0a80101fffffffeffffffffffffffff0000000060020401d27d0000020405b4",
        ),
        (
            0,
            763135994,
            22709,
            3356672117,
            31044,
            934503152,
            "66554433221100112233445508004500002cbdbf0000ff06c00dc812c0752d7c87fa794458b537b362f00000000060020401e9890000020405b4",
        ),
        (
            0,
            304951204,
            49666,
            3208649979,
            18182,
            3456709357,
            "66554433221100112233445508004500002cdf4b0000ff06be73bf401cfb122d2fa44706c202ce0932ed00000000600204016c190000020405b4",
        ),
        (
            0,
            3868134019,
            63614,
            1467798614,
            1038,
            3201461334,
            "66554433221100112233445508004500002c9eab0000ff06003b577cd456e68f0a83040ef87ebed26c5600000000600204014f8a0000020405b4",
        ),
        (
            1,
            1100314947,
            39927,
            2609013617,
            56576,
            956017378,
            "020000004500002c48560000ff06b9a99b82637141957943dd009bf738fbaae200000000600204017d830000020405b4",
        ),
        (
            2,
            3495411307,
            2496,
            4269534167,
            30675,
            3856473362,
            "4500002caab90000ff0697fbfe7bebd7d057be6b77d309c0e5dd1d120000000060020401968b0000020405b4",
        ),
    ];

    #[test]
    fn syn_frame_matches_c_bytes() {
        let mut f = Vec::new();
        for &(link, them, pt, me, pm, seq, hex) in C_FRAMES {
            let link = [LinkType::Ethernet, LinkType::Null, LinkType::Raw][link as usize];
            if them != 0xFFFF_FFFE {
                // main.c:402: seqno = (unsigned)cookie.
                let cookie = crate::cookie::syn_cookie_ipv4(
                    them,
                    pt.into(),
                    me,
                    pm.into(),
                    0x1122_3344_5566_7788,
                );
                assert_eq!(cookie as u32, seq);
            }
            tmpl(link).build_syn(them, pt, me, pm, seq, &mut f);
            assert_eq!(f, hexv(hex), "{link:?} {them:#x}:{pt}");
        }
    }

    fn mods(tcp: TcpHeaderOptions) -> PacketModifiers {
        PacketModifiers {
            tcp,
            ..PacketModifiers::default()
        }
    }

    fn syn_with(m: &PacketModifiers) -> Vec<u8> {
        let t = TcpSynTemplate::new_with_options(
            hex6("001122334455"),
            hex6("665544332211"),
            LinkType::Ethernet,
            m,
        );
        let mut f = Vec::new();
        t.build_syn(0x0808_0808, 443, 0x0a00_0002, 12345, 0xdead_beef, &mut f);
        f
    }

    /// Только заголовки опций кадра: байты `54..`, `ip.total_len` и `tcp.doff`.
    fn shape(f: &[u8]) -> (&[u8], u16, u8) {
        (&f[54..], u16::from_be_bytes([f[16], f[17]]), f[46])
    }

    #[test]
    fn default_template_bytes_unchanged() {
        // Студия строит кадры из умолчания: `canonical_job_bytes` зависит от них.
        for link in [LinkType::Ethernet, LinkType::Null, LinkType::Raw] {
            let (mut a, mut b) = (Vec::new(), Vec::new());
            let old = tmpl(link);
            let new = TcpSynTemplate::new_with_options(
                hex6("001122334455"),
                hex6("665544332211"),
                link,
                &PacketModifiers::default(),
            );
            old.build_syn(0x0a00_0001, 80, 0xc0a8_0101, 40000, 0x1234_5678, &mut a);
            new.build_syn(0x0a00_0001, 80, 0xc0a8_0101, 40000, 0x1234_5678, &mut b);
            assert_eq!(a, b, "{link:?}");
            assert_eq!(old.checksum_ip(), new.checksum_ip());
        }
        // Пустая заготовка совпадает с константой побайтно (58 байт).
        let mut px = DEFAULT_TCP_TEMPLATE[..54].to_vec();
        px.extend_from_slice(tcp_option_bytes(&TcpHeaderOptions::default()).as_slice());
        px[14 + 8] = PacketModifiers::default().ttl;
        assert_eq!(px, DEFAULT_TCP_TEMPLATE);
        assert_eq!(syn_with(&PacketModifiers::default()).len(), 58);
    }

    #[test]
    fn tcp_options_layout_and_padding_match_c() {
        let none = TcpHeaderOptions {
            mss: None,
            ..TcpHeaderOptions::default()
        };
        let f = syn_with(&mods(none));
        assert_eq!(f.len(), 54);
        assert_eq!(shape(&f), (&[][..], 40, 0x50));
        assert!(tcp_checksum_is_valid(&f));

        let f = syn_with(&mods(TcpHeaderOptions {
            mss: Some(1400),
            sackok: true,
            ..none
        }));
        assert_eq!(
            shape(&f),
            (
                &[0x02, 0x04, 0x05, 0x78, 0x04, 0x02, 0x00, 0x00][..],
                48,
                0x70
            )
        );
        assert!(tcp_checksum_is_valid(&f));

        let f = syn_with(&mods(TcpHeaderOptions {
            wscale: Some(7),
            ..TcpHeaderOptions::default()
        }));
        assert_eq!(
            shape(&f),
            (
                &[0x02, 0x04, 0x05, 0xb4, 0x03, 0x03, 0x07, 0x00][..],
                48,
                0x70
            )
        );
        assert!(tcp_checksum_is_valid(&f));

        let f = syn_with(&mods(TcpHeaderOptions {
            tsecho: Some(0xdead_beef),
            ..TcpHeaderOptions::default()
        }));
        assert_eq!(
            shape(&f),
            (
                &[
                    0x02, 0x04, 0x05, 0xb4, 0x08, 0x0a, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0
                ][..],
                56,
                0x90
            )
        );
        assert!(tcp_checksum_is_valid(&f));
        assert_eq!(checksum::ip_header_checksum(&f, 14, 34), 0xffff);
    }

    fn all_options() -> TcpHeaderOptions {
        TcpHeaderOptions {
            mss: Some(1460),
            sackok: true,
            wscale: Some(7),
            tsecho: Some(0xdead_beef),
        }
    }

    #[test]
    fn all_tcp_options_and_badsum_keep_valid_ipv4_header() {
        // Review Focus 5: 4 + 2 + 3 + 10 = 19 байт, EOL до 20, `doff = 10`.
        let m = PacketModifiers {
            ttl: 64,
            badsum: true,
            tcp: all_options(),
        };
        let f = syn_with(&m);
        assert_eq!(f[22], 64);
        let (opts, total, doff) = shape(&f);
        assert_eq!(opts.len(), 20);
        assert_eq!(opts[19], 0, "EOL pad");
        assert_eq!((total, doff), (60, 0xa0));
        assert!(doff >> 4 <= 15);
        assert_eq!(checksum::ip_header_checksum(&f, 14, 34), 0xffff);
        assert!(!tcp_checksum_is_valid(&f));
        // Без badsum тот же кадр верен, а расходятся ровно два байта суммы.
        let good = syn_with(&PacketModifiers { badsum: false, ..m });
        assert!(tcp_checksum_is_valid(&good));
        let diff: Vec<_> = (0..f.len()).filter(|&i| f[i] != good[i]).collect();
        assert!(diff.iter().all(|&i| (50..52).contains(&i)), "{diff:?}");
        assert_eq!(
            u16::from_be_bytes([f[50], f[51]]),
            u16::from_be_bytes([good[50], good[51]]).wrapping_sub(1)
        );
    }

    #[test]
    fn badsum_is_never_valid_even_for_a_zero_checksum() {
        // 0xFFFF это тот же ноль в арифметике дополнения: `wrapping_sub(1)` от
        // нуля оставил бы сумму верной.
        assert_eq!(corrupt_tcp_checksum(0), 1);
        assert_eq!(corrupt_tcp_checksum(1), 0);
        assert_eq!(corrupt_tcp_checksum(0xffff), 0xfffe);
        for seq in 0..2000u32 {
            let t = TcpSynTemplate::new_with_options(
                hex6("001122334455"),
                hex6("665544332211"),
                LinkType::Ethernet,
                &PacketModifiers {
                    badsum: true,
                    ..PacketModifiers::default()
                },
            );
            let mut f = Vec::new();
            t.build_syn(0x0a00_0001, 80, 0x0a00_0002, 1000, seq, &mut f);
            assert!(!tcp_checksum_is_valid(&f), "seq {seq}");
        }
    }

    #[test]
    fn ttl_lands_in_every_link_type_with_a_valid_header_sum() {
        for link in [LinkType::Ethernet, LinkType::Null, LinkType::Raw] {
            let t = TcpSynTemplate::new_with_options(
                hex6("001122334455"),
                hex6("665544332211"),
                link,
                &PacketModifiers {
                    ttl: 1,
                    ..PacketModifiers::default()
                },
            );
            let mut f = Vec::new();
            t.build_syn(0x0a00_0001, 80, 0x0a00_0002, 1000, 7, &mut f);
            let oi = match link {
                LinkType::Ethernet => 14,
                LinkType::Null => 4,
                LinkType::Raw => 0,
            };
            assert_eq!(f[oi + 8], 1, "{link:?}");
            assert_eq!(checksum::ip_header_checksum(&f, oi, oi + 20), 0xffff);
        }
    }

    // Кадры ниже получены из C: masscan 8e6b3b0, `template_packet_init` + `template_set_target_ipv4` (templ-pkt.c)
    // в тестовой обвязке без сети (ни один кадр не передавался); seqno = `syn_cookie(ip_them, 196608, ip_me,
    // port_me, entropy)` как main.c:389. MAC: dst 66:55:44:33:22:11, src 00:11:22:33:44:55.
    const C_ICMP_FRAME_A: &str = "66554433221100112233445508004500004c9aaf0000ff0198ecc0000201c61200010800cb5706873b1e08090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637";
    const C_ICMP_FRAME_B_TTL64: &str = "66554433221100112233445508004500004c3a34000040016f6b0aff0001c613fffe0800178bfe0df76308090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637";

    fn icmp_tmpl(link: LinkType, ttl: u8) -> IcmpEchoTemplate {
        IcmpEchoTemplate::new(hex6("001122334455"), hex6("665544332211"), link, ttl)
    }

    #[test]
    fn icmp_echo_frame_and_cookie_match_c() {
        assert_eq!(DEFAULT_ICMP_PING_TEMPLATE.len(), 90);
        assert!(
            DEFAULT_ICMP_PING_TEMPLATE[42..]
                .iter()
                .copied()
                .eq(0x08u8..=0x37)
        );
        let mut f = Vec::new();
        // A: 198.18.0.1 <- 192.0.2.1, порт источника 41000 (в cookie не входит), seed 0x0123456789abcdef.
        let (them, me, port_me, seed) = (
            0xc612_0001u32,
            0xc000_0201u32,
            41000u32,
            0x0123_4567_89ab_cdefu64,
        );
        let seqno = syn_cookie_ipv4(them, 196_608, me, port_me, seed) as u32;
        assert_eq!(seqno, 0xd078_9aae);
        icmp_tmpl(LinkType::Ethernet, 255).build_echo(them, me, seqno, seed, &mut f);
        assert_eq!(f, hexv(C_ICMP_FRAME_A));
        assert_eq!(f.len(), 90);
        assert_eq!(&f[16..18], &[0x00, 0x4c], "ip_len = 76");
        assert_eq!(
            &f[18..20],
            &[0x9a, 0xaf],
            "ip_id = ip_them ^ 196608 ^ seqno"
        );
        assert_eq!(
            &f[38..42],
            &[0x06, 0x87, 0x3b, 0x1e],
            "[id|seq] = cookie, port_me = 0"
        );
        // независимая проверка сумм: IP-заголовок и ICMP-сообщение (56 байт) сворачиваются в 0xFFFF
        assert_eq!(checksum::ip_header_checksum(&f, 14, 34), 0xffff);
        let sum: u32 = f[34..]
            .chunks(2)
            .map(|w| u32::from(w[0]) << 8 | u32::from(w[1]))
            .sum();
        assert_eq!(fold(u64::from(sum)), 0xffff);
        // B: --ttl 64, другой seed и источник
        let (them, me, port_me, seed) = (0xc613_fffeu32, 0x0aff_0001u32, 40003u32, 0x1234_5678u64);
        let seqno = syn_cookie_ipv4(them, 196_608, me, port_me, seed) as u32;
        assert_eq!(seqno, 0x0ead_c5ca);
        icmp_tmpl(LinkType::Ethernet, 64).build_echo(them, me, seqno, seed, &mut f);
        assert_eq!(f, hexv(C_ICMP_FRAME_B_TTL64));
    }

    /// Кадр ARP who-has побайтно из `default_arp_template` (templ-pkt.c:162-176) и подстановки адресов
    /// (:914-928, `px[14..18] = ip_me`, `px[24..28] = ip_them`, смещение `offset_ip = 14`), `sha` из
    /// `_template_init` (:1277-1280, `parsed._ip_src - 6 = source_mac`), адресат `router_mac_ipv4 = ff..ff`
    /// (`--arpscan`, main-conf.c:1099).
    #[test]
    fn arp_probe_frame_matches_c_42_bytes() {
        let mut f = vec![0xaa; 7];
        ArpTemplate::new(hex6("020000000001")).build_arp(0xc612_0002, 0xc612_0001, &mut f);
        assert_eq!(
            f,
            hexv(concat!(
                "ffffffffffff", // Ethernet: адресат, широковещание
                "020000000001", // Ethernet: источник
                "0806",         // тип ARP
                "0001",
                "0800", // hardware = Ethernet, protocol = IPv4
                "0604",
                "0001",         // длины 6 и 4, opcode = request
                "020000000001", // sha = source_mac
                "c6120001",     // spa = ip_me = 198.18.0.1
                "000000000000", // tha = 0
                "c6120002",     // tpa = ip_them = 198.18.0.2
            ))
        );
        assert_eq!(f.len(), 42);
    }

    #[test]
    fn icmp_echo_null_and_raw_are_trimmed_ethernet_frames() {
        let (them, me, seqno, seed) = (0xc612_0001u32, 0xc000_0201u32, 7u32, 9u64);
        let (mut eth, mut null, mut raw) = (Vec::new(), Vec::new(), Vec::new());
        icmp_tmpl(LinkType::Ethernet, 255).build_echo(them, me, seqno, seed, &mut eth);
        icmp_tmpl(LinkType::Null, 255).build_echo(them, me, seqno, seed, &mut null);
        icmp_tmpl(LinkType::Raw, 255).build_echo(them, me, seqno, seed, &mut raw);
        assert_eq!(&null[..4], &2u32.to_ne_bytes());
        assert_eq!(&null[4..], &eth[14..]);
        assert_eq!(&raw[..], &eth[14..]);
    }

    // --- UDP (templ-pkt.c:56-74, :903-906, :1023-1047) ---

    fn udp_tmpl(link: LinkType, ttl: u8) -> UdpTemplate {
        UdpTemplate::new(hex6("001122334455"), hex6("665544332211"), link, ttl)
    }

    /// Независимая проверка суммы UDP: псевдозаголовок и вся датаграмма сворачиваются в 0xFFFF.
    fn udp_sum_folds_to_ones(f: &[u8]) -> bool {
        let dg = &f[34..];
        let mut sum = 17 + dg.len() as u64 + checksum::word_sum(&f[26..34]);
        sum += checksum::word_sum(dg);
        fold(sum) == 0xffff
    }

    #[test]
    fn udp_frames_match_c_bytes_for_every_port() {
        use crate::payloads::PayloadTable;
        use crate::targets::TEMPL_UDP;
        use crate::udp_c_vectors::{C_ENTROPY, C_FRAMES};
        // Кадры настоящего C: IP, порты, ip_id, длины, сумма UDP и нагрузка с cookie (все 28 портов таблицы и 5 без записи).
        let table = PayloadTable::builtin();
        let t = udp_tmpl(LinkType::Ethernet, 255);
        let (them, me, port_me) = (0xc612_0201u32, 0xc612_0263u32, 40001u16);
        let mut f = Vec::new();
        for &(port, seqno, hex) in C_FRAMES {
            t.build_udp((them, port), (me, port_me), seqno, table.get(port), &mut f);
            assert_eq!(f, hexv(hex), "port {port}");
            assert_eq!(
                &f[18..20],
                &((them ^ u32::from(port) ^ seqno) as u16).to_be_bytes()
            );
            assert!(udp_sum_folds_to_ones(&f), "port {port}");
            // Якорь индекса cookie: seqno вектора C это `syn_cookie(ip_them, Templ_UDP + порт, ip_me, port_me, entropy)`
            // (индекс диапазона портов, main.c:371–402), и cookie Rust с тем же индексом обязан дать то же число.
            assert_eq!(
                syn_cookie_ipv4(
                    them,
                    TEMPL_UDP + u32::from(port),
                    me,
                    u32::from(port_me),
                    C_ENTROPY
                ) as u32,
                seqno,
                "port {port}: cookie index"
            );
            assert_eq!(checksum::ip_header_checksum(&f, 14, 34), 0xffff);
        }
        assert_eq!(C_FRAMES.len(), 33);
    }

    #[test]
    fn udp_unknown_port_sends_empty_payload() {
        use crate::payloads::PayloadTable;
        let table = PayloadTable::builtin();
        assert!(table.get(59999).is_none());
        let t = udp_tmpl(LinkType::Ethernet, 255);
        let mut f = Vec::new();
        t.build_udp(
            (0xc612_0201, 59999),
            (0xc612_0263, 40001),
            0x1234_5678,
            None,
            &mut f,
        );
        // 42 байта: Ethernet 14 + IP 20 + UDP 8, ip_len 28, udp_len 8.
        assert_eq!(f.len(), 42);
        assert_eq!(&f[16..18], &[0x00, 0x1c]);
        assert_eq!(&f[38..40], &[0x00, 0x08]);
        assert_eq!(f[22], 255, "ttl");
        assert_eq!(f[23], 17, "proto UDP");
        assert_eq!(
            &f[34..38],
            &[0x9c, 0x41, 0xea, 0x5f],
            "ports 40001 -> 59999"
        );
        assert!(udp_sum_folds_to_ones(&f));
        assert_ne!(&f[40..42], &[0, 0]);
        assert_eq!(checksum::ip_header_checksum(&f, 14, 34), 0xffff);

        // RFC 768: сумма, получившаяся 0, уходит как 0xFFFF (0 значит "суммы нет"). Подбор порта источника с нулевым итогом.
        let mut hits = 0;
        for port_me in 0..=u16::MAX {
            t.build_udp(
                (0xc612_0201, 59999),
                (0xc612_0263, port_me),
                0,
                None,
                &mut f,
            );
            let wire = u16::from_be_bytes([f[40], f[41]]);
            assert_ne!(wire, 0, "port_me {port_me}");
            if wire == 0xffff {
                hits += 1;
                assert!(udp_sum_folds_to_ones(&f), "port_me {port_me}");
            }
        }
        assert!(hits >= 1, "no source port gave a zero checksum");
    }

    #[test]
    fn udp_ttl_and_link_types_follow_the_other_templates() {
        use crate::payloads::PayloadTable;
        let table = PayloadTable::builtin();
        let (them, me, seq) = (0xc612_0201u32, 0xc612_0263u32, 0xdead_beefu32);
        let (mut eth, mut null, mut raw) = (Vec::new(), Vec::new(), Vec::new());
        udp_tmpl(LinkType::Ethernet, 64).build_udp(
            (them, 53),
            (me, 40001),
            seq,
            table.get(53),
            &mut eth,
        );
        udp_tmpl(LinkType::Null, 64).build_udp(
            (them, 53),
            (me, 40001),
            seq,
            table.get(53),
            &mut null,
        );
        udp_tmpl(LinkType::Raw, 64).build_udp(
            (them, 53),
            (me, 40001),
            seq,
            table.get(53),
            &mut raw,
        );
        assert_eq!(eth[22], 64);
        assert_eq!(checksum::ip_header_checksum(&eth, 14, 34), 0xffff);
        assert_eq!(&null[..4], &2u32.to_ne_bytes());
        assert_eq!(&null[4..], &eth[14..]);
        assert_eq!(&raw[..], &eth[14..]);
        // Cookie DNS: txid = младшие 16 бит seqno.
        assert_eq!(&eth[42..44], &[0xbe, 0xef]);
    }

    /// Шаблон UDP поверх IPv6: `--ttl` становится hop limit, Null и Raw это тот же кадр без Ethernet, а сумма, у которой
    /// C даёт 0 (порт источника 60097, харнес `ipv6_c_vectors`), уходит как `0xFFFF`: ноль по IPv6 запрещён (RFC 8200
    /// §8.1).
    #[test]
    fn udp6_ttl_links_and_zero_checksum() {
        use crate::ipv6_c_vectors::{ME, ROUTER_MAC, SOURCE_MAC, THEM};
        let build = |link, ttl, port_me| {
            let mut f = Vec::new();
            Udp6Template::new(SOURCE_MAC, ROUTER_MAC, link, ttl).build_udp(
                (THEM, 59999),
                (ME, port_me),
                0,
                None,
                &mut f,
            );
            f
        };
        let eth = build(LinkType::Ethernet, 64, 40000);
        assert_eq!((eth.len(), eth[21]), (62, 64));
        let null = build(LinkType::Null, 64, 40000);
        assert_eq!(&null[..4], &AF_INET6.to_ne_bytes());
        assert_eq!(&null[4..], &eth[14..]);
        assert_eq!(build(LinkType::Raw, 64, 40000), eth[14..]);
        let zero = build(LinkType::Ethernet, 255, 60097);
        assert_eq!(&zero[60..62], &[0xff, 0xff]);
        for port_me in 0..=u16::MAX {
            let f = build(LinkType::Ethernet, 255, port_me);
            assert_ne!(&f[60..62], &[0, 0], "port_me {port_me}");
        }
    }

    /// Шаблон SCTP INIT поверх IPv6: `--ttl` становится hop limit, Null и Raw это тот же кадр без Ethernet.
    #[test]
    fn sctp6_ttl_and_links() {
        use crate::ipv6_c_vectors::{ME, ROUTER_MAC, SOURCE_MAC, THEM};
        let build = |link| {
            let mut f = Vec::new();
            Sctp6Template::new(SOURCE_MAC, ROUTER_MAC, link, 64).build_init(
                (THEM, 9),
                (ME, 40000),
                7,
                &mut f,
            );
            f
        };
        let eth = build(LinkType::Ethernet);
        assert_eq!((eth.len(), eth[20], eth[21]), (86, 132, 64));
        let null = build(LinkType::Null);
        assert_eq!(&null[..4], &AF_INET6.to_ne_bytes());
        assert_eq!(&null[4..], &eth[14..]);
        assert_eq!(build(LinkType::Raw), eth[14..]);
    }

    /// Шаблон ICMPv6 Echo: `--ttl` становится hop limit, Null и Raw это тот же кадр без Ethernet.
    #[test]
    fn icmp6_ttl_and_links() {
        use crate::ipv6_c_vectors::{ENTROPY, ME, ROUTER_MAC, SOURCE_MAC, THEM};
        let build = |link| {
            let mut f = Vec::new();
            Icmp6EchoTemplate::new(SOURCE_MAC, ROUTER_MAC, link, 64)
                .build_echo(THEM, ME, ENTROPY, &mut f);
            f
        };
        let eth = build(LinkType::Ethernet);
        assert_eq!((eth.len(), eth[20], eth[21], eth[54]), (110, 58, 64, 128));
        let null = build(LinkType::Null);
        assert_eq!(&null[..4], &AF_INET6.to_ne_bytes());
        assert_eq!(&null[4..], &eth[14..]);
        assert_eq!(build(LinkType::Raw), eth[14..]);
    }

    // --- SCTP INIT (templ-pkt.c:76-102, :1048-1064, proto-sctp.c:9-131) ---

    fn sctp_tmpl(link: LinkType, ttl: u8) -> SctpTemplate {
        SctpTemplate::new(hex6("001122334455"), hex6("665544332211"), link, ttl)
    }

    /// Кадры из настоящего C (masscan 8e6b3b0): `template_packet_init` + `template_set_target_ipv4` (templ-pkt.c)
    /// вместе с немодифицированным `sctp_checksum`, в обвязке без сети (ни один кадр не передавался); `packet_trace()`
    /// на тех же байтах дал `UNK  ... [7]`. MAC: dst 66:55:44:33:22:11, src 00:11:22:33:44:55; seqno =
    /// `syn_cookie(ip_them, 131072 + порт, ip_me, port_me, entropy)`.
    /// `(ip_them, порт, ip_me, port_me, entropy, ttl, seqno, кадр)`.
    #[allow(clippy::type_complexity)]
    const C_SCTP_FRAMES: &[(u32, u16, u32, u16, u64, u8, u32, &str)] = &[
        (
            0xc612_0201,
            2905,
            0xc612_0263,
            40001,
            0x1122_3344_5566_7788,
            255,
            0x4bd6_3a66,
            "665544332211001122334455080045000034333e0000ff84f77ec6120263c61202019c410b5900000000a5d4226e010000144bd63a6600008000000a0800461adf3d",
        ),
        (
            0xc000_0201,
            9,
            0x0aff_0001,
            40003,
            0x0123_4567_89ab_cdef,
            64,
            0xf94d_bb14,
            "665544332211001122334455080045000034b91c00004084f4280aff0001c00002019c4300090000000098c0077701000014f94dbb1400008000000a0800461adf3d",
        ),
        (
            0xc613_fffe,
            65535,
            0x0aff_0001,
            65000,
            5,
            255,
            0x423e_3825,
            "66554433221100112233445508004500003438240000ff84b20f0aff0001c613fffefde8ffff0000000018d35abd01000014423e382500008000000a0800461adf3d",
        ),
    ];

    #[test]
    fn sctp_init_template_is_66_bytes() {
        assert_eq!(DEFAULT_SCTP_INIT_TEMPLATE.len(), 66);
        // Ethernet 14 + IP 20 (ip_len 52, TTL 255, proto 132) + SCTP 32 (templ-pkt.c:76-102)
        assert_eq!(&DEFAULT_SCTP_INIT_TEMPLATE[16..18], &[0x00, 0x34]);
        assert_eq!(&DEFAULT_SCTP_INIT_TEMPLATE[22..24], &[0xff, 0x84]);
        assert_eq!(
            &DEFAULT_SCTP_INIT_TEMPLATE[46..50],
            &[0x01, 0x00, 0x00, 0x14],
            "INIT, флаги 0, длина 20"
        );
        assert_eq!(&DEFAULT_SCTP_INIT_TEMPLATE[54..58], &[0, 0, 0x80, 0x00]);
        assert_eq!(&DEFAULT_SCTP_INIT_TEMPLATE[58..60], &[0x00, 0x0a]);
        assert_eq!(&DEFAULT_SCTP_INIT_TEMPLATE[60..62], &[0x08, 0x00]);
        assert_eq!(
            &DEFAULT_SCTP_INIT_TEMPLATE[62..66],
            &[0x46, 0x1a, 0xdf, 0x3d]
        );
    }

    #[test]
    fn sctp_crc32c_matches_c_selftest_in_a_built_frame() {
        // Review Focus 5: неправильный порядок байт CRC-32C молча срывает все ответы. Сумма стоит в [42..46] байтами
        // C-значения big-endian, то есть стандартного CRC-32C в little-endian (`to_le_bytes`).
        let mut f = Vec::new();
        for &(them, port, me, port_me, e, ttl, seqno, hex) in C_SCTP_FRAMES {
            // Якорь индекса cookie: seqno вектора C это `syn_cookie(ip_them, Templ_SCTP + порт, ip_me, port_me, entropy)`
            // (индекс диапазона портов, main.c:371–402; на приёме тот же индекс `port_them | (Proto_SCTP<<16)`,
            // main.c:821), и cookie Rust с тем же индексом обязан дать то же число.
            assert_eq!(
                syn_cookie_ipv4(
                    them,
                    crate::targets::TEMPL_SCTP + u32::from(port),
                    me,
                    u32::from(port_me),
                    e
                ) as u32,
                seqno,
                "port {port}: cookie index"
            );
            sctp_tmpl(LinkType::Ethernet, ttl).build_init(
                (them, port),
                (me, port_me),
                seqno,
                &mut f,
            );
            assert_eq!(f, hexv(hex), "port {port}");
            assert_eq!(f.len(), 66);
            assert_eq!(&f[16..18], &[0x00, 0x34], "ip_len = 52");
            assert_eq!(f[23], 132);
            assert_eq!(
                &f[18..20],
                &((them ^ u32::from(port) ^ seqno) as u16).to_be_bytes(),
                "ip_id = ip_them ^ port ^ seqno"
            );
            assert_eq!(&f[34..36], &port_me.to_be_bytes());
            assert_eq!(&f[36..38], &port.to_be_bytes());
            assert_eq!(&f[38..42], &[0, 0, 0, 0], "verification tag 0");
            assert_eq!(&f[46..50], &[0x01, 0x00, 0x00, 0x14]);
            assert_eq!(&f[50..54], &seqno.to_be_bytes(), "initiate_tag = seqno");
            assert_eq!(&f[54..58], &[0x00, 0x00, 0x80, 0x00], "a_rwnd");
            assert_eq!(&f[58..60], &[0x00, 0x0a], "outbound 10");
            assert_eq!(&f[60..62], &[0x08, 0x00], "inbound 2048");
            assert_eq!(&f[62..66], &[0x46, 0x1a, 0xdf, 0x3d], "initial_tsn");
            assert_eq!(checksum::ip_header_checksum(&f, 14, 34), 0xffff);
            // независимая проверка: CRC-32C пакета с обнулённым полем суммы, little-endian
            let mut z = f[34..].to_vec();
            z[8..12].fill(0);
            let mut crc = !0u32;
            for &b in &z {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ 0x82F6_3B78
                    } else {
                        crc >> 1
                    };
                }
            }
            assert_eq!(&f[42..46], &(!crc).to_le_bytes(), "port {port}");
        }
    }

    #[test]
    fn sctp_init_null_and_raw_are_trimmed_ethernet_frames() {
        let (them, me, seqno) = (0xc612_0001u32, 0xc000_0201u32, 7u32);
        let (mut eth, mut null, mut raw) = (Vec::new(), Vec::new(), Vec::new());
        sctp_tmpl(LinkType::Ethernet, 255).build_init((them, 2905), (me, 4000), seqno, &mut eth);
        sctp_tmpl(LinkType::Null, 255).build_init((them, 2905), (me, 4000), seqno, &mut null);
        sctp_tmpl(LinkType::Raw, 255).build_init((them, 2905), (me, 4000), seqno, &mut raw);
        assert_eq!(&null[..4], &2u32.to_ne_bytes());
        assert_eq!(&null[4..], &eth[14..]);
        assert_eq!(&raw[..], &eth[14..]);
    }

    // ---- IPv6 stage, Task 3: 78-byte TCP SYN over IPv6 ---------------------------------------------
    //
    // Ожидаемые кадры напечатаны настоящим C: весь `src/*.c` masscan 8e6b3b0 (без main.c) собран вместе с
    // харнессом, который вызывает `template_packet_init` (templ-pkt.c:1396), `template_set_ttl` (:1473) и
    // `template_set_target_ipv6` (:660). Адреса и порты: them 2001:db8::1:80, me fd00::2:40000, seqno 0xdeadbeef,
    // source MAC 02:11:22:33:44:55, router-mac-ipv6 aa:bb:cc:dd:ee:02, router-mac-ipv4 aa:bb:cc:dd:ee:01.

    const THEM6: u128 = 0x2001_0db8_0000_0000_0000_0000_0000_0001;
    const ME6: u128 = 0xfd00_0000_0000_0000_0000_0000_0000_0002;
    const MAC_SRC: &str = "021122334455";
    const MAC_R6: &str = "aabbccddee02";
    // 40-байтный IPv6-заголовок после ethertype, с payload_len = 0x18 (templ-pkt.c:1167-1168).
    const C_SYN6_ETH: &str = "aabbccddee02 021122334455 86dd \
        60000000 0018 06 ff fd00000000000000 0000000000000002 20010db800000000 0000000000000001 \
        9c40 0050 deadbeef 00000000 6002 0401 2f3b 0000 020405b4";

    /// Адреса IPv6-пакета этого же кадра плюс TCP-сегмент.
    fn ip6_tcp_parts(frame: &[u8], oi: usize) -> (u128, u128, u8, &[u8]) {
        let src = u128::from_be_bytes(frame[oi + 8..oi + 24].try_into().unwrap());
        let dst = u128::from_be_bytes(frame[oi + 24..oi + 40].try_into().unwrap());
        (src, dst, frame[oi + 6], &frame[oi + 40..])
    }

    /// Независимый верификатор RFC 8200 §8.1 (псевдозаголовок: 16+16 байт адресов, 32-битная длина верхнего уровня,
    /// 24 нулевых бита и 8 бит Next Header, затем сегмент). Сумма слов обязана свернуться в 0xFFFF. Не использует
    /// ни `checksum_ipv6`, ни `fold` реализации.
    fn rfc8200_sum(src: u128, dst: u128, next: u8, seg: &[u8]) -> u32 {
        let mut words: Vec<u8> = Vec::new();
        words.extend_from_slice(&src.to_be_bytes());
        words.extend_from_slice(&dst.to_be_bytes());
        words.extend_from_slice(&(seg.len() as u32).to_be_bytes());
        words.extend_from_slice(&[0, 0, 0, next]);
        words.extend_from_slice(seg);
        assert_eq!(words.len() % 2, 0);
        let mut sum: u64 = words
            .chunks(2)
            .map(|c| u64::from(c[0]) << 8 | u64::from(c[1]))
            .sum();
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        sum as u32
    }

    /// `AF_INET6` хоста, как его берёт C (`*(int*)buf = AF_INET6`, templ-pkt.c:1161): :1100 задаёт 23 для Windows,
    /// иначе подставляется `<sys/socket.h>`. Значения платформ записаны здесь как числа, не из `libc`.
    fn host_af_inet6() -> u32 {
        if cfg!(windows) {
            23
        } else if cfg!(any(target_os = "macos", target_os = "ios")) {
            30
        } else if cfg!(any(target_os = "freebsd", target_os = "dragonfly")) {
            28
        } else if cfg!(any(target_os = "openbsd", target_os = "netbsd")) {
            24
        } else {
            10
        }
    }

    #[test]
    fn tcp6_syn_template_78_bytes_and_rfc8200_checksum() {
        let t = Tcp6SynTemplate::new(hex6(MAC_SRC), hex6(MAC_R6), LinkType::Ethernet);
        let mut out = Vec::new();
        t.build_syn(THEM6, 80, ME6, 40000, 0xdead_beef, &mut out);
        assert_eq!(out.len(), 78);
        assert_eq!(out, hexv(C_SYN6_ETH));
        // Независимая проверка: сумма с псевдозаголовком RFC 8200 даёт 0xFFFF.
        let (src, dst, next, seg) = ip6_tcp_parts(&out, 14);
        assert_eq!((src, dst, next), (ME6, THEM6, 6));
        assert_eq!(seg.len(), 24);
        assert_eq!(rfc8200_sum(src, dst, next, seg), 0xFFFF);
        // Поля, которые выбирает шаблон, прочитаны по смещениям из RFC 8200 §3 и RFC 9293 §3.1.
        assert_eq!(&out[12..14], &[0x86, 0xdd]);
        assert_eq!(out[14], 0x60);
        assert_eq!(&out[18..20], &[0x00, 0x18]); // payload length = 24
        assert_eq!(out[21], 0xff); // hop limit
        assert_eq!(&out[54 + 12..54 + 14], &[0x60, 0x02]); // data offset 6, SYN
        assert_eq!(&out[54 + 14..54 + 16], &[0x04, 0x01]); // window
        assert_eq!(&out[54 + 20..], &[0x02, 0x04, 0x05, 0xb4]); // MSS 1460
        assert!(t.proto_is_tcp());
    }

    /// DLT_NULL и DLT_RAW (templ-pkt.c:1149-1166): те же 64 байта IPv6+TCP, у Null впереди `AF_INET6` хоста
    /// (в порядке байт хоста, как `*(int*)buf`), у Raw ничего.
    #[test]
    fn tcp6_syn_template_null_and_raw_links_match_c() {
        let c_null = "1e000000 60000000 0018 06 ff fd00000000000000 0000000000000002 20010db800000000 0000000000000001 \
             9c40 0050 deadbeef 00000000 6002 0401 2f3b 0000 020405b4";
        let c_raw = "60000000 0018 06 ff fd00000000000000 0000000000000002 20010db800000000 0000000000000001 \
             9c40 0050 deadbeef 00000000 6002 0401 2f3b 0000 020405b4";
        let mut out = Vec::new();
        Tcp6SynTemplate::new(hex6(MAC_SRC), hex6(MAC_R6), LinkType::Raw).build_syn(
            THEM6,
            80,
            ME6,
            40000,
            0xdead_beef,
            &mut out,
        );
        assert_eq!(out, hexv(c_raw));
        assert_eq!(out.len(), 64);
        Tcp6SynTemplate::new(hex6(MAC_SRC), hex6(MAC_R6), LinkType::Null).build_syn(
            THEM6,
            80,
            ME6,
            40000,
            0xdead_beef,
            &mut out,
        );
        assert_eq!(out.len(), 68);
        // Часть после 4 байт семейства совпадает с C побайтно; само семейство это AF_INET6 платформы.
        assert_eq!(out[4..], hexv(c_null)[4..]);
        assert_eq!(out[..4], host_af_inet6().to_ne_bytes());
        let (src, dst, next, seg) = ip6_tcp_parts(&out, 4);
        assert_eq!(rfc8200_sum(src, dst, next, seg), 0xFFFF);
    }

    /// Опции TCP (MSS 1200, SACK-OK, WS 3): IPv6-шаблон строится из IPv4-шаблона уже с опциями
    /// (templ-pkt.c:1409-1416 перед `_template_init`), `payload_len` и смещение данных растут. Кадр из C.
    /// `--ttl 64` в C не доходит до IPv6: `template_set_ttl` правит только `ipv4.packet` (templ-pkt.c:1478-1486),
    /// hop limit остаётся 0xFF (харнесс вызывал `template_set_ttl(64)` и получил `ff`).
    #[test]
    fn tcp6_syn_template_options_match_c_and_ttl_reaches_ipv6() {
        // Исправление бага B5 (C templ-pkt.c:1473-1488): `--ttl 64` ставит hop limit 0x40 (у C оставался 0xff).
        let c = "aabbccddee02 021122334455 86dd 60000000 0020 06 40 fd00000000000000 0000000000000002 \
            20010db800000000 0000000000000001 9c40 0050 deadbeef 00000000 8002 0401 0632 0000 \
            020404b0 0402 030303 00 00 00";
        let mods = PacketModifiers {
            ttl: 64,
            badsum: false,
            tcp: TcpHeaderOptions {
                mss: Some(1200),
                sackok: true,
                wscale: Some(3),
                tsecho: None,
            },
        };
        let t = Tcp6SynTemplate::new_with_options(
            hex6(MAC_SRC),
            hex6(MAC_R6),
            LinkType::Ethernet,
            &mods,
        );
        let mut out = Vec::new();
        t.build_syn(THEM6, 80, ME6, 40000, 0xdead_beef, &mut out);
        assert_eq!(out.len(), 86);
        assert_eq!(out, hexv(c));
        assert_eq!(out[21], 64, "hop limit follows --ttl");
        let (src, dst, next, seg) = ip6_tcp_parts(&out, 14);
        assert_eq!(rfc8200_sum(src, dst, next, seg), 0xFFFF);
    }

    /// `--badsum` (Р9, как у IPv4): портится только сумма TCP, остальное байт в байт то же. Верификатор RFC 8200
    /// отвергает такой кадр.
    #[test]
    fn tcp6_syn_template_badsum_breaks_only_the_checksum() {
        let mods = PacketModifiers {
            badsum: true,
            ..PacketModifiers::default()
        };
        let good = {
            let mut o = Vec::new();
            Tcp6SynTemplate::new(hex6(MAC_SRC), hex6(MAC_R6), LinkType::Ethernet).build_syn(
                THEM6,
                80,
                ME6,
                40000,
                0xdead_beef,
                &mut o,
            );
            o
        };
        let mut bad = Vec::new();
        Tcp6SynTemplate::new_with_options(hex6(MAC_SRC), hex6(MAC_R6), LinkType::Ethernet, &mods)
            .build_syn(THEM6, 80, ME6, 40000, 0xdead_beef, &mut bad);
        assert_eq!(good.len(), bad.len());
        let diff: Vec<usize> = (0..good.len()).filter(|&i| good[i] != bad[i]).collect();
        assert!(
            diff.iter().all(|i| (54 + 16..54 + 18).contains(i)),
            "{diff:?}"
        );
        assert_eq!(u16::from_be_bytes([bad[70], bad[71]]), 0x2f3a);
        let (src, dst, next, seg) = ip6_tcp_parts(&bad, 14);
        assert_ne!(rfc8200_sum(src, dst, next, seg), 0xFFFF);
    }

    /// Каждый вызов перезаписывает адреса, порты, seqno и сумму, как `template_set_target_ipv6` поверх копии
    /// шаблона: другая цель даёт кадр, чья сумма снова верна, а буфер `out` с мусором очищается.
    #[test]
    fn tcp6_syn_template_refill_is_independent_of_previous_target() {
        let t = Tcp6SynTemplate::new(hex6(MAC_SRC), hex6(MAC_R6), LinkType::Ethernet);
        let mut out = vec![0xAA; 200];
        t.build_syn(THEM6, 80, ME6, 40000, 0xdead_beef, &mut out);
        let mut other = Vec::new();
        let them2: u128 = 0x2606_4700_4700_0000_0000_0000_0000_1111;
        t.build_syn(them2, 443, ME6, 40001, 7, &mut other);
        assert_eq!(other.len(), 78);
        let (src, dst, next, seg) = ip6_tcp_parts(&other, 14);
        assert_eq!((src, dst), (ME6, them2));
        assert_eq!(rfc8200_sum(src, dst, next, seg), 0xFFFF);
        assert_eq!(&other[54..58], &[0x9c, 0x41, 0x01, 0xbb]);
        t.build_syn(THEM6, 80, ME6, 40000, 0xdead_beef, &mut other);
        assert_eq!(other, out);
    }
}
