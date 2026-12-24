//! Карта соответствия C self-tests -> Rust-тесты (AGPL-3.0, masscan © Robert
//! David Graham, HEAD 8e6b3b0).
//!
//! `masscan --selftest` вызывает 31 тест подряд (src/main.c:1821-1851,
//! `Operation_Selftest`). Таблица `PARITY` фиксирует для каждого из них, какой
//! Rust-тест его переносит, либо что он отложен (`Stage2`: этап 2; `Later`: вне v1) или не переносится,
//! с причиной. Тест `every_named_rust_test_exists` читает исходники через
//! `include_str!` и проверяет, что каждое названное имя это реальная
//! `fn имя(` с атрибутом `#[test]` у этой функции, так что переименование теста без
//! обновления карты роняет этот тест при его запуске (не сборку).
//!
//! Ниже `PARITY` — карта `FILE_MAP`: судьба каждого файла `src/*.c|h` C на HEAD 8e6b3b0
//! (115 + 102): перенесён (куда), заменён std/архитектурой, мёртв уже в C или не переносится
//! с причиной. Актуализировано 2026-11-28 под базу origin/main `be60919d` плюс ветки
//! паритета ключей/заглушек поверх неё; до этого карта описывала этап 1 (v1).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Status {
    /// Смысл C-теста покрыт названными Rust-тестами (в любом крейте workspace).
    Ported,
    /// Покрыта часть; что именно не покрыто, сказано в причине.
    Partial,
    /// Буквальный порт не делается: поведение заменено иной семантикой вне core
    /// (историческое имя статуса этапа 2; причина обязательна).
    Stage2,
    /// Отложено за пределы текущего объёма порта (историческое имя; причина обязательна).
    Later,
    /// Не переносится (лицензия NPSL, мёртвый или пустой код в C и т.п.). Список `rust` может
    /// содержать ближайшие аналоги; это не порт C-теста.
    NotPorted,
}
use Status::*;

/// `(файл, имя теста)`; файл относителен `rmasscan-core`.
type RustTest = (&'static str, &'static str);

struct Entry {
    /// Имя C-функции.
    c_test: &'static str,
    /// Строка вызова в main.c.
    main_c_line: u32,
    /// Определение теста в C.
    c_def: &'static str,
    status: Status,
    rust: &'static [RustTest],
    reason: &'static str,
}

const PARITY: &[Entry] = &[
    Entry {
        c_test: "massip_selftest",
        main_c_line: 1821,
        c_def: "massip.c:112",
        status: Ported,
        rust: &[
            ("src/massip.rs", "ipv6_targets_excludes_and_counts_follow_c"),
            ("src/ranges6.rs", "c_massip_selftest_count_is_twelve"),
            (
                "src/massip.rs",
                "excludes_then_optimize_change_counts_and_pick",
            ),
        ],
        reason: "IPv6-кейс C (2607:f8b0:4002:801::2004/124,1111::1 минус .../126,1111::/16 = 12 адресов) \
                 перенесён дословно на двух уровнях: MassIp и Range6List; IPv4 excludes/optimize рядом.",
    },
    Entry {
        c_test: "ranges6_selftest",
        main_c_line: 1822,
        c_def: "massip-rangesv6.c:697",
        status: Ported,
        rust: &[
            ("src/ranges6.rs", "c_massip_selftest_count_is_twelve"),
            ("src/ranges6.rs", "pick_reproduces_sorted_list"),
        ],
        reason: "Регрессии C перенесены: подсчёт после excludes и `regress_pick2` (pick каждого индекса \
                 воспроизводит отсортированный список, seeds 3..100).",
    },
    Entry {
        c_test: "dedup_selftest",
        main_c_line: 1823,
        c_def: "main-dedup.c:333",
        status: Stage2,
        rust: &[],
        reason: "Дедупликация ответов приёмной части. Не портирована буквально: в core её нет и \
                 не будет (core остаётся stateless). Её заменяет ограниченный FIFO-кэш в \
                 rmasscan-engine (`DedupCache`, до MAX_DEDUP_ENTRIES) с собственными тестами \
                 (tests/lifecycle.rs: duplicate_replies_are_collapsed_and_counted, \
                 dedup_is_fifo_bounded_and_allows_repeat_after_eviction, \
                 dedup_never_exceeds_100k_entries). Это не полный C-паритет \
                 `dedup_selftest`; статус не меняется по одному факту существования кэша.",
    },
    Entry {
        c_test: "checksum_selftest",
        main_c_line: 1824,
        c_def: "util-checksum.c:229",
        status: Ported,
        rust: &[
            ("src/checksum.rs", "checksum_ipv4_reference_vectors"),
            ("src/checksum.rs", "fold_u64_overflowing_incremental_sum"),
            ("src/checksum.rs", "tcp_ipv4_partial_matches_c"),
            ("src/checksum.rs", "checksum_ipv6_reference_vectors"),
        ],
        reason: "Векторы IPv4 IGMP/UDP/TCP и IPv6 (checksum_ipv6, RFC 8200) перенесены дословно.",
    },
    Entry {
        c_test: "ipv4address_selftest",
        main_c_line: 1825,
        c_def: "massip-addr.c:307",
        status: Ported,
        rust: &[("src/scan.rs", "format_line_single_vs_multi_port")],
        reason: "Проверка вывода точечной записи IPv4; в Rust форматирует core::net::Ipv4Addr, \
                 формат строки -sL закреплён тестом и golden-фикстурами.",
    },
    Entry {
        c_test: "ipv6address_selftest",
        main_c_line: 1826,
        c_def: "massip-addr.c:276",
        status: Ported,
        rust: &[("src/ranges6.rs", "cipv6_display_equals_format_ipv6_c")],
        reason: "Форматирование IPv6 как в C (`format_ipv6_c`) закреплено тестом равенства Display.",
    },
    Entry {
        c_test: "proto_coap_selftest",
        main_c_line: 1827,
        c_def: "proto-coap.c:646",
        status: Ported,
        rust: &[
            ("proto/src/udp/coap.rs", "coap_token_bug_reproduced"),
            ("proto/tests/udp_golden.rs", "udp_golden_matches_c"),
        ],
        reason: "Парсер CoAP в rmasscan-proto: векторы/баг токена юнит-тестами, поведение целиком golden-корпусом UDP от C-оракула.",
    },
    Entry {
        c_test: "smack_selftest",
        main_c_line: 1828,
        c_def: "smack1.c:1690",
        status: Ported,
        rust: &[
            (
                "proto/src/banner1/classify.rs",
                "classifier_matches_c_table",
            ),
            (
                "proto/src/banner1/classify.rs",
                "smack_selftest_sequence_matches_c",
            ),
        ],
        reason: "Таблица шаблонов и стадии компиляции smack сверены с выводом оракула `patterns.out` \
                 (60 шаблонов байт в байт); собственный regress автомата воспроизведён: та же строка, \
                 номера и смещения совпадений и оба SMACK_ANCHOR_END через search_next_end \
                 (конечные шаблоны под номерами таблицы 30/31 вместо сентинелов C 9001/9002).",
    },
    Entry {
        c_test: "sctp_selftest",
        main_c_line: 1829,
        c_def: "proto-sctp.c:195",
        status: Ported,
        rust: &[
            ("src/checksum.rs", "sctp_crc32c_matches_c_selftest"),
            (
                "src/packet.rs",
                "sctp_crc32c_matches_c_selftest_in_a_built_frame",
            ),
        ],
        reason: "Вектор sctp_selftest байт в байт; кадры INIT сверены с C (proto-sctp.c:195-208, templ-pkt.c:76-102).",
    },
    Entry {
        c_test: "base64_selftest",
        main_c_line: 1830,
        c_def: "crypto-base64.c:180",
        status: Ported,
        rust: &[(
            "proto/src/base64.rs",
            "decode_hello_base64_matches_c_vectors",
        )],
        reason: "Декодер для --hello-string в rmasscan-proto сверен с векторами C.",
    },
    Entry {
        c_test: "banner1_selftest",
        main_c_line: 1831,
        c_def: "proto-banner1.c:706",
        status: Ported,
        rust: &[
            (
                "proto/src/banner1/classify.rs",
                "classifier_matches_c_table",
            ),
            (
                "proto/src/banner1/mod.rs",
                "banner1_selftest_http_header_byte_by_byte_and_whole",
            ),
            ("proto/tests/tcp_golden.rs", "tcp_golden_matches_c"),
        ],
        reason: "Классификатор и парсеры banner1 сверены golden-корпусом tcp-banners от C-оракула; \
                 собственный regress C воспроизведён: тот же HTTP-заголовок побайтно и целиком, \
                 запись HTTP начинается с `HTTP/1.0 302`. Подселфтесты SSL/SMB/HTTP/Telnet/RDP \
                 покрыты своими модулями и golden; живые окна не критерий selftest.",
    },
    Entry {
        c_test: "output_selftest",
        main_c_line: 1832,
        c_def: "output.c:995",
        status: Ported,
        rust: &[(
            "cli/tests/formats_golden.rs",
            "every_golden_case_is_checked",
        )],
        reason: "Все форматы вывода кроме redis сверены golden-манифестом formats от C-оракула \
                 (list/json/ndjson/xml/binary/certs/grepable/unicornscan/hostonly).",
    },
    Entry {
        c_test: "siphash24_selftest",
        main_c_line: 1833,
        c_def: "crypto-siphash24.c:246",
        status: Ported,
        rust: &[
            ("src/cookie.rs", "siphash24_reference_vectors"),
            ("src/cookie.rs", "syn_cookie_matches_c_values"),
        ],
        reason: "Векторы из C; реализация siphasher =1.0.4.",
    },
    Entry {
        c_test: "ntp_selftest",
        main_c_line: 1834,
        c_def: "proto-ntp.c:289",
        status: Ported,
        rust: &[
            ("proto/src/udp/ntp.rs", "ntp_v2_mode7_monlist_texts"),
            ("proto/tests/udp_golden.rs", "udp_golden_matches_c"),
        ],
        reason: "Парсер NTP (включая mode7 monlist) в rmasscan-proto; поведение целиком golden-корпусом UDP.",
    },
    Entry {
        c_test: "snmp_selftest",
        main_c_line: 1835,
        c_def: "proto-snmp.c:675",
        status: Ported,
        rust: &[
            ("proto/src/udp/snmp.rs", "snmp_selftest_vector"),
            (
                "proto/src/udp/snmp.rs",
                "snmp_mib_patterns_match_c_selftest",
            ),
        ],
        reason: "Вектор и MIB-шаблоны selftest C перенесены дословно в rmasscan-proto.",
    },
    Entry {
        c_test: "proto_isakmp_selftest",
        main_c_line: 1836,
        c_def: "proto-isakmp.c:547",
        status: Ported,
        rust: &[
            ("proto/src/udp/isakmp.rs", "isakmp_selftest_prefixes"),
            ("proto/tests/udp_golden.rs", "udp_golden_matches_c"),
        ],
        reason: "Префиксы selftest C и golden-корпус UDP в rmasscan-proto.",
    },
    Entry {
        c_test: "templ_payloads_selftest",
        main_c_line: 1837,
        c_def: "templ-payloads.c:903",
        status: Ported,
        rust: &[(
            "src/payloads.rs",
            "builtin_28_udp_payloads_match_c_bytes_and_cookies",
        )],
        reason: "28 встроенных UDP-нагрузок и cookie-мутаторы сверены с байтами C; загрузчики \
                 nmap/pcap покрыты соседними тестами payloads.rs.",
    },
    Entry {
        c_test: "blackrock_selftest",
        main_c_line: 1838,
        c_def: "crypto-blackrock.c:373",
        status: Ported,
        rust: &[
            ("src/blackrock.rs", "shuffle_unshuffle_round_trip"),
            ("src/blackrock.rs", "shuffle_is_a_permutation"),
            ("src/blackrock.rs", "c_selftest_ranges_are_permutations"),
            (
                "src/blackrock.rs",
                "tiny_ranges_are_permutations_and_round_trip",
            ),
            (
                "tests/blackrock_golden.rs",
                "listscan_order_matches_oracle_for_single_range_single_port",
            ),
        ],
        reason: "Round-trip (range 1000, 4 раунда) и перестановка на собственных диапазонах C \
                 18110/36242/72508/145042/290112 (:401-408) с фиксированным seed вместо time(0); \
                 сверх C: golden-порядок оракула.",
    },
    Entry {
        c_test: "rawsock_selftest",
        main_c_line: 1839,
        c_def: "rawsock.c:999",
        status: NotPorted,
        rust: &[],
        reason: "В C пустая функция (`return 0`, rawsock.c:999-1003): переносить нечего. Сами бэкенды \
                 (AF_PACKET/BPF/Npcap без libpcap) покрыты seam-тестами rmasscan-net и lab-приёмками.",
    },
    Entry {
        c_test: "lcg_selftest",
        main_c_line: 1840,
        c_def: "crypto-lcg.c:364",
        status: NotPorted,
        rust: &[],
        reason: "LCG-перемешиватель нигде не вызывается из пути сканирования, только из selftest \
                 (grep lcg_ в src/*.c); сканирование использует BlackRock.",
    },
    Entry {
        c_test: "template_selftest",
        main_c_line: 1841,
        c_def: "templ-pkt.c:1525",
        status: Ported,
        rust: &[
            ("src/packet.rs", "default_template_is_58_bytes"),
            ("src/packet.rs", "syn_frame_fixed_fields"),
            ("src/packet.rs", "syn_frame_checksums_validate"),
            ("src/packet.rs", "syn_frame_matches_c_bytes"),
            ("src/packet.rs", "tcp_options_layout_and_padding_match_c"),
        ],
        reason: "SYN-шаблон, контрольные суммы и раскладка TCP-опций (вложенный templ_tcp_selftest, \
                 templ-tcp-hdr.c:1531) сверены с C.",
    },
    Entry {
        c_test: "ranges_selftest",
        main_c_line: 1842,
        c_def: "massip-rangesv4.c:1234",
        status: Ported,
        rust: &[
            ("src/ranges.rs", "sort_merges_overlapping_ipv4"),
            ("src/ranges.rs", "pick_reproduces_sorted_list"),
            ("src/ranges.rs", "removal_reference_selftest"),
            ("src/ranges.rs", "ports_selftest"),
            ("src/ranges.rs", "range_is_cidr_cases"),
            ("src/ranges.rs", "exclude_matches_reference_algorithm"),
            ("src/targets.rs", "parse_ipv4_single_cidr_dash"),
            ("src/targets.rs", "parse_ipv4_rejects_bad_octets"),
        ],
        reason: "Включает exclude_selftest (massip-rangesv4.c:1154, вызов :1242): \
                 exclude_matches_reference_algorithm. Парсинг диапазонов из C-теста — в targets.rs.",
    },
    Entry {
        c_test: "massip_parse_selftest",
        main_c_line: 1843,
        c_def: "massip-parse.c:1275",
        status: Ported,
        rust: &[
            ("src/targets.rs", "add_target_string_selftest_cases"),
            ("src/targets.rs", "add_target_string_ipv6_and_edges"),
            ("src/targets.rs", "parse_ports_forms"),
        ],
        reason: "Таблицы IPv4 и IPv6 из test_cases C перенесены (включая граничные формы IPv6).",
    },
    Entry {
        c_test: "pixie_time_selftest",
        main_c_line: 1844,
        c_def: "pixie-timer.c:270",
        status: Partial,
        rust: &[("src/throttle.rs", "system_clock_is_monotonic_micros")],
        reason: "Проверяется монотонность и единицы SystemClock; тест C со сном 456789 мкс \
                 (допуск 0.9-1.9x) в Rust не воспроизведён как flaky по времени.",
    },
    Entry {
        c_test: "rte_ring_selftest",
        main_c_line: 1845,
        c_def: "rte-ring.c:376",
        status: NotPorted,
        rust: &[],
        reason: "Кольцо между потоками передачи и приёма заменено архитектурой движка (std mpsc и ограниченные \
                 очереди rmasscan-engine); семантика переполнения колец C буквально не воспроизводится.",
    },
    Entry {
        c_test: "mainconf_selftest",
        main_c_line: 1846,
        c_def: "main-conf.c:3946",
        status: Ported,
        rust: &[
            ("src/config.rs", "read_skips_comments_blank_and_punct_lines"),
            ("cli/src/args.rs", "mainconf_selftest_vectors"),
        ],
        reason: "Векторы C: trim значения строки conf и поиск слова --readscan в argv \
                 (masscan_conf_contains, main.c:1615) разбором argv.",
    },
    Entry {
        c_test: "zeroaccess_selftest",
        main_c_line: 1847,
        c_def: "proto-zeroaccess.c:274",
        status: Ported,
        rust: &[
            (
                "proto/src/udp/zeroaccess.rs",
                "zeroaccess_crc_table_matches_c",
            ),
            ("proto/tests/udp_golden.rs", "udp_golden_matches_c"),
        ],
        reason: "Таблица CRC и парсер ZeroAccess в rmasscan-proto сверены с C и golden-корпусом UDP.",
    },
    Entry {
        c_test: "nmapserviceprobes_selftest",
        main_c_line: 1848,
        c_def: "read-service-probes.c:1131",
        status: NotPorted,
        rust: &[],
        reason: "Файл nmap-service-probes (read-service-probes.c) под лицензией NPSL, \
                 несовместимой с AGPL-портом (спека §8.3): не переносится.",
    },
    Entry {
        c_test: "rstfilter_selftest",
        main_c_line: 1849,
        c_def: "misc-rstfilter.c:138",
        status: Ported,
        rust: &[("proto/src/tcp/rstfilter.rs", "rstfilter_matches_c_vectors")],
        reason: "Векторы фильтра RST перенесены дословно в rmasscan-proto (tcp/rstfilter.rs).",
    },
    Entry {
        c_test: "masscan_app_selftest",
        main_c_line: 1850,
        c_def: "masscan-app.c:115",
        status: Ported,
        rust: &[("proto/src/app.rs", "app_ids_and_names_pinned")],
        reason: "Все 37 app_id и имён закреплены тестом равенства с masscan-app.h/c.",
    },
    Entry {
        c_test: "icmp_selftest",
        main_c_line: 1851,
        c_def: "proto-icmp.c:57",
        status: Ported,
        rust: &[
            (
                "tests/receive.rs",
                "icmp_port_unreachable_marks_closed_across_protocols",
            ),
            ("tests/receive.rs", "icmp_selftest_c_blobs"),
        ],
        reason: "Разбор ICMP 3/3 (parse_port_unreachable) и echo покрыты тестами receive; оба регрессионных \
                 блоба C (короткий пакет и порядок px) воспроизведены байт-в-байт отдельными векторами \
                 на кадровом уровне (план под адреса блоба, строгие проверки приёмника жёстче C).",
    },
];

/// Судьба файла C в порте: перенесён (куда), частично, заменён std/архитектурой,
/// мёртв или пуст уже в C, не переносится. Третий элемент — куда делся/почему.
type FileFate = (&'static str, &'static str, &'static str);
const P: &str = "ported";
const PART: &str = "partial";
const R: &str = "replaced";
const D: &str = "dead-in-c";
const N: &str = "not-ported";

/// Все `src/*.c|h` C на HEAD 8e6b3b0 (115 + 102), по алфавиту. Заголовок без собственной
/// реализации несёт судьбу своего `.c`.
const FILE_MAP: &[FileFate] = &[
    ("crypto-base64.c", P, "proto/base64.rs"),
    ("crypto-base64.h", P, "proto/base64.rs"),
    ("crypto-blackrock.c", P, "core/blackrock.rs"),
    ("crypto-blackrock.h", P, "core/blackrock.rs"),
    (
        "crypto-blackrock2.c",
        P,
        "core/blackrock2.rs с векторами C-оракула; потребитель — `--benchmark`",
    ),
    (
        "crypto-lcg.c",
        D,
        "вызывается только из selftest, скан использует BlackRock",
    ),
    ("crypto-lcg.h", D, "заголовок crypto-lcg.c"),
    ("crypto-primegen.c", D, "нужен только crypto-lcg.c"),
    ("crypto-primegen.h", D, "заголовок crypto-primegen.c"),
    (
        "crypto-siphash24.c",
        R,
        "крейт siphasher, векторы в core/cookie.rs",
    ),
    ("crypto-siphash24.h", R, "крейт siphasher"),
    (
        "event-timeout.c",
        PART,
        "proto/tcp tcb/table; целосекундная сетка C не повторена (Р6)",
    ),
    ("event-timeout.h", PART, "proto/tcp tcb/table"),
    ("in-binary.c", P, "cli/readscan.rs"),
    ("in-binary.h", P, "cli/readscan.rs"),
    ("in-filter.c", P, "cli/readscan.rs ReadFilter"),
    ("in-filter.h", P, "cli/readscan.rs"),
    (
        "in-report.c",
        D,
        "вызов закомментирован в C (in-binary.c:444)",
    ),
    ("in-report.h", D, "заголовок in-report.c"),
    ("main-conf.c", P, "cli/args.rs+conf.rs, core/config.rs"),
    (
        "main-dedup.c",
        R,
        "engine DedupCache (FIFO, иная семантика; см. dedup_selftest)",
    ),
    ("main-dedup.h", R, "engine DedupCache"),
    ("main-globals.h", R, "глобалок нет: ScanConfig/engine"),
    (
        "main-initadapter.c",
        P,
        "net/discover.rs, cli/os_backend.rs",
    ),
    ("main-listscan.c", P, "core/scan.rs"),
    (
        "main-ptrace.c",
        PART,
        "cli/live.rs: --packet-trace только с --offline",
    ),
    ("main-ptrace.h", PART, "cli/live.rs"),
    ("main-readrange.c", P, "core/config.rs: readrange"),
    ("main-readrange.h", P, "core/config.rs"),
    ("main-status.c", P, "cli/status.rs"),
    ("main-status.h", P, "cli/status.rs"),
    ("main-throttle.c", P, "core/throttle.rs"),
    ("main-throttle.h", P, "core/throttle.rs"),
    ("main.c", P, "cli/main.rs+live.rs, engine"),
    ("masscan-app.c", P, "proto/app.rs"),
    ("masscan-app.h", P, "proto/app.rs"),
    ("masscan-status.h", R, "типы статуса в cli/status.rs"),
    ("masscan-version.h", P, "cli/output/record.rs"),
    (
        "masscan.h",
        R,
        "типы распределены по крейтам (ScanConfig и др.)",
    ),
    ("massip-addr.c", P, "core/targets.rs, ranges6 format_ipv6_c"),
    ("massip-addr.h", P, "core/targets.rs"),
    (
        "massip-parse.c",
        P,
        "core/targets.rs, cli/conf.rs includefile",
    ),
    ("massip-parse.h", P, "core/targets.rs"),
    ("massip-port.h", P, "core/targets.rs сдвиги TEMPL_*"),
    ("massip-rangesv4.c", P, "core/ranges.rs"),
    ("massip-rangesv4.h", P, "core/ranges.rs"),
    ("massip-rangesv6.c", P, "core/ranges6.rs"),
    ("massip-rangesv6.h", P, "core/ranges6.rs"),
    ("massip.c", P, "core/massip.rs"),
    ("massip.h", P, "core/massip.rs"),
    ("misc-rstfilter.c", P, "proto/tcp/rstfilter.rs"),
    ("misc-rstfilter.h", P, "proto/tcp/rstfilter.rs"),
    ("out-binary.c", P, "cli/output/formats.rs"),
    ("out-certs.c", P, "cli/output/formats.rs"),
    ("out-grepable.c", P, "cli/output/grepable.rs"),
    ("out-hostonly.c", P, "cli/output/formats.rs"),
    ("out-json.c", P, "cli/output/formats.rs"),
    ("out-ndjson.c", P, "cli/output/formats.rs"),
    ("out-null.c", P, "cli/output Format::Default/None"),
    ("out-record.h", P, "cli/output/record.rs"),
    (
        "out-redis.c",
        N,
        "осознанный отказ REDIS_REFUSAL в cli/args.rs",
    ),
    ("out-tcp-services.c", P, "cli/output/services.rs"),
    ("out-tcp-services.h", P, "cli/output/services.rs"),
    ("out-text.c", P, "cli/output/formats.rs"),
    ("out-unicornscan.c", P, "cli/output/grepable.rs"),
    ("out-xml.c", P, "cli/output/formats.rs"),
    (
        "output.c",
        PART,
        "cli/output pipeline; ротация не поддерживается (отказ)",
    ),
    ("output.h", PART, "cli/output"),
    ("pixie-backtrace.c", R, "паники/backtrace Rust"),
    ("pixie-backtrace.h", R, "паники/backtrace Rust"),
    ("pixie-file.c", R, "std::fs"),
    ("pixie-file.h", R, "std::fs"),
    ("pixie-sockets.h", R, "libc-вызовы в rmasscan-net"),
    ("pixie-threads.c", R, "std::thread"),
    ("pixie-threads.h", R, "std::thread"),
    (
        "pixie-timer.c",
        R,
        "std::time, SystemClock в core/throttle.rs",
    ),
    ("pixie-timer.h", R, "std::time"),
    ("proto-arp.c", P, "core/arp.rs+receive.rs"),
    ("proto-arp.h", P, "core/arp.rs"),
    (
        "proto-banner1.c",
        P,
        "proto/banner1 classify/session/driver",
    ),
    ("proto-banner1.h", P, "proto/banner1"),
    ("proto-banout.c", P, "proto/banner1/banout.rs"),
    ("proto-banout.h", P, "proto/banner1/banout.rs"),
    ("proto-coap.c", P, "proto/udp/coap.rs"),
    ("proto-coap.h", P, "proto/udp/coap.rs"),
    ("proto-dns-parse.h", P, "proto/udp/dns.rs"),
    ("proto-dns.c", P, "proto/udp/dns.rs"),
    ("proto-dns.h", P, "proto/udp/dns.rs"),
    ("proto-ftp.c", P, "proto/banner1/ftp.rs"),
    ("proto-ftp.h", P, "proto/banner1/ftp.rs"),
    ("proto-http.c", P, "proto/banner1/http.rs+http_request.rs"),
    ("proto-http.h", P, "proto/banner1/http.rs"),
    ("proto-icmp.c", P, "core/receive.rs parse_icmp"),
    ("proto-icmp.h", P, "core/receive.rs"),
    ("proto-imap4.c", P, "proto/banner1/imap4.rs"),
    ("proto-imap4.h", P, "proto/banner1/imap4.rs"),
    ("proto-isakmp.c", P, "proto/udp/isakmp.rs"),
    ("proto-isakmp.h", P, "proto/udp/isakmp.rs"),
    (
        "proto-mc.c",
        P,
        "proto/banner1/minecraft.rs (фавикон не вырезается)",
    ),
    ("proto-mc.h", P, "proto/banner1/minecraft.rs"),
    (
        "proto-memcached.c",
        P,
        "proto/memcached_text.rs, udp/banner1 memcached",
    ),
    ("proto-memcached.h", P, "proto/memcached_text.rs"),
    ("proto-netbios.c", P, "proto/udp/netbios.rs"),
    ("proto-netbios.h", P, "proto/udp/netbios.rs"),
    ("proto-ntlmssp.c", P, "proto/banner1/ntlmssp.rs"),
    ("proto-ntlmssp.h", P, "proto/banner1/ntlmssp.rs"),
    ("proto-ntp.c", P, "proto/udp/ntp.rs"),
    ("proto-ntp.h", P, "proto/udp/ntp.rs"),
    ("proto-oproto.c", D, "пустая заглушка handle_oproto в C"),
    ("proto-oproto.h", D, "заголовок proto-oproto.c"),
    ("proto-pop3.c", P, "proto/banner1/pop3.rs"),
    ("proto-pop3.h", P, "proto/banner1/pop3.rs"),
    ("proto-preprocess.c", P, "core/receive.rs preprocess_frame"),
    ("proto-preprocess.h", P, "core/receive.rs"),
    ("proto-sctp.c", P, "core/checksum.rs+packet.rs+receive.rs"),
    ("proto-sctp.h", P, "core/checksum.rs"),
    ("proto-smb.c", P, "proto/banner1/smb.rs"),
    ("proto-smb.h", P, "proto/banner1/smb.rs"),
    ("proto-smtp.c", P, "proto/banner1/smtp.rs"),
    ("proto-smtp.h", P, "proto/banner1/smtp.rs"),
    ("proto-snmp.c", P, "proto/udp/snmp.rs"),
    ("proto-snmp.h", P, "proto/udp/snmp.rs"),
    (
        "proto-spnego.h",
        P,
        "proto/banner1/spnego.rs (spnego_decode из proto-x509.c)",
    ),
    ("proto-ssh.c", P, "proto/banner1/ssh.rs"),
    ("proto-ssh.h", P, "proto/banner1/ssh.rs"),
    (
        "proto-ssl-test.c",
        R,
        "векторы закрыты golden tls-records/x509 в proto/tests",
    ),
    (
        "proto-ssl.c",
        PART,
        "proto/banner1/tls.rs+tls_hello.rs; полнота веток вне golden не доказана",
    ),
    ("proto-ssl.h", PART, "proto/banner1/tls.rs"),
    ("proto-tcp-rdp.c", P, "proto/banner1/rdp.rs"),
    ("proto-tcp-rdp.h", P, "proto/banner1/rdp.rs"),
    ("proto-tcp-telnet.c", P, "proto/banner1/telnet.rs"),
    ("proto-tcp-telnet.h", P, "proto/banner1/telnet.rs"),
    ("proto-udp.c", P, "proto/udp/mod.rs handle_udp"),
    ("proto-udp.h", P, "proto/udp/mod.rs"),
    (
        "proto-versioning.c",
        D,
        "init закомментирован в C (proto-banner1.c:631-632), только app_id",
    ),
    ("proto-versioning.h", D, "заголовок proto-versioning.c"),
    ("proto-vnc.c", P, "proto/banner1/vnc.rs"),
    ("proto-vnc.h", P, "proto/banner1/vnc.rs"),
    (
        "proto-x509.c",
        PART,
        "proto/banner1/x509.rs нативный обход DER вместо ~130 состояний; golden-only",
    ),
    ("proto-x509.h", PART, "proto/banner1/x509.rs+spnego.rs"),
    ("proto-zeroaccess.c", P, "proto/udp/zeroaccess.rs"),
    ("proto-zeroaccess.h", P, "proto/udp/zeroaccess.rs"),
    ("rawsock-adapter.h", R, "типы адаптеров rmasscan-net"),
    ("rawsock-getif.c", P, "net/discover.rs+route_parse.rs"),
    ("rawsock-getip.c", P, "net/discover.rs"),
    ("rawsock-getip6.c", P, "net/discover.rs (IPv6)"),
    ("rawsock-getmac.c", P, "net/discover.rs, macos/ifinfo.rs"),
    ("rawsock-getroute.c", P, "net/route_parse.rs+discover.rs"),
    (
        "rawsock-pcapfile.c",
        PART,
        "cli/pcap_writer.rs запись; cli/banner1.rs чтение с поиском вперёд по битым pcap (дифференциал с C)",
    ),
    (
        "rawsock-pcapfile.h",
        PART,
        "cli/pcap_writer.rs + cli/banner1.rs",
    ),
    (
        "rawsock.c",
        R,
        "прямые AF_PACKET/BPF/Npcap-FFI в rmasscan-net без libpcap",
    ),
    ("rawsock.h", R, "rmasscan-net PacketIo/adapter API"),
    ("read-service-probes.c", N, "лицензия NPSL (спека §8.3)"),
    ("read-service-probes.h", N, "лицензия NPSL"),
    ("rte-ring.c", R, "std mpsc и очереди rmasscan-engine"),
    ("rte-ring.h", R, "std mpsc"),
    (
        "scripting-banner.c",
        N,
        "Lua: banner-init отключён в C, --script отказывает (не-цель)",
    ),
    (
        "scripting-masscan.c",
        N,
        "Lua API Masscan.setconfig: не-цель порта",
    ),
    ("scripting.c", N, "Lua-движок: не-цель порта"),
    ("scripting.h", N, "заголовок scripting.c"),
    (
        "smack.h",
        PART,
        "proto/banner1/classify.rs; regress автомата отдельно не воспроизведён",
    ),
    (
        "smack1.c",
        PART,
        "proto/banner1/classify.rs; см. smack_selftest",
    ),
    (
        "smackqueue.c",
        R,
        "очередь результатов не нужна: classify возвращает совпадения",
    ),
    ("smackqueue.h", R, "заголовок smackqueue.c"),
    (
        "stack-arpv4.c",
        P,
        "core/arp.rs, net/arp_resolve.rs, engine responder",
    ),
    ("stack-arpv4.h", P, "core/arp.rs"),
    ("stack-if.c", R, "интерфейс адаптера rmasscan-net"),
    (
        "stack-ndpv6.c",
        P,
        "core/ndp.rs, net/ndp_resolve.rs, engine responder",
    ),
    ("stack-ndpv6.h", P, "core/ndp.rs"),
    (
        "stack-queue.c",
        PART,
        "очереди engine (STACK_OUT_CAP); семантика переполнения не сверена построчно",
    ),
    ("stack-queue.h", PART, "очереди engine"),
    (
        "stack-src.c",
        P,
        "core/stack.rs+receive.rs источники кадров",
    ),
    ("stack-src.h", P, "core/stack.rs"),
    ("stack-tcp-api.h", P, "proto/tcp/app.rs"),
    ("stack-tcp-app.c", P, "proto/tcp/app.rs"),
    ("stack-tcp-app.h", P, "proto/tcp/app.rs"),
    (
        "stack-tcp-core.c",
        PART,
        "proto/tcp tcb/table/stack; таймеры без целосекундной сетки; на живом проводе (окно banners) равны C флаги, нагрузка и относительные seq/ack; окно, TTL и опции TCP там не сравнивались",
    ),
    ("stack-tcp-core.h", PART, "proto/tcp tcb/table"),
    (
        "stub-lua.c",
        N,
        "заглушка Lua для сборок C без Lua: аналога не нужно",
    ),
    ("stub-lua.h", N, "заголовок stub-lua.c"),
    (
        "stub-pcap-dlt.h",
        R,
        "libpcap не используется, DLT-константы в rmasscan-net",
    ),
    (
        "stub-pcap.c",
        R,
        "динамическая загрузка libpcap не нужна: прямые бэкенды net",
    ),
    ("stub-pcap.h", R, "заголовок stub-pcap.c"),
    ("stub-pfring.c", N, "PF_RING не поддержан"),
    ("stub-pfring.h", N, "заголовок stub-pfring.c"),
    ("syn-cookie.c", P, "core/cookie.rs"),
    ("syn-cookie.h", P, "core/cookie.rs"),
    (
        "templ-nmap-payloads.c",
        P,
        "core/payloads.rs загрузчик nmap",
    ),
    ("templ-nmap-payloads.h", P, "core/payloads.rs"),
    ("templ-opts.h", P, "core/packet.rs TcpHeaderOptions"),
    ("templ-payloads.c", P, "core/payloads.rs"),
    ("templ-payloads.h", P, "core/payloads.rs"),
    ("templ-pkt.c", P, "core/packet.rs+probe.rs"),
    ("templ-pkt.h", P, "core/packet.rs"),
    ("templ-tcp-hdr.c", P, "core/packet.rs+tcp_frame.rs"),
    ("templ-tcp-hdr.h", P, "core/packet.rs"),
    ("unusedparm.h", R, "макрос C, аналога не нужно"),
    ("util-bool.h", R, "bool в Rust"),
    ("util-checksum.c", P, "core/checksum.rs"),
    ("util-checksum.h", P, "core/checksum.rs"),
    ("util-errormsg.c", R, "ошибки типами thiserror/String"),
    ("util-errormsg.h", R, "ошибки типами"),
    ("util-extract.c", P, "чтение полей внутри парсеров proto"),
    ("util-extract.h", P, "чтение полей внутри парсеров proto"),
    (
        "util-logger.c",
        R,
        "best-effort stderr в cli; уровней LOG нет (-v/-d принимаются молча)",
    ),
    ("util-logger.h", R, "stderr в cli"),
    ("util-malloc.c", R, "аллокатор Rust"),
    ("util-malloc.h", R, "аллокатор Rust"),
    ("util-safefunc.c", R, "безопасные std-функции"),
    ("util-safefunc.h", R, "безопасные std-функции"),
    ("vulncheck-heartbleed.c", P, "proto/banner1/tls_hello.rs"),
    (
        "vulncheck-ntp-monlist.c",
        N,
        "зонд monlist нет; --vuln ntp-monlist отказывает (парсер ответа есть)",
    ),
    ("vulncheck-sslv3.c", P, "proto/banner1/tls_hello.rs"),
    (
        "vulncheck.c",
        PART,
        "реестр vuln-скриптов заменён hello-режимами TLS в proto/banner1",
    ),
    ("vulncheck.h", PART, "proto/banner1/tls_hello.rs"),
    ("xring.c", R, "std mpsc и очереди rmasscan-engine"),
    ("xring.h", R, "std mpsc"),
];

#[test]
fn file_map_covers_all_217_c_files_sorted_unique() {
    assert_eq!(FILE_MAP.len(), 217, "115 .c + 102 .h на C HEAD 8e6b3b0");
    assert_eq!(
        FILE_MAP
            .iter()
            .filter(|(f, _, _)| f.ends_with(".c"))
            .count(),
        115
    );
    assert_eq!(
        FILE_MAP
            .iter()
            .filter(|(f, _, _)| f.ends_with(".h"))
            .count(),
        102
    );
    let mut names: Vec<_> = FILE_MAP.iter().map(|(f, _, _)| *f).collect();
    let sorted = {
        let mut s = names.clone();
        s.sort_unstable();
        s
    };
    assert_eq!(names, sorted, "FILE_MAP не по алфавиту");
    names.dedup();
    assert_eq!(names.len(), 217, "имена не уникальны");
    for (file, fate, where_) in FILE_MAP {
        assert!(
            [P, PART, R, D, N].contains(fate),
            "{file}: неизвестная судьба {fate}"
        );
        assert!(!where_.is_empty(), "{file}: пустое куда/почему");
    }
    let count = |f: &str| FILE_MAP.iter().filter(|(_, x, _)| *x == f).count();
    println!(
        "file map: ported={} partial={} replaced={} dead-in-c={} not-ported={}",
        count(P),
        count(PART),
        count(R),
        count(D),
        count(N)
    );
}

/// Исходники, в которых ищутся названные тесты. Список явный: новый файл с
/// тестом нужно добавить сюда, иначе тест карты его не увидит.
const SOURCES: &[(&str, &str)] = &[
    ("src/massip.rs", include_str!("../src/massip.rs")),
    ("src/checksum.rs", include_str!("../src/checksum.rs")),
    ("src/scan.rs", include_str!("../src/scan.rs")),
    ("src/cookie.rs", include_str!("../src/cookie.rs")),
    ("src/blackrock.rs", include_str!("../src/blackrock.rs")),
    ("src/packet.rs", include_str!("../src/packet.rs")),
    ("src/ranges.rs", include_str!("../src/ranges.rs")),
    ("src/ranges6.rs", include_str!("../src/ranges6.rs")),
    ("src/payloads.rs", include_str!("../src/payloads.rs")),
    ("src/config.rs", include_str!("../src/config.rs")),
    ("src/targets.rs", include_str!("../src/targets.rs")),
    ("src/throttle.rs", include_str!("../src/throttle.rs")),
    ("tests/scan_golden.rs", include_str!("scan_golden.rs")),
    ("tests/receive.rs", include_str!("receive.rs")),
    (
        "tests/blackrock_golden.rs",
        include_str!("blackrock_golden.rs"),
    ),
    (
        "proto/src/app.rs",
        include_str!("../../rmasscan-proto/src/app.rs"),
    ),
    (
        "proto/src/base64.rs",
        include_str!("../../rmasscan-proto/src/base64.rs"),
    ),
    (
        "proto/src/banner1/classify.rs",
        include_str!("../../rmasscan-proto/src/banner1/classify.rs"),
    ),
    (
        "proto/src/banner1/mod.rs",
        include_str!("../../rmasscan-proto/src/banner1/mod.rs"),
    ),
    (
        "proto/src/tcp/rstfilter.rs",
        include_str!("../../rmasscan-proto/src/tcp/rstfilter.rs"),
    ),
    (
        "proto/src/udp/coap.rs",
        include_str!("../../rmasscan-proto/src/udp/coap.rs"),
    ),
    (
        "proto/src/udp/ntp.rs",
        include_str!("../../rmasscan-proto/src/udp/ntp.rs"),
    ),
    (
        "proto/src/udp/snmp.rs",
        include_str!("../../rmasscan-proto/src/udp/snmp.rs"),
    ),
    (
        "proto/src/udp/isakmp.rs",
        include_str!("../../rmasscan-proto/src/udp/isakmp.rs"),
    ),
    (
        "proto/src/udp/zeroaccess.rs",
        include_str!("../../rmasscan-proto/src/udp/zeroaccess.rs"),
    ),
    (
        "proto/tests/udp_golden.rs",
        include_str!("../../rmasscan-proto/tests/udp_golden.rs"),
    ),
    (
        "proto/tests/tcp_golden.rs",
        include_str!("../../rmasscan-proto/tests/tcp_golden.rs"),
    ),
    (
        "cli/src/args.rs",
        include_str!("../../rmasscan-cli/src/args.rs"),
    ),
    (
        "cli/tests/formats_golden.rs",
        include_str!("../../rmasscan-cli/tests/formats_golden.rs"),
    ),
];

/// `fn name(` с атрибутом `#[test]` именно у этой функции: поднимаемся по
/// строкам-атрибутам (`#[ignore]`, `#[should_panic]`), пропуская комментарии;
/// закомментированные `fn` не считаются.
fn is_test_fn(src: &str, name: &str) -> bool {
    let lines: Vec<&str> = src.lines().map(str::trim).collect();
    let needle = format!("fn {name}(");
    lines.iter().enumerate().any(|(k, l)| {
        if l.starts_with("//")
            || !(l.starts_with(&needle) || l.starts_with(&format!("pub {needle}")))
        {
            return false;
        }
        let mut found = false;
        for prev in lines[..k].iter().rev() {
            if prev.starts_with("//") {
                continue;
            }
            if *prev == "#[test]" {
                found = true;
            } else if !prev.starts_with("#[") {
                break;
            }
        }
        found
    })
}

#[test]
fn every_named_rust_test_exists() {
    for e in PARITY {
        for (file, name) in e.rust {
            let (_, src) = SOURCES
                .iter()
                .find(|(f, _)| f == file)
                .unwrap_or_else(|| panic!("{}: файл {file} не в SOURCES", e.c_test));
            assert!(
                is_test_fn(src, name),
                "{}: нет #[test] fn {name} в {file}",
                e.c_test
            );
        }
    }
}

#[test]
fn map_covers_all_31_c_selftests_in_main_c_order() {
    assert_eq!(PARITY.len(), 31, "main.c:1821-1851 вызывает 31 self-test");
    for (k, e) in PARITY.iter().enumerate() {
        assert_eq!(e.main_c_line as usize, 1821 + k, "{}", e.c_test);
    }
    let mut names: Vec<_> = PARITY.iter().map(|e| e.c_test).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 31, "имена не уникальны");
}

#[test]
fn statuses_are_consistent_with_mappings_and_reasons() {
    for e in PARITY {
        assert!(!e.reason.is_empty(), "{}: нужна причина", e.c_test);
        assert!(e.c_def.contains(".c:"), "{}", e.c_test);
        match e.status {
            Ported | Partial => assert!(!e.rust.is_empty(), "{}: нет Rust-тестов", e.c_test),
            // У NotPorted `rust` может перечислять IPv4-аналоги (не порт).
            NotPorted => {}
            Stage2 | Later => assert!(e.rust.is_empty(), "{}: есть тесты", e.c_test),
        }
    }
}

#[test]
fn print_parity_summary() {
    // Видно с `--nocapture`: сводка по статусам.
    let count = |s| PARITY.iter().filter(|e| e.status == s).count();
    println!(
        "selftest parity: ported={} partial={} stage2={} later={} not_ported={}",
        count(Ported),
        count(Partial),
        count(Stage2),
        count(Later),
        count(NotPorted)
    );
}
