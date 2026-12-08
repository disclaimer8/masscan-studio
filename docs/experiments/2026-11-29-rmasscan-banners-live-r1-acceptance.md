# rmasscan: живое окно Linux `banners` r1 — приёмка (2026-11-29)

Закрывает NOT RUN живых окон Linux из приёмок 4c (`t10_tls4`, `t11_tls6`,
`t12_heartbleed`) на коде после слияний PR #69–#73 и веток паритета поверх них.
Сырые данные: `2026-11-29-rmasscan-banners-live-r1-raw/` (каталог OUT целиком и
лог запуска).

## Что запускалось

- Код под тестом: `80a520c4` (main `d0b6ed93` + фикс TLS-poodle `765c5aa6` +
  импорт evidence фазза), собран на хосте стенда из tar-снапшота дерева
  (`RMASSCAN_LAB_BUILD_COMMIT=80a520c479edd1e9992b9f13202420047af47695`,
  `cargo build --locked --release -p rmasscan-lab -p rmasscan-cli`).
- Хост: `minipc` (Linux, sudo -n), стенд `wire-lab.sh --suite banners`
  (запечатанные netns+veth, печать `capture isolation --mode ipv6`),
  C-оракул `~/rmasscan-oracle/masscan/bin/masscan` (пин `8e6b3b0`).
- Команда: `scripts/wire-lab.sh --oracle …/masscan --out ~/rm-live-1129/out-banners-r1
  --suite banners --rmasscan …/release/rmasscan`, затем офлайн
  `rmasscan-lab banners-verify --dir …/out-banners-r1`.

## Вердикт

Сьют завершился `rc=0`, все 14 кейсов исполнены. Первая верификация дала
`FAIL t10_tls4/t12_heartbleed` и `INVALID t11_tls6` только на проверке строк
`[+]`: верификатор жёстко ждал `source-port = 40000 (given)`, а кейсы TLS
сканируют с `--source-port 40000-40015` и rmasscan печатает диапазон как есть.
Это баг ожидания верификатора (и его сим-фикстуры в тестах), не сканера:
исправлен в `1555bf7a`, та же evidence пересудена без повторного прогона:

```
PASS     manifest
PASS     b01_banners, b02_rawudp
PASS     t01_tcp4, t02_tcp6, t03_teardown, t04_banners_noreset, t05_stateless_rst
INVALID  t06_noreset   (документ самого C не сходится со своим проводом — баг дедупа C, как в 4b)
PASS     t07_resolve_arp, t08_resolve_ndp, t09_quiet_timers
PASS     t10_tls4
INVALID  t11_tls6      (только заявленное отклонение ipv6-ttl E1.9: TTL IPv6 у C устаревший)
PASS     t12_heartbleed
overall: INVALID {"FAIL":0,"INVALID":2,"NOT RUN":0,"PASS":13}
```

`FAIL: 0`. Оба INVALID — известные категории: документ оракула противоречит
своему проводу из-за дедупа C (`t06`), и заявленное отклонение по TTL IPv6
(`t11`); записи rmasscan в обоих кейсах судятся против провода и оракула без
единого FAIL.

## Окно macOS (тот же вечер)

Стенд `feth4201/feth4202` поднят пользователем (`macos-lab up` + `bpf-access --grant`,
run-id `m1`), статус sealed, `raw_run_allowed: true`. `macos-suite --plan banners`
(кейс `mb01_banners`: CLI TCP-баннеры, HTTP на 8080 и SSH на 2222, референс — записи C
кейса `t01_tcp4` из Linux-окна выше) исполнен, `macos-verify` — **overall PASS**
(manifest, reference, mb01_banners). Evidence: `macos/` в raw-каталоге.
Бинарники собраны из чистого дерева `fdc37463` на этом Маке.

## Окно Windows (2026-11-30)

Стенд `n2` на `home-pc` (Windows 11 VM, лабораторный NIC cold-plugged на
TAP `wvt-n2`, пир — netns `wvp-n2`), `vm-lab status` ok, `raw_run_allowed: true`.
`windows-suite --plan banners` (кейс `wb01_banners`: TCP-баннеры CLI, слушатели
сценариев на 22, 80, 443; референс — Linux-окно выше), код под тестом
`6c172c5a`, гостевой `rmasscan.exe` собран из того же коммита (статический CRT).
`windows-verify` — **overall PASS** (manifest, reference, wb01_banners);
свидетель изоляции `eno1` чистый (0 captured / 0 received). Evidence:
`windows/` в raw-каталоге; копия в репозитории пересудена тем же
верификатором с тем же вердиктом.

Предыдущая попытка того же прогона абортнулась интерлоком свидетеля `eno1`
(`received=2, captured=0` при полностью отработавшем скане и чистом
`status-post`); контрольный захват `eno1` без скана дал 0/0, принятый прогон
расхождения не воспроизвёл. Аборт не импортирован; природа двух сосчитанных,
но не записанных пакетов не установлена.

## Что это доказывает и что нет

- Доказано живьём против C-оракула на проводе: TLS-баннеры IPv4 и IPv6
  (включая второе соединение TLS 1.3 на следующем исходном порту),
  heartbleed-зонд, плюс регрессии всех прежних кейсов окна (UDP, TCP,
  teardown, noreset x2, stateless RST, resolve ARP/NDP, quiet timers).
  На macOS живьём: TCP-баннеры CLI на запечатанной паре feth сверены с
  записями C Linux-референса. На Windows живьём: TCP-баннеры CLI (SSH, HTTP,
  TLS с X.509, два TLS-соединения) на запечатанном VM-стенде сверены с тем
  же референсом, свидетель `eno1` подтвердил изоляцию от LAN хоста.
- Не доказано этим окном: SMB живьём (закрыто позже окном
  `2026-12-03-rmasscan-smb-live-r1-acceptance.md`), физические NIC на всех ОС.
