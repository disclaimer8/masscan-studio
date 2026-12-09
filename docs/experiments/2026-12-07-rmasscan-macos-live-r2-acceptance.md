# macOS живьём r2: functional, failure (без linkloss), autodetect, banners

Повторные живые окна macOS на стенде `m1` (пара `feth4201`/`feth4202`,
процедура — `rmasscan/docs/macos-feth-lab.md`) кодом `39611316` — тем же,
что окна SMB и multipath. Raw: каталог
`2026-12-07-rmasscan-macos-live-r2-raw` (`functional-r4`, `autodetect-r1`,
`banners-r2`, `failure-r1`); каждая копия пересуждена локально тем же
верификатором с тем же итогом по каждому кейсу. Стенд поднимал и давал
BPF-грант пользователь; сьюты запускались без sudo.

Итоги:

- `macos-suite --plan functional` — **overall PASS (29)**: все кейсы
  управления сканом и группы pause/resume.
- `autodetect-suite macos` (пользовательские кейсы) — **overall PASS (8)**.
- `macos-suite --plan banners` против Linux-окна SMB r4 как референса —
  **overall PASS**.
- `macos-suite --plan failure` — **overall NOT RUN**: 17 PASS; `linkloss`
  не выполнен за три попытки координации ручного `link --down/up` с окном
  скана около 10 с (событие падения линка сьютом не наблюдалось; одна
  попытка абортнулась на «линк не вернулся»). Кейсы `rxloss` и
  `ckpt_wrong_ports` после перегонов PASS; их прежние INVALID-копии лежат в
  evidence как discarded/aborted и в итог не входят. Perm-кейсы прогнаны
  при отозванном гранте, остальные — при выданном, как требует процедура.

Не прогонялось: план `perf` (пропущен по решению оператора), root-кейс
autodetect (отдельная sudo-цепочка пользователя), физические NIC.

Стенд после окон оставлен поднятым с выданным грантом; снятие —
`macos-lab --run-id m1 bpf-access --revoke` и `macos-lab --run-id m1 down`
под sudo пользователем.
