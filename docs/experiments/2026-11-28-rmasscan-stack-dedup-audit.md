# rmasscan: офлайн-аудит TCP-стека и дедупликации (2026-11-28)

База: `origin/main` `be60919d` плюс ветки паритета ключей/заглушек поверх неё.
C-оракул: masscan HEAD `8e6b3b0`. Аудит офлайн: чтение тел C и Rust и
существующие тесты; живой провод не запускался.

## Карта компонентов

| C | Rust | Состояние |
|---|---|---|
| `stack-tcp-core.c` (2314 стр.: TCB, таблица, `tcpcon_timeouts`, destroy) | `rmasscan-proto/src/tcp/{tcb,table,stack}.rs` | Перенесён; таймеры без целосекундной сетки C (решение Р6) |
| `event-timeout.c` (кольцо сроков) | `BTreeMap<(deadline,id), ConnKey>` в `tcp/table.rs` | Заменён структурой с порядком по сроку; шаг тика 2 с сохранён |
| `stack-tcp-app.c`, `stack-tcp-api.h` | `rmasscan-proto/src/tcp/app.rs` | Перенесён |
| `stack-queue.c` (очередь кадров к адаптеру) | Очередь в `rmasscan-engine` (`STACK_OUT_CAP = 16_383 = BUFFER_COUNT - 1`) | Перенесён с расхождением: переполнение выбрасывает и считает, C ждёт буфер (Р7) |
| `rte-ring.c`, `xring.c` (TX/RX кольца потоков) | `std::sync::mpsc` и ограниченные очереди engine | Заменены; семантика переполнения колец буквально не воспроизводится |
| `main-dedup.c` (хэш 65536×4, FNV1a) | `rmasscan-engine` `DedupCache` (ограниченный FIFO, ключ с протоколом и корзиной статуса) | Заменён сознательно; не паритет (см. ниже) |
| `stack-arpv4.c`, `stack-ndpv6.c` | `rmasscan-core` arp/ndp + responder в engine, резолверы в net | Перенесены |
| `stack-src.c`, `stack-if.c` | `rmasscan-core/src/stack.rs`, `PacketIo` в net | Перенесён/заменён интерфейсом |

## Что доказано тестами

- Тики и сроки: hello через 2 с и повторы до RST на сроке жизни
  (`ticks_every_two_seconds`), RST на запланированном тике при опоздании
  обработки на 7 мс (`lifetime_rst_on_tick_after_timeout_with_late_processing`),
  схлопывание опоздавших тиков в один (`late_ticks_collapse_into_one`),
  срок жизни 30 с при `--connection-timeout 0`
  (`zero_connection_timeout_means_thirty_seconds`), `set_timeout` от времени
  события (`set_timeout_counts_from_event_time`), FIN в TIME_WAIT не переживает
  срок жизни (`time_wait_fin_cannot_outlive_lifetime`), несколько соединений в
  одном `tick` обслуживаются по разу в порядке сроков и встают на сетку
  (`one_tick_serves_every_due_connection_once_in_deadline_order`, добавлен
  этим аудитом).
- Данные: один сегмент в полёте, продвижение hello >1400 байт по тикам,
  частичные ACK, ретрансмиты и перекрытия без дублей в баннере, duplicate FIN
  (`tcb.rs` юнит-тесты; golden `tcp-frames` и `tcp-banners` от C-оракула).
- Очередь стека: переполнение `STACK_OUT_CAP` считается и не блокирует RX
  (`stack_queue_overflow_is_counted_not_blocking`, engine `tests/tcp_stack.rs`),
  непостроимый кадр считается выброшенным
  (`unbuildable_stack_frame_is_counted_dropped`).
- Дедупликация: FIFO-вытеснение и повтор после вытеснения, граница 100k,
  разделение ключей по протоколу (TCP/UDP/ICMP/ARP), ICMP 3/3 Closed не
  глушится открытым UDP и наоборот, SCTP INIT-ACK/ABORT не глушат друг друга,
  IPv6-кортежи по всем 128 битам, ARP по паре адресов без MAC
  (`rmasscan-engine/tests/lifecycle.rs`, `tests/icmp_echo.rs`).

## Сознательные расхождения

- Целосекундная сетка `event-timeout.c` не повторена (Р6): сроки хранятся в
  микросекундах, тик идёт по сетке 2 с от срока соединения; проверка жизни
  берёт последний срок сетки не позже `now`.
- Дедупликация: ограниченный FIFO вместо хэш-таблицы C; ключ расширен
  протоколом и статусом; закрытый TCP-порт из ICMP 3/3 дедуплицируется (C —
  нет); баг корзины C (`main-dedup.c:279`, повтор SYN-ACK печатается дважды)
  не повторяется. Буквальный паритет `dedup_selftest` не заявляется
  (статус Stage2 в `tests/selftest_parity.rs`).
- Переполнение очереди кадров стека: выброс со счётчиком вместо ожидания
  свободного буфера в RX-потоке C (Р7).

## Что не доказано

- Живой провод для стека в объёме сверх принятых окон 4b: окна 4c/4d
  (TLS/SMB) NOT RUN, физические NIC NOT RUN, 24ч-фаззинг не зафиксирован.
- Поведение колец/очередей C при переполнении под нагрузкой построчно не
  сверено (только граница `STACK_OUT_CAP` и счётчики выбросов).
- Два регрессионных блоба `icmp_selftest` (короткий пакет, порядок `px`)
  как отдельные векторы не воспроизведены; разбор ICMP 3/3 покрыт тестами
  `receive` в общем виде.
- Три нарушения инварианта fuzz-семейства `stack` из приёмки 4b без
  финального вердикта (по разбору — вероятно ложное правило фаззера).
