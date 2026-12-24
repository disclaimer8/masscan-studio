//! Счётчик Ctrl-C на настоящем событии консоли Windows (AGPL-3.0, Р18): `GenerateConsoleCtrlEvent(CTRL_C_EVENT)`,
//! а не прямой вызов обработчика. Событие получают все процессы консоли, поэтому его шлёт только дочерний процесс
//! того же бинарника со своей консолью без окна (`CREATE_NO_WINDOW`), и лишь убедившись, что он в ней один: до
//! консоли запускателя тестов событие не доходит. Все ожидания ограничены. Сеть и адаптеры не нужны.
#![cfg(windows)]

use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rmasscan_net::interrupt::{install, presses};
use windows_sys::Win32::Foundation::FALSE;
use windows_sys::Win32::System::Console::{
    CTRL_C_EVENT, GenerateConsoleCtrlEvent, GetConsoleProcessList, SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const CHILD_ENV: &str = "RMASSCAN_CONSOLE_CTRL_C_CHILD";
/// Предел каждого ожидания дочернего процесса.
const EVENT_LIMIT: Duration = Duration::from_secs(10);
/// Предел жизни дочернего процесса: больше суммы его ожиданий.
const CHILD_LIMIT: Duration = Duration::from_secs(60);

/// Событие Ctrl-C всем процессам консоли вызывающего (группа 0).
fn ctrl_c() {
    // SAFETY: функция принимает только целые аргументы.
    let sent = unsafe { GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) };
    assert_ne!(sent, FALSE, "{}", std::io::Error::last_os_error());
}

/// Работает только в дочернем процессе `real_console_ctrl_c_is_counted_and_the_second_exits_with_code_one`.
#[test]
fn console_ctrl_c_child() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let mut pids = [0u32; 4];
    // SAFETY: указатель и число элементов описывают живой массив `pids`.
    let attached = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    assert_eq!(
        (attached, pids[0]),
        (1, std::process::id()),
        "the child must be alone in its own console before it sends an event"
    );
    // Признак «игнорировать Ctrl-C» наследуется от родителя; без обработчика и с `FALSE` вызов его снимает.
    // SAFETY: указателя на обработчик нет, других предусловий у вызова нет.
    let cleared = unsafe { SetConsoleCtrlHandler(None, FALSE) };
    assert_ne!(cleared, FALSE, "{}", std::io::Error::last_os_error());

    install().unwrap();
    assert_eq!(presses(), 0, "installing is not a press");
    ctrl_c();
    let deadline = Instant::now() + EVENT_LIMIT;
    while presses() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(presses(), 1, "the first console event is counted once");
    println!("first-press-survived");
    ctrl_c();
    // Обработчик идёт в своём потоке и завершает процесс (`ExitProcess(1)`) во время этого сна.
    std::thread::sleep(EVENT_LIMIT);
    println!("unreachable");
}

/// Р18, `main.c:1131-1154`: первое событие консоли только считается, второе завершает процесс с кодом 1. Провал
/// проверки в дочернем процессе дал бы код 101 (`libtest`), смерть от необработанного Ctrl-C `0xC000013A`.
#[test]
fn real_console_ctrl_c_is_counted_and_the_second_exits_with_code_one() {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "console_ctrl_c_child", "--nocapture"])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + CHILD_LIMIT;
    // Вывод ребёнка это несколько строк: они помещаются в буфер канала, поэтому читать их можно после завершения.
    let in_time = loop {
        if child.try_wait().unwrap().is_some() {
            break true;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            break false;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(in_time, "the child hung: {stdout}{stderr}");
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(stdout.contains("first-press-survived"), "{stdout}");
    assert!(!stdout.contains("unreachable"), "{stdout}");
}
