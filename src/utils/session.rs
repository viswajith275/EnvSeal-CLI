use std::io;
use std::io::IsTerminal;
use std::process::{Child, ExitStatus};
#[cfg(not(unix))]
use std::sync::atomic::AtomicI32;
#[cfg(unix)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Once;

// Terminal detection only checks inherited stdio, so opening /dev/tty after
// redirecting stdio is treated as non-interactive.
pub fn stdio_is_terminal() -> bool {
    io::stdin().is_terminal() || io::stdout().is_terminal() || io::stderr().is_terminal()
}

fn session_log_enabled() -> bool {
    std::env::var("ENVSEAL_SESSION_LOG").is_ok_and(|value| value == "1")
}

/// Emits opt-in session lifecycle events to stderr without secret values or temp paths.
pub fn log_session_started(pid: u32, private_group: bool) {
    if !session_log_enabled() {
        return;
    }
    #[cfg(unix)]
    {
        let pgid = if private_group {
            pid as libc::pid_t
        } else {
            unsafe { libc::getpgrp() }
        };
        eprintln!("[envseal] session started (pid={pid}, pgid={pgid})");
    }
    #[cfg(not(unix))]
    {
        let _ = private_group;
        eprintln!("[envseal] session started (pid={pid})");
    }
}

pub fn log_session_ended() {
    if session_log_enabled() {
        eprintln!("[envseal] session ended");
    }
}

pub fn log_temp_secrets_removed() {
    if session_log_enabled() {
        eprintln!("[envseal] temp secrets removed");
    }
}

#[cfg(unix)]
const HANDLED_SIGNALS: [libc::c_int; 4] =
    [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];
// Per-signal counters keep rapid repeats distinct so a second signal can escalate.
#[cfg(unix)]
static PENDING_SIGNALS: [AtomicUsize; 4] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];
#[cfg(not(unix))]
static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);
static INSTALL_HANDLER_ONCE: Once = Once::new();

#[cfg(unix)]
extern "C" fn record_signal(signal: libc::c_int) {
    if let Some(index) = HANDLED_SIGNALS
        .iter()
        .position(|&tracked| tracked == signal)
    {
        PENDING_SIGNALS[index].fetch_add(1, Ordering::SeqCst);
    }
}

/// Installs signal handlers so supervision can forward signals and clean up.
pub fn install_interrupt_handler() {
    INSTALL_HANDLER_ONCE.call_once(|| {
        #[cfg(unix)]
        unsafe {
            for signal in HANDLED_SIGNALS {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = record_signal as *const () as libc::sighandler_t;
                libc::sigemptyset(&mut action.sa_mask);
                action.sa_flags = 0;
                if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                    let err = io::Error::last_os_error();
                    eprintln!("[envseal] warning: could not install signal handler: {err}");
                }
            }
        }
        #[cfg(not(unix))]
        if let Err(err) = ctrlc::set_handler(|| PENDING_SIGNAL.store(1, Ordering::SeqCst)) {
            eprintln!("[envseal] warning: could not install interrupt handler: {err}");
        }
    });
}

#[cfg(unix)]
fn take_signals() -> [(libc::c_int, usize); 4] {
    std::array::from_fn(|index| {
        (
            HANDLED_SIGNALS[index],
            PENDING_SIGNALS[index].swap(0, Ordering::SeqCst),
        )
    })
}

#[cfg(not(unix))]
fn take_signal() -> i32 {
    PENDING_SIGNAL.swap(0, Ordering::SeqCst)
}

#[derive(Clone, Copy)]
pub enum WaitMode {
    /// Child shares the terminal's foreground process group.
    Shared,
    /// Child owns a private group; kill leftovers once it exits.
    EphemeralGroup,
    /// Child owns a private group; wait until every member exits.
    ManagedGroup,
}

#[cfg(unix)]
const GRACE_PERIOD: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(unix)]
fn poll_delay(polls: u32) -> std::time::Duration {
    std::time::Duration::from_millis(if polls < 100 { 10 } else { 100 })
}

#[cfg(unix)]
fn signal_group_or_child(pid: libc::pid_t, signal: libc::c_int) {
    if unsafe { libc::kill(-pid, signal) } != 0 {
        unsafe {
            libc::kill(pid, signal);
        }
    }
}

#[cfg(unix)]
fn handle_group_signal(pid: libc::pid_t, signaled_at: &mut Option<std::time::Instant>) {
    let pending = take_signals();
    let total: usize = pending.iter().map(|&(_, count)| count).sum();
    if total > 0 {
        if signaled_at.is_some() || total > 1 {
            signaled_at.get_or_insert_with(std::time::Instant::now);
            signal_group_or_child(pid, libc::SIGKILL);
        } else {
            let signal = pending
                .iter()
                .find(|&&(_, count)| count > 0)
                .map(|&(signal, _)| signal)
                .unwrap_or(libc::SIGTERM);
            *signaled_at = Some(std::time::Instant::now());
            signal_group_or_child(pid, signal);
        }
    }
    if signaled_at.is_some_and(|at| at.elapsed() >= GRACE_PERIOD) {
        signal_group_or_child(pid, libc::SIGKILL);
    }
}

#[cfg(unix)]
fn child_has_exited(pid: libc::pid_t) -> io::Result<bool> {
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if rc == -1 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(unsafe { info.si_pid() } == pid);
    }
}

#[cfg(unix)]
fn reap_child(child: &mut Child) -> io::Result<ExitStatus> {
    use std::os::unix::process::ExitStatusExt;

    let pid = child.id() as libc::pid_t;
    loop {
        let mut status = 0;
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            return Ok(ExitStatus::from_raw(status));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
fn group_has_live_members(pgid: libc::pid_t) -> io::Result<bool> {
    for entry in std::fs::read_dir("/proc")? {
        let Ok(entry) = entry else { continue };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(_) => continue,
        };
        let Some((_, fields)) = stat.rsplit_once(')') else {
            continue;
        };
        let mut fields = fields.split_whitespace();
        let state = fields.next();
        let _ppid = fields.next();
        let group = fields.next().and_then(|field| field.parse::<i32>().ok());
        // Skip the unreaped primary child, whose PID pins the PGID, and zombies
        // that a non-reaping PID 1 may leave behind.
        let zombie = matches!(state, Some("Z") | Some("X") | Some("x"));
        if !zombie && pid != pgid && group == Some(pgid) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(target_os = "macos")]
mod macos {
    use std::io;

    #[link(name = "proc")]
    extern "C" {
        fn proc_listpgrppids(
            pgrpid: libc::pid_t,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    pub(super) fn group_has_live_members(pgid: libc::pid_t) -> io::Result<bool> {
        let mut pids = [0 as libc::pid_t; 1024];
        let count = unsafe {
            proc_listpgrppids(
                pgid,
                pids.as_mut_ptr().cast(),
                std::mem::size_of_val(&pids) as libc::c_int,
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        let count = count as usize;
        if count >= pids.len() {
            return Ok(true);
        }
        Ok(pids[..count].iter().any(|&pid| pid > 0 && pid != pgid))
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn group_has_live_members(pgid: libc::pid_t) -> io::Result<bool> {
    // Other Unix targets lack portable group enumeration and kill(0) counts the
    // unreaped primary child, so treat the group as empty once the primary exits.
    let _ = pgid;
    Ok(false)
}

#[cfg(target_os = "macos")]
use macos::group_has_live_members;

#[cfg(unix)]
fn wait_shared(child: &mut Child) -> io::Result<ExitStatus> {
    let pid = child.id() as libc::pid_t;
    let mut forwarded_at: Option<std::time::Instant> = None;
    let mut polls = 0u32;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        }
        let mut terminate_signal = 0;
        let mut terminate_count = 0usize;
        // In shared mode the terminal already delivers SIGINT/SIGQUIT to the
        // whole foreground group; only SIGTERM/SIGHUP need forwarding.
        for (signal, count) in take_signals() {
            if count > 0 && matches!(signal, libc::SIGTERM | libc::SIGHUP) {
                if terminate_count == 0 {
                    terminate_signal = signal;
                }
                terminate_count += count;
            }
        }
        if terminate_count > 0 {
            if forwarded_at.is_some() || terminate_count > 1 {
                forwarded_at.get_or_insert_with(std::time::Instant::now);
                let _ = child.kill();
            } else {
                forwarded_at = Some(std::time::Instant::now());
                unsafe {
                    libc::kill(pid, terminate_signal);
                }
            }
        }
        if forwarded_at.is_some_and(|at| at.elapsed() >= GRACE_PERIOD) {
            let _ = child.kill();
        }
        std::thread::sleep(poll_delay(polls));
        polls += 1;
    }
}

#[cfg(unix)]
fn wait_private_group(child: &mut Child, wait_for_members: bool) -> io::Result<ExitStatus> {
    let pid = child.id() as libc::pid_t;
    // Tracks the spawned process group only; descendants that call setsid or
    // change their group are not tracked.
    let result = (|| -> io::Result<ExitStatus> {
        let mut signaled_at = None;
        let mut primary_exited = false;
        let mut polls = 0u32;
        loop {
            if !primary_exited {
                primary_exited = child_has_exited(pid)?;
            }
            let done = primary_exited && (!wait_for_members || !group_has_live_members(pid)?);
            if done {
                // The unreaped zombie still pins the PGID, preventing group-ID reuse.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                return reap_child(child);
            }
            handle_group_signal(pid, &mut signaled_at);
            std::thread::sleep(poll_delay(polls));
            polls += 1;
        }
    })();
    if result.is_err() {
        shutdown_after_error(child, pid);
    }
    result
}

#[cfg(unix)]
fn shutdown_after_error(child: &mut Child, pid: libc::pid_t) {
    // Never drop secret temp files while the session may still be alive.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = reap_child(child);
}

#[cfg(not(unix))]
fn wait_shared(child: &mut Child) -> io::Result<ExitStatus> {
    let mut polls = 0u32;
    let mut interrupted_at: Option<std::time::Instant> = None;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        }
        if take_signal() != 0 {
            interrupted_at.get_or_insert_with(std::time::Instant::now);
            let _ = child.kill();
        } else if interrupted_at.is_some_and(|at| at.elapsed() >= std::time::Duration::from_secs(2))
        {
            let _ = child.kill();
        }
        let delay_ms = if polls < 100 { 10 } else { 100 };
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        polls += 1;
    }
}

pub fn wait_for_child(child: &mut Child, mode: WaitMode) -> io::Result<ExitStatus> {
    #[cfg(unix)]
    match mode {
        WaitMode::Shared => wait_shared(child),
        WaitMode::EphemeralGroup => wait_private_group(child, false),
        WaitMode::ManagedGroup => wait_private_group(child, true),
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        wait_shared(child)
    }
}
