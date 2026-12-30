#[cfg(unix)]
use std::collections::HashSet;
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

// Returns (is_live, pgrp) from a Linux /proc/<pid>/stat line.
#[cfg(any(target_os = "linux", test))]
fn proc_stat_live_pgrp(stat: &str) -> Option<(bool, i32)> {
    let (_, fields) = stat.rsplit_once(')')?;
    let mut fields = fields.split_whitespace();
    let state = fields.next()?;
    let _ppid = fields.next()?;
    let group = fields.next()?.parse::<i32>().ok()?;
    // Zombies are dead; a non-reaping PID 1 may leave them in the group.
    let live = !matches!(state, "Z" | "X" | "x");
    Some((live, group))
}

#[cfg(target_os = "linux")]
fn group_member_pids(pgid: libc::pid_t) -> io::Result<Vec<libc::pid_t>> {
    let mut members = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let Ok(entry) = entry else { continue };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(_) => continue,
        };
        let Some((live, group)) = proc_stat_live_pgrp(&stat) else {
            continue;
        };
        if live && group == pgid as i32 {
            members.push(pid);
        }
    }
    Ok(members)
}

#[cfg(target_os = "linux")]
fn group_has_live_members(pgid: libc::pid_t) -> io::Result<bool> {
    // The unreaped primary child is excluded because its PID pins the PGID.
    Ok(group_member_pids(pgid)?.into_iter().any(|pid| pid != pgid))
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

    pub(super) fn group_member_pids(pgid: libc::pid_t) -> io::Result<Vec<libc::pid_t>> {
        let mut capacity = 1024usize;
        loop {
            let mut pids = vec![0 as libc::pid_t; capacity];
            let count = unsafe {
                proc_listpgrppids(
                    pgid,
                    pids.as_mut_ptr().cast(),
                    std::mem::size_of_val(pids.as_slice()) as libc::c_int,
                )
            };
            if count < 0 {
                return Err(io::Error::last_os_error());
            }
            // Returns the number of PIDs written (capped at capacity), so a full
            // buffer means the group may be larger and we retry with more space.
            let count = count as usize;
            if count < capacity || capacity >= 65_536 {
                pids.truncate(count.min(capacity));
                pids.retain(|&pid| pid > 0);
                return Ok(pids);
            }
            capacity *= 2;
        }
    }

    pub(super) fn group_has_live_members(pgid: libc::pid_t) -> io::Result<bool> {
        Ok(group_member_pids(pgid)?.into_iter().any(|pid| pid != pgid))
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn group_member_pids(_pgid: libc::pid_t) -> io::Result<Vec<libc::pid_t>> {
    // Other Unix targets lack portable group enumeration and kill(0) counts the
    // unreaped primary child, so treat the group as empty once the primary exits.
    Ok(Vec::new())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn group_has_live_members(pgid: libc::pid_t) -> io::Result<bool> {
    Ok(group_member_pids(pgid)?.into_iter().any(|pid| pid != pgid))
}

#[cfg(target_os = "macos")]
use macos::{group_has_live_members, group_member_pids};

#[cfg(unix)]
pub fn snapshot_process_group() -> Option<HashSet<libc::pid_t>> {
    let pgid = unsafe { libc::getpgrp() };
    group_member_pids(pgid)
        .ok()
        .map(|pids| pids.into_iter().collect())
}

#[cfg(unix)]
fn kill_new_group_members_in(pgid: libc::pid_t, baseline: &HashSet<libc::pid_t>) {
    let self_pid = std::process::id() as libc::pid_t;
    let mut attempted = HashSet::new();
    for _ in 0..32 {
        let Ok(pids) = group_member_pids(pgid) else {
            return;
        };
        let new_pids: Vec<_> = pids
            .into_iter()
            .filter(|&pid| {
                pid > 0 && pid != self_pid && !baseline.contains(&pid) && attempted.insert(pid)
            })
            .collect();
        if new_pids.is_empty() {
            return;
        }
        for pid in new_pids {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

/// Kills processes that joined the current process group after the baseline snapshot.
#[cfg(unix)]
pub fn kill_new_process_group_members(baseline: &HashSet<libc::pid_t>) {
    kill_new_group_members_in(unsafe { libc::getpgrp() }, baseline);
}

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
fn group_is_stably_empty(pgid: libc::pid_t) -> io::Result<bool> {
    std::thread::sleep(std::time::Duration::from_millis(100));
    Ok(!group_has_live_members(pgid)?)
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
            if primary_exited {
                let no_members = !wait_for_members || !group_has_live_members(pid)?;
                // A process can spawn a child and exit while /proc or the macOS
                // group snapshot is being scanned. Confirm an empty group before
                // killing leftovers and releasing the secret temp files.
                if no_members && (!wait_for_members || group_is_stably_empty(pid)?) {
                    // The unreaped zombie still pins the PGID, preventing group-ID reuse.
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                    return reap_child(child);
                }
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

#[cfg(test)]
mod tests {
    #[test]
    fn test_proc_stat_parser_ignores_zombies() {
        let live = "123 (worker ) name) S 1 456 789 0 -1";
        assert_eq!(super::proc_stat_live_pgrp(live), Some((true, 456)));
        for state in ["Z", "X", "x"] {
            let dead = format!("123 (worker) {state} 1 456 789 0 -1");
            assert_eq!(super::proc_stat_live_pgrp(&dead), Some((false, 456)));
        }
        assert_eq!(super::proc_stat_live_pgrp("not a stat line"), None);
        assert_eq!(super::proc_stat_live_pgrp("123 (worker) S"), None);
    }

    #[cfg(unix)]
    #[test]
    fn test_kill_new_group_members_preserves_baseline() {
        use std::collections::HashSet;
        use std::os::unix::process::CommandExt;
        use std::process::Command;
        use std::time::{Duration, Instant};

        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("pids");
        let script = format!(
            "sleep 30 & p1=$!; sleep 30 & p2=$!; printf '%s %s' \"$p1\" \"$p2\" > '{}'; wait \"$p1\"; wait \"$p2\"; exec sleep 30",
            marker.display()
        );
        let mut child = Command::new("sh")
            .args(["-c", &script])
            .process_group(0)
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if std::fs::metadata(&marker).is_ok_and(|meta| meta.len() > 0) {
                break;
            }
            assert!(Instant::now() < deadline, "helper PIDs were not written");
            std::thread::sleep(Duration::from_millis(10));
        }
        let pids: Vec<libc::pid_t> = std::fs::read_to_string(&marker)
            .unwrap()
            .split_whitespace()
            .map(|pid| pid.parse().unwrap())
            .collect();
        assert_eq!(pids.len(), 2);
        let pgid = child.id() as libc::pid_t;
        let baseline: HashSet<libc::pid_t> = HashSet::from([pgid]);

        super::kill_new_group_members_in(pgid, &baseline);

        for pid in &pids {
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut gone = false;
            while Instant::now() < deadline {
                if unsafe { libc::kill(*pid, 0) } != 0 {
                    gone = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if !gone {
                unsafe {
                    libc::kill(*pid, libc::SIGKILL);
                }
            }
            assert!(gone, "new group member {pid} survived cleanup");
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "protected baseline process was killed"
        );
        let _ = child.kill();
        let _ = child.wait();
    }
}
