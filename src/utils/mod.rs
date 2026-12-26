pub mod crypto;
pub mod envelope;
pub mod git;
pub mod resolve;
pub mod token;
pub mod unlock;
pub mod vault;

use anyhow::{bail, Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;
use std::time::{Duration, Instant};
use tempfile::{NamedTempFile, TempDir};
use zeroize::Zeroizing;

pub const MAX_IDENTITY_FILE_SIZE: u64 = 1024 * 1024; // 1 MB

// Credentials that must never reach a child process, editor, or helper command.
const SENSITIVE_ENV_VARS: [&str; 3] =
    ["ENVSEAL_IDENTITY", "ENVSEAL_IDENTITY_FILE", "ENVSEAL_TOKEN"];

pub fn strip_envseal_env(cmd: &mut Command) {
    for var in SENSITIVE_ENV_VARS {
        cmd.env_remove(var);
    }
}

pub fn open_regular_read(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Keep FIFOs/devices from blocking before the regular-file check.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("Failed to open '{}'", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("Failed to inspect '{}'", path.display()))?;
    if !meta.is_file() {
        bail!("'{}' is not a regular file", path.display());
    }
    Ok(file)
}

pub fn read_file_string_limited(path: &Path, limit: u64, label: &str) -> Result<String> {
    let file = open_regular_read(path)
        .with_context(|| format!("Failed to open {label} '{}'", path.display()))?;
    read_string_limited(file, limit, &format!("{label} '{}'", path.display()))
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static INSTALL_HANDLER_ONCE: Once = Once::new();

/// Trap interrupts so the parent stays alive to wait on/kill the child and drop temp files.
pub fn install_interrupt_handler() {
    INSTALL_HANDLER_ONCE.call_once(|| {
        if let Err(err) = ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::SeqCst)) {
            eprintln!("[envseal] warning: could not install interrupt handler: {err}");
        }
    });
}

#[cfg(unix)]
fn signal_child_group(child: &mut Child, signal: i32) {
    let pid = child.id() as libc::pid_t;
    if unsafe { libc::kill(-pid, signal) } != 0 {
        let _ = child.kill();
    }
}

#[cfg(not(unix))]
fn signal_child_group(child: &mut Child, _signal: i32) {
    let _ = child.kill();
}

pub fn wait_for_child(child: &mut Child) -> std::io::Result<ExitStatus> {
    // Poll quickly for the first second so short-lived commands don't pay backoff latency,
    // then slow down to keep idle CPU usage low for long-running children.
    let mut polls = 0u32;
    let mut interrupted_at: Option<Instant> = None;
    loop {
        if let Some(status) = child.try_wait()? {
            if interrupted_at.is_some() {
                // The direct child can exit while background descendants ignore SIGINT.
                #[cfg(unix)]
                signal_child_group(child, libc::SIGKILL);
                #[cfg(not(unix))]
                signal_child_group(child, 0);
            }
            return Ok(status);
        }
        if INTERRUPTED.swap(false, Ordering::SeqCst) {
            interrupted_at.get_or_insert_with(Instant::now);
            #[cfg(unix)]
            signal_child_group(child, libc::SIGINT);
            #[cfg(not(unix))]
            signal_child_group(child, 0);
        } else if interrupted_at.is_some_and(|at| at.elapsed() >= Duration::from_secs(2)) {
            #[cfg(unix)]
            signal_child_group(child, libc::SIGKILL);
            #[cfg(not(unix))]
            signal_child_group(child, 0);
        }
        let delay_ms = if polls < 100 { 10 } else { 100 };
        std::thread::sleep(Duration::from_millis(delay_ms));
        polls += 1;
    }
}

fn format_size_limit(limit: u64) -> String {
    if limit.is_multiple_of(1024 * 1024) {
        format!("{} MB", limit / (1024 * 1024))
    } else if limit % 1024 == 0 {
        format!("{} KB", limit / 1024)
    } else {
        format!("{limit} bytes")
    }
}

/// Opens a secret output without following symlinks and refuses to truncate the vault itself.
pub fn open_secret_output(
    path: &Path,
    protected_path: Option<&Path>,
    mode: u32,
    kind: &str,
) -> Result<File> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("Refusing to write {kind} to symlink '{}'", path.display());
        }
        if meta.is_dir() {
            bail!("Output path '{}' is a directory", path.display());
        }
    }

    let mut options = OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let file = options
        .open(path)
        .with_context(|| format!("Failed to open {kind} '{}'", path.display()))?;

    if let Some(protected_path) = protected_path {
        if let Ok(protected) = std::fs::metadata(protected_path) {
            let opened = file
                .metadata()
                .with_context(|| format!("Failed to inspect output file '{}'", path.display()))?;
            #[cfg(unix)]
            let aliases = {
                use std::os::unix::fs::MetadataExt;
                opened.dev() == protected.dev() && opened.ino() == protected.ino()
            };
            #[cfg(not(unix))]
            let aliases =
                std::fs::canonicalize(path).ok() == std::fs::canonicalize(protected_path).ok();
            if aliases {
                bail!(
                    "Refusing to overwrite vault file '{}' with {kind}",
                    protected_path.display()
                );
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .with_context(|| {
                format!(
                    "Failed to set permissions on output file '{}'",
                    path.display()
                )
            })?;
    }
    file.set_len(0)
        .with_context(|| format!("Failed to truncate output file '{}'", path.display()))?;
    Ok(file)
}

pub fn read_bytes_limited<R: Read>(reader: R, limit: u64, label: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        bail!(
            "{label} exceeds the maximum supported size of {}",
            format_size_limit(limit)
        );
    }
    Ok(buf)
}

pub fn read_string_limited<R: Read>(reader: R, limit: u64, label: &str) -> Result<String> {
    let bytes = read_bytes_limited(reader, limit, label)?;
    Ok(String::from_utf8(bytes)?)
}

fn shred_file(path: &Path) {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    if let Ok(mut f) = options.open(path) {
        if let Ok(meta) = f.metadata() {
            if meta.is_file() {
                let zeroes = [0u8; 64 * 1024];
                let mut remaining = meta.len();
                while remaining > 0 {
                    let chunk = remaining.min(zeroes.len() as u64) as usize;
                    if f.write_all(&zeroes[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk as u64;
                }
                let _ = f.sync_all();
            }
        }
    }
}

pub struct ShredOnDrop(pub NamedTempFile);

impl Drop for ShredOnDrop {
    fn drop(&mut self) {
        shred_file(self.0.path());
    }
}

/// Private temp directory; shreds every regular file left behind (including editor swap/backup files).
pub struct ShredOnDropDir(pub TempDir);

impl Drop for ShredOnDropDir {
    fn drop(&mut self) {
        if let Ok(entries) = fs::read_dir(self.0.path()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
                    shred_file(&path);
                }
            }
        }
    }
}

// just checking if the key is valid or not
pub fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn format_env_value(value: &str) -> Zeroizing<String> {
    // Only leave values unquoted when every character is inert in POSIX shells.
    let needs_quote = !value.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '_' | '-' | '.' | '/' | ':' | '@' | '+' | ',' | '%' | '=')
    });
    let mut out = Zeroizing::new(String::with_capacity(value.len() + 2));
    if needs_quote {
        out.push('\'');
        for c in value.chars() {
            if c == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(c);
            }
        }
        out.push('\'');
    } else {
        out.push_str(value);
    }
    out
}

fn unquote(v: &str) -> Zeroizing<String> {
    let s = v.trim();
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        let inner = &s[1..s.len() - 1];
        Zeroizing::new(inner.replace("'\\''", "'"))
    } else if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        let inner = &s[1..s.len() - 1];
        let mut out = Zeroizing::new(String::with_capacity(inner.len()));
        let mut chars = inner.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        Zeroizing::new(s.to_string())
    }
}

pub fn parse_env_lines(raw: &str) -> Result<Vec<(String, Zeroizing<String>)>> {
    let mut entries = Vec::new();
    let mut lines = raw.lines().peekable();
    let mut line_no = 0usize;

    while let Some(line) = lines.next() {
        line_no += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line_clean = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((k, v)) = line_clean.split_once('=') else {
            bail!("Malformed line {line_no}: expected KEY=VALUE");
        };
        let key = k.trim();
        if !is_valid_env_key(key) {
            eprintln!("Warning: skipping invalid key '{key}' on line {line_no}.");
            continue;
        }
        let mut val_str = Zeroizing::new(v.trim().to_string());

        let starts_single =
            val_str.starts_with('\'') && (!val_str.ends_with('\'') || val_str.len() == 1);
        let starts_double =
            val_str.starts_with('"') && (!val_str.ends_with('"') || val_str.len() == 1);

        if starts_single || starts_double {
            let quote_char = if starts_single { '\'' } else { '"' };
            let quote_line = line_no;
            let mut closed = false;
            for next_line in lines.by_ref() {
                line_no += 1;
                val_str.push('\n');
                val_str.push_str(next_line);
                if next_line.trim_end().ends_with(quote_char) {
                    closed = true;
                    break;
                }
            }
            if !closed {
                bail!("Malformed line {quote_line}: unclosed quote");
            }
        }

        let val = unquote(&val_str);
        entries.push((key.to_string(), val));
    }
    Ok(entries)
}
