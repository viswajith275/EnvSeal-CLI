pub mod crypto;
pub mod envelope;
pub mod git;
pub mod resolve;
pub mod session;
pub mod token;
pub mod unlock;
pub mod vault;

use anyhow::{bail, Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;
use tempfile::{TempDir, TempPath};
use zeroize::Zeroizing;

pub const MAX_IDENTITY_FILE_SIZE: u64 = 1024 * 1024; // 1 MB

/// Resolves the OS config directory, with a test-only override so tests stay isolated on Windows.
pub fn config_dir() -> Result<std::path::PathBuf> {
    #[cfg(debug_assertions)]
    if let Ok(override_dir) = std::env::var("ENVSEAL_TEST_CONFIG_DIR") {
        if !override_dir.is_empty() {
            return Ok(std::path::PathBuf::from(override_dir));
        }
    }
    directories::ProjectDirs::from("dev", "envseal", "envseal")
        .map(|dirs| dirs.config_dir().to_path_buf())
        .ok_or_else(|| anyhow::anyhow!("Could not determine OS config directory"))
}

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

pub use session::{
    install_interrupt_handler, log_session_ended, log_session_started, log_temp_secrets_removed,
    stdio_is_terminal, wait_for_child, WaitMode,
};

fn format_size_limit(limit: u64) -> String {
    if limit.is_multiple_of(1024 * 1024) {
        format!("{} MB", limit / (1024 * 1024))
    } else if limit.is_multiple_of(1024) {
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
        #[cfg(unix)]
        if let Ok(protected) = std::fs::metadata(protected_path) {
            use std::os::unix::fs::MetadataExt;
            let opened = file
                .metadata()
                .with_context(|| format!("Failed to inspect output file '{}'", path.display()))?;
            if opened.dev() == protected.dev() && opened.ino() == protected.ino() {
                bail!(
                    "Refusing to overwrite vault file '{}' with {kind}",
                    protected_path.display()
                );
            }
        }
        #[cfg(not(unix))]
        if let (Ok(opened), Ok(protected)) = (
            std::fs::canonicalize(path),
            std::fs::canonicalize(protected_path),
        ) {
            if opened == protected {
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

fn warn_shred_failure() {
    eprintln!("[envseal] warning: failed to overwrite a temporary secret file");
}

fn shred_file(path: &Path) {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file()) {
        return;
    }
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            warn_shred_failure();
            return;
        }
    };
    let Ok(meta) = file.metadata() else {
        warn_shred_failure();
        return;
    };
    if !meta.is_file() {
        return;
    }
    let zeroes = [0u8; 64 * 1024];
    let mut remaining = meta.len();
    while remaining > 0 {
        let chunk = remaining.min(zeroes.len() as u64) as usize;
        if file.write_all(&zeroes[..chunk]).is_err() {
            warn_shred_failure();
            return;
        }
        remaining -= chunk as u64;
    }
    let _ = file.sync_all();
}

fn shred_path(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                shred_path(&entry.path());
            }
        }
    } else if meta.file_type().is_file() {
        shred_file(path);
    }
}

pub struct ShredOnDrop(pub TempPath);

impl Drop for ShredOnDrop {
    fn drop(&mut self) {
        shred_file(self.0.as_ref());
    }
}

/// Private temp directory; shreds every regular file left behind (including editor swap/backup files).
pub struct ShredOnDropDir(pub TempDir);

impl Drop for ShredOnDropDir {
    fn drop(&mut self) {
        shred_path(self.0.path());
    }
}

/// Returns true if the key is a valid environment variable name.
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
