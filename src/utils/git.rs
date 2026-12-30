use super::{read_string_limited, strip_envseal_env};
use anyhow::{bail, Context, Result};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_REPO_TEXT_FILE_SIZE: u64 = 1024 * 1024; // 1 MB

fn git_command() -> Command {
    let mut cmd = Command::new("git");
    strip_envseal_env(&mut cmd);
    cmd
}

fn read_repo_text(path: &Path, label: &str) -> Result<String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                bail!(
                    "Refusing to read {label} '{}' because it is not a regular file",
                    path.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("Failed to inspect {label} '{}'", path.display()));
        }
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("Failed to open {label} '{}'", path.display()))?;
    if !file.metadata()?.is_file() {
        bail!(
            "Refusing to read {label} '{}' because it is not a regular file",
            path.display()
        );
    }
    read_string_limited(file, MAX_REPO_TEXT_FILE_SIZE, label)
}

fn append_repo_text(path: &Path, content: &str, label: &str) -> Result<()> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("Failed to open {label} '{}'", path.display()))?;
    file.write_all(content.as_bytes())?;
    Ok(())
}

fn set_git_config(repo_root: &Path, key: &str, value: &str) -> Result<()> {
    let output = git_command()
        .current_dir(repo_root)
        .args(["config", "--local", key, value])
        .output()
        .context("Failed to execute 'git config'")?;
    if !output.status.success() {
        anyhow::bail!(
            "'git config {key}' failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn find_repo_root() -> Option<PathBuf> {
    // Ask git for the repository root first.
    if let Ok(output) = git_command()
        .args(["rev-parse", "--show-toplevel"])
        .output()
    {
        if output.status.success() {
            let root_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !root_str.is_empty() {
                return Some(PathBuf::from(root_str));
            }
        }
    }

    // Fall back to walking up to the nearest .git entry.
    let mut current = env::current_dir().ok()?;
    loop {
        let git_path = current.join(".git");
        if git_path.exists() {
            return Some(current);
        }
        if !current.pop() {
            break;
        }
    }

    None
}

pub fn sync_repo_git_conf(init_git: bool) -> Result<()> {
    // Locate the repository, initializing one when requested.
    let repo_root: PathBuf = match find_repo_root() {
        Some(root) => root,
        None => {
            if init_git {
                let cur_dir =
                    std::env::current_dir().context("Failed to get current working directory")?;

                let status = git_command()
                    .current_dir(&cur_dir)
                    .arg("init")
                    .status()
                    .context("Failed to execute 'git init'. Is git installed in PATH?")?;

                if !status.success() {
                    anyhow::bail!("'git init' exited with non-zero status.");
                }

                eprintln!(
                    "[git] initialized a new repository at {}",
                    cur_dir.display()
                );

                cur_dir
            } else {
                anyhow::bail!(
                        "Not a git repository (or any parent directory), Run with '--init' to initialize a new repository, or run inside an existing one!!"
                    );
            }
        }
    };

    // Register the envseal merge driver.
    set_git_config(
        &repo_root,
        "merge.envseal.name",
        "envseal 3-way cryptographic merge driver",
    )?;
    set_git_config(
        &repo_root,
        "merge.envseal.driver",
        "envseal merge --base %O --ours %A --theirs %B",
    )?;

    let attributes_path = repo_root.join(".gitattributes");

    let existing_content = read_repo_text(&attributes_path, ".gitattributes")?;
    let has_envseal_rule = existing_content
        .lines()
        .any(|line| line.trim().starts_with("*.envseal") && line.contains("merge=envseal"));
    if !has_envseal_rule {
        let mut rule = String::new();
        if !existing_content.is_empty() && !existing_content.ends_with('\n') {
            rule.push('\n');
        }

        rule.push_str("*.envseal merge=envseal\n");
        append_repo_text(&attributes_path, &rule, ".gitattributes")?;
        eprintln!("[git] registered merge attributes for '*.envseal'");
    }

    let gitignore_path = repo_root.join(".gitignore");
    let existing_ignore = read_repo_text(&gitignore_path, ".gitignore")?;

    let lock_rule = "*.envseal*.lock";
    if !existing_ignore.lines().any(|line| line.trim() == lock_rule) {
        let mut rule = String::new();
        if !existing_ignore.is_empty() && !existing_ignore.ends_with('\n') {
            rule.push('\n');
        }
        rule.push_str(&format!("{lock_rule}\n"));
        append_repo_text(&gitignore_path, &rule, ".gitignore")?;
        eprintln!("[git] added '{lock_rule}' to .gitignore to keep your workspace clean!!");
    }

    // Install a pre-commit guard against plaintext .env files.
    let hooks_dir = git_command()
        .current_dir(&repo_root)
        .args(["rev-parse", "--git-path", "hooks"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| repo_root.join(s.trim()))
        .unwrap_or_else(|| repo_root.join(".git").join("hooks"));
    let hook_path = hooks_dir.join("pre-commit");

    let existing_hook = if fs::symlink_metadata(&hook_path).is_ok() {
        match read_repo_text(&hook_path, "pre-commit hook") {
            Ok(content) => content,
            Err(_) => {
                eprintln!(
                    "[git] Existing pre-commit hook at '{}' is not a text hook; leaving it untouched. Add the envseal guard manually.",
                    hook_path.display()
                );
                return Ok(());
            }
        }
    } else {
        String::new()
    };

    if !existing_hook.contains("envseal pre-commit hook") {
        fs::create_dir_all(&hooks_dir)?;
        let hook_content = r#"#!/bin/sh
        # envseal pre-commit hook: reject staged plaintext .env files (allow .envseal, .example, .sample, .template, .dist)
        staged_env=$(git -c core.quotePath=false diff --cached --name-only --diff-filter=ACM -z | tr '\0' '\n' | grep -iE '(^|/)\.env(\.[^/]+)?$' | grep -ivE '(\.envseal|\.example|\.sample|\.template|\.dist)$')
        if [ -n "$staged_env" ]; then
            echo "[envseal] COMMIT REJECTED: Staged plaintext .env file(s) detected:" >&2
            echo "$staged_env" | sed 's/^/  - /' >&2
            echo "[envseal] Use 'envseal run' or encrypt secrets into '.envseal' instead." >&2
            exit 1
        fi
        "#;
        let snippet = hook_content
            .strip_prefix("#!/bin/sh\n")
            .unwrap_or(hook_content);

        let first_line = existing_hook.lines().next().unwrap_or("").trim();
        let is_shell_hook = first_line
            .strip_prefix("#!")
            .map(|rest| {
                let interp = rest.split_whitespace().next().unwrap_or("");
                let name = Path::new(interp)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                matches!(name, "sh" | "bash" | "dash" | "zsh" | "ksh")
            })
            .unwrap_or(false);
        let ends_with_exit = existing_hook
            .lines()
            .rev()
            .find(|line| {
                let line = line.trim();
                !line.is_empty() && !line.starts_with('#')
            })
            .is_some_and(|line| line == "exit" || line.starts_with("exit "));

        if existing_hook.trim().is_empty() {
            fs::write(&hook_path, hook_content)?;
        } else if is_shell_hook && !ends_with_exit {
            append_repo_text(&hook_path, &format!("\n{snippet}"), "pre-commit hook")?;
        } else {
            eprintln!(
                "[git] Existing pre-commit hook at '{}' is not a POSIX shell hook or exits early; leaving it untouched. Add this guard manually:\n\n{}",
                hook_path.display(),
                snippet
            );
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).with_context(
                || {
                    format!(
                        "Failed to make pre-commit hook executable at '{}'",
                        hook_path.display()
                    )
                },
            )?;
        }
        eprintln!(
            "[git] installed pre-commit secret shield in '{}'",
            hook_path.display()
        );
    }

    Ok(())
}

pub fn is_git_repo() -> bool {
    find_repo_root().is_some()
}
