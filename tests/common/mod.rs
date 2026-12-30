#![allow(dead_code)]

use age::secrecy::ExposeSecret;
use assert_cmd::Command;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use tempfile::TempDir;

/// Isolated project/config/temp layout shared by the real-world scenario tests.
pub struct ScenarioHarness {
    _temp: TempDir,
    pub root: PathBuf,
    pub project: PathBuf,
    pub config: PathBuf,
    pub home: PathBuf,
    pub temp_dir: PathBuf,
    pub identity_secret: String,
    pub recipient: String,
}

impl ScenarioHarness {
    pub fn new() -> Self {
        Self::with_project_name("project")
    }

    pub fn with_project_name(name: &str) -> Self {
        let temp = tempfile::tempdir().expect("Failed to create scenario tempdir");
        let root = temp.path().to_path_buf();
        let project = root.join(name);
        let config = root.join("config");
        let home = root.join("home");
        let temp_dir = root.join("tmp");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(&config).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&temp_dir).unwrap();

        let id = age::x25519::Identity::generate();
        let recipient = id.to_public().to_string();
        let identity_secret = id.to_string().expose_secret().to_string();

        Self {
            _temp: temp,
            root,
            project,
            config,
            home,
            temp_dir,
            identity_secret,
            recipient,
        }
    }

    pub fn envseal_bin() -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_envseal"))
    }

    /// Builds a command with an isolated HOME, config, temp directory, trust store and identity.
    pub fn raw_cmd(&self, program: impl AsRef<OsStr>, dir: &Path) -> StdCommand {
        let mut cmd = StdCommand::new(program);
        cmd.current_dir(dir);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }

        for key in [
            "ENVSEAL_TEST_PATH",
            "ENVSEAL_TEST_TRUST_STORE",
            "ENVSEAL_TEST_CONFIG_DIR",
            "ENVSEAL_TEST_HOME",
            "ENVSEAL_IDENTITY",
            "ENVSEAL_IDENTITY_FILE",
            "ENVSEAL_TOKEN",
            "ENVSEAL_SESSION_LOG",
            "SCENARIO_HELPER_OUTPUT",
            "SCENARIO_FILE_VARS",
            "EDITOR",
            "VISUAL",
            "SHELL",
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_COMMON_DIR",
            "GIT_CONFIG",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
        ] {
            cmd.env_remove(key);
        }

        cmd.env("ENVSEAL_IDENTITY", &self.identity_secret);
        cmd.env(
            "ENVSEAL_TEST_TRUST_STORE",
            self.config.join("trusted_vaults.toml"),
        );
        cmd.env("ENVSEAL_TEST_CONFIG_DIR", &self.config);
        cmd.env("ENVSEAL_TEST_HOME", &self.home);
        cmd.env("XDG_CONFIG_HOME", &self.config);
        cmd.env("HOME", &self.home);
        cmd.env("USERPROFILE", &self.home);
        cmd.env("APPDATA", &self.home);
        cmd.env("LOCALAPPDATA", &self.home);
        cmd.env("TMPDIR", &self.temp_dir);
        cmd.env("TMP", &self.temp_dir);
        cmd.env("TEMP", &self.temp_dir);
        cmd.env("GIT_CONFIG_NOSYSTEM", "1");
        cmd.env("GIT_CONFIG_GLOBAL", self.config.join("gitconfig"));
        cmd.env("GIT_TERMINAL_PROMPT", "0");

        let bin_dir = Self::envseal_bin()
            .parent()
            .expect("envseal binary has no parent")
            .to_path_buf();
        let mut paths = vec![bin_dir];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        ));
        let path = std::env::join_paths(paths).expect("Failed to join PATH entries");
        cmd.env("PATH", path);
        cmd
    }

    pub fn cmd_in(&self, dir: &Path) -> Command {
        Command::from_std(self.raw_cmd(Self::envseal_bin(), dir))
    }

    pub fn cmd(&self) -> Command {
        self.cmd_in(&self.project)
    }

    pub fn git_cmd(&self, dir: &Path) -> StdCommand {
        self.raw_cmd("git", dir)
    }

    pub fn init_local(&self) {
        self.cmd()
            .args(["init", "-l", "-r", &self.recipient])
            .assert()
            .success();
    }

    pub fn init_global(&self) {
        self.cmd()
            .args(["init", "-G", "-r", &self.recipient])
            .assert()
            .success();
    }

    pub fn set_text(&self, key: &str, value: impl AsRef<[u8]>) {
        self.cmd()
            .arg("set")
            .arg(key)
            .write_stdin(value.as_ref().to_vec())
            .assert()
            .success();
    }
}
