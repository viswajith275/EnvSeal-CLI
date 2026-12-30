mod common;

use age::secrecy::ExposeSecret;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use common::ScenarioHarness;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

const HELPER_TEST_NAME: &str = "scenario_child_helper";

/// Invoked by tests through `envseal run`; returns immediately in a normal test run.
#[test]
fn scenario_child_helper() {
    let Some(output) = std::env::var_os("SCENARIO_HELPER_OUTPUT") else {
        return;
    };
    let output = PathBuf::from(output);

    let env: BTreeMap<String, String> = std::env::vars_os()
        .map(|(key, value)| {
            (
                key.to_string_lossy().into_owned(),
                value.to_string_lossy().into_owned(),
            )
        })
        .collect();

    let mut files = serde_json::Map::new();
    if let Some(names) = std::env::var_os("SCENARIO_FILE_VARS") {
        for name in names.to_string_lossy().split(',') {
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let Some(raw_path) = std::env::var_os(name) else {
                files.insert(name.to_string(), serde_json::json!({ "missing": true }));
                continue;
            };
            let path = PathBuf::from(raw_path);
            let metadata = fs::symlink_metadata(&path).ok();
            let content = fs::read(&path).ok();
            let hardlink_path = std::env::current_dir()
                .expect("helper has current dir")
                .join(format!("hardlink-{name}"));
            let _ = fs::remove_file(&hardlink_path);
            let hardlink_ok = fs::hard_link(&path, &hardlink_path).is_ok();

            let mut file = serde_json::Map::new();
            file.insert(
                "path".into(),
                Value::String(path.to_string_lossy().into_owned()),
            );
            file.insert(
                "is_file".into(),
                Value::Bool(metadata.as_ref().is_some_and(|m| m.is_file())),
            );
            file.insert(
                "is_symlink".into(),
                Value::Bool(
                    metadata
                        .as_ref()
                        .is_some_and(|m| m.file_type().is_symlink()),
                ),
            );
            file.insert(
                "len".into(),
                Value::from(metadata.as_ref().map(|m| m.len()).unwrap_or(0)),
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.insert(
                    "mode".into(),
                    metadata
                        .as_ref()
                        .map(|m| Value::from(m.permissions().mode() & 0o777))
                        .unwrap_or(Value::Null),
                );
            }
            #[cfg(not(unix))]
            file.insert("mode".into(), Value::Null);

            file.insert(
                "content_b64".into(),
                content
                    .map(|bytes| Value::String(STANDARD.encode(bytes)))
                    .unwrap_or(Value::Null),
            );
            file.insert(
                "hardlink_path".into(),
                Value::String(hardlink_path.to_string_lossy().into_owned()),
            );
            file.insert("hardlink_ok".into(), Value::Bool(hardlink_ok));
            files.insert(name.to_string(), Value::Object(file));
        }
    }

    let result = serde_json::json!({ "env": env, "files": files });
    fs::write(output, serde_json::to_vec(&result).unwrap()).expect("write helper result");
}

fn get_raw_with_prefix(h: &ScenarioHarness, prefix_args: &[&str], key: &str) -> Vec<u8> {
    let mut cmd = h.cmd();
    cmd.args(prefix_args);
    cmd.arg("get").arg(key);
    let output = cmd.output().expect("run envseal get");
    assert!(
        output.status.success(),
        "get {key} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let prefix = format!("{key}: ");
    assert!(
        output.stdout.starts_with(prefix.as_bytes()),
        "unexpected get output prefix for {key}"
    );
    let mut value = output.stdout[prefix.len()..].to_vec();
    assert_eq!(
        value.pop(),
        Some(b'\n'),
        "get output missing trailing newline"
    );
    value
}

fn get_raw(h: &ScenarioHarness, key: &str) -> Vec<u8> {
    get_raw_with_prefix(h, &[], key)
}

fn env_get<'a>(env: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a Value> {
    env.iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
}

fn env_string<'a>(env: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    env_get(env, key).and_then(Value::as_str)
}

fn get_file_bytes(h: &ScenarioHarness, key: &str) -> Vec<u8> {
    let output = h
        .cmd()
        .args(["get", key])
        .output()
        .unwrap_or_else(|_| panic!("failed to run get {key}"));
    assert!(
        output.status.success(),
        "get {key} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn run_helper_success(
    h: &ScenarioHarness,
    dir: &Path,
    run_args: &[&str],
    result_path: &Path,
    extra_env: &[(&str, &str)],
) -> Value {
    let _ = fs::remove_file(result_path);
    let exe = std::env::current_exe().expect("locate test binary");
    let mut cmd = h.cmd_in(dir);
    cmd.env("SCENARIO_HELPER_OUTPUT", result_path);
    for (key, value) in extra_env {
        cmd.env(key, value);
    }
    cmd.args(["run"]).args(run_args).arg("--").arg(&exe).args([
        "--exact",
        HELPER_TEST_NAME,
        "--nocapture",
    ]);
    let output = cmd.output().expect("run envseal run helper");
    assert!(
        output.status.success(),
        "envseal run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result = serde_json::from_slice(&fs::read(result_path).expect("helper result missing"))
        .expect("helper result invalid JSON");
    let _ = fs::remove_file(result_path);
    result
}

fn git_ok(h: &ScenarioHarness, args: &[&str]) -> Output {
    let output = h.git_cmd(&h.project).args(args).output().expect("run git");
    assert!(
        output.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn git_output(h: &ScenarioHarness, args: &[&str]) -> Output {
    h.git_cmd(&h.project).args(args).output().expect("run git")
}

fn assert_temp_dir_empty(h: &ScenarioHarness, context: &str) {
    let leftovers: Vec<_> = fs::read_dir(&h.temp_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(
        leftovers.is_empty(),
        "{context} left temp entries behind: {leftovers:?}"
    );
}

#[test]
fn real_world_secret_lifecycle_preserves_edge_case_values_and_failed_writes() {
    let h = ScenarioHarness::new();
    h.init_local();

    let mut values: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    values.insert("EMPTY".into(), Vec::new());
    values.insert("PLAIN".into(), b"plain-value_123".to_vec());
    values.insert(
        "SINGLE_QUOTE".into(),
        "can't stop `id` $HOME".as_bytes().to_vec(),
    );
    values.insert(
        "DOUBLE_AND_META".into(),
        "\"double\" $(touch pwned) ; & | < > ^ % ! = # \\ slash"
            .as_bytes()
            .to_vec(),
    );
    values.insert("UNICODE".into(), "héllo 世界 🔐".as_bytes().to_vec());
    values.insert(
        "MULTILINE".into(),
        b"line one\nline two\nline three".to_vec(),
    );
    values.insert("SPACES".into(), b"  leading and trailing  ".to_vec());
    values.insert("BOUNDARY".into(), vec![b'B'; 64 * 1024]);

    for (key, value) in &values {
        h.cmd()
            .args(["set", key])
            .write_stdin(value.clone())
            .assert()
            .success();
    }
    for (key, value) in &values {
        assert_eq!(&get_raw(&h, key), value, "set/get mismatch for {key}");
    }

    // Windows-style CRLF input imports cleanly without trailing carriage returns.
    let win_dotenv = h.project.join("windows.env");
    fs::write(
        &win_dotenv,
        "WIN_PLAIN=windows value\r\nWIN_QUOTED='quoted value'\r\n",
    )
    .unwrap();
    h.cmd().arg("import").arg(&win_dotenv).assert().success();
    assert_eq!(get_raw(&h, "WIN_PLAIN"), b"windows value");
    assert_eq!(get_raw(&h, "WIN_QUOTED"), b"quoted value");

    // Export all text values, verify permissions, and import into a separate profile.
    let exported = h.project.join("exported.env");
    h.cmd()
        .args(["export", "-o"])
        .arg(&exported)
        .assert()
        .success();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&exported).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let exported_text = fs::read_to_string(&exported).unwrap();
    let parsed_export: BTreeMap<String, String> = envseal::utils::parse_env_lines(&exported_text)
        .unwrap()
        .into_iter()
        .map(|(key, value)| (key, value.to_string()))
        .collect();
    for (key, expected) in &values {
        assert_eq!(
            parsed_export.get(key).map(String::as_bytes),
            Some(expected.as_slice()),
            "export mismatch for {key}"
        );
    }
    assert_eq!(
        parsed_export.get("WIN_PLAIN").map(String::as_str),
        Some("windows value")
    );
    assert_eq!(
        parsed_export.get("WIN_QUOTED").map(String::as_str),
        Some("quoted value")
    );

    h.cmd()
        .args(["--env", "copy", "init", "-l", "-r", &h.recipient])
        .assert()
        .success();
    h.cmd()
        .args(["--env", "copy", "import"])
        .arg(&exported)
        .assert()
        .success();
    for (key, expected) in &values {
        let got = get_raw_with_prefix(&h, &["--env", "copy"], key);
        assert_eq!(&got, expected, "export/import mismatch for {key}");
    }
    assert_eq!(
        get_raw_with_prefix(&h, &["--env", "copy"], "WIN_PLAIN"),
        b"windows value"
    );
    assert_eq!(
        get_raw_with_prefix(&h, &["--env", "copy"], "WIN_QUOTED"),
        b"quoted value"
    );

    // List output must never reveal secret values.
    let list = h.cmd().arg("list").output().unwrap();
    assert!(list.status.success());
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(list_stdout.contains("PLAIN"));
    assert!(!list_stdout.contains("plain-value_123"));
    assert!(!list_stdout.contains("can't stop"));

    let vault_path = h.project.join(".envseal");
    let snapshot = fs::read(&vault_path).unwrap();

    // Boundary and NUL rejection must be atomic.
    h.cmd()
        .args(["set", "TOO_BIG"])
        .write_stdin(vec![b'X'; 64 * 1024 + 1])
        .assert()
        .failure()
        .stderr(predicates::str::contains("64 KB"));
    assert_eq!(fs::read(&vault_path).unwrap(), snapshot);

    h.cmd()
        .args(["set", "HAS_NUL"])
        .write_stdin(b"A\0B".to_vec())
        .assert()
        .failure()
        .stderr(predicates::str::contains("NUL"));
    assert_eq!(fs::read(&vault_path).unwrap(), snapshot);

    let bad_import = h.project.join("bad.env");
    fs::write(&bad_import, "GOOD_ONE=ok\nBROKEN_LINE\n").unwrap();
    h.cmd()
        .arg("import")
        .arg(&bad_import)
        .assert()
        .failure()
        .stderr(predicates::str::contains("Malformed line"));
    assert_eq!(fs::read(&vault_path).unwrap(), snapshot);

    fs::write(&bad_import, "NUL_IMPORT=A\0B\n").unwrap();
    h.cmd()
        .arg("import")
        .arg(&bad_import)
        .assert()
        .failure()
        .stderr(predicates::str::contains("NUL"));
    assert_eq!(fs::read(&vault_path).unwrap(), snapshot);

    // Output path and vault-overwrite protections.
    let text_out = h.project.join("text.out");
    h.cmd()
        .args(["get", "PLAIN", "-o"])
        .arg(&text_out)
        .assert()
        .failure()
        .stderr(predicates::str::contains("only supported for file secrets"));
    assert!(!text_out.exists());

    h.cmd()
        .args(["export", "-o"])
        .arg(&vault_path)
        .assert()
        .failure()
        .stderr(predicates::str::contains("vault file"));
    assert_eq!(fs::read(&vault_path).unwrap(), snapshot);

    let output_dir = h.project.join("out-dir");
    fs::create_dir_all(&output_dir).unwrap();
    h.cmd()
        .args(["export", "-o"])
        .arg(&output_dir)
        .assert()
        .failure()
        .stderr(predicates::str::contains("directory"));

    #[cfg(unix)]
    {
        let victim = h.project.join("victim.txt");
        fs::write(&victim, b"preserve me").unwrap();
        let link = h.project.join("link.env");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        for args in [
            vec!["export", "-o", link.to_str().unwrap()],
            vec!["token", "-o", link.to_str().unwrap(), "PLAIN"],
        ] {
            h.cmd()
                .args(args)
                .assert()
                .failure()
                .stderr(predicates::str::contains("symlink"));
            assert_eq!(fs::read(&victim).unwrap(), b"preserve me");
        }
    }

    // Binary/zstd-magic file secrets round-trip and reject text/file collisions atomically.
    let cert_bytes = [
        0x00, 0x01, 0x28, 0xb5, 0x2f, 0xfd, 0x7f, 0x80, 0xff, b'Z', b'S', b'T', b'D',
    ];
    let cert_path = h.project.join("cert.pem");
    fs::write(&cert_path, cert_bytes).unwrap();
    h.cmd()
        .args(["set", "CERT", "--file"])
        .arg(&cert_path)
        .args(["--env-var", "CERT_PATH"])
        .assert()
        .success();

    let piped = h.cmd().args(["get", "CERT"]).output().unwrap();
    assert!(piped.status.success());
    assert_eq!(piped.stdout, cert_bytes);

    let extracted = h.project.join("extracted.pem");
    h.cmd()
        .args(["get", "CERT", "-o"])
        .arg(&extracted)
        .assert()
        .success();
    assert_eq!(fs::read(&extracted).unwrap(), cert_bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&extracted).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let with_file_snapshot = fs::read(&vault_path).unwrap();
    h.cmd()
        .args(["set", "CERT"])
        .write_stdin("replacement")
        .assert()
        .failure()
        .stderr(predicates::str::contains("file secret"));
    assert_eq!(fs::read(&vault_path).unwrap(), with_file_snapshot);

    h.cmd()
        .args(["set", "CERT_PATH"])
        .write_stdin("collides")
        .assert()
        .failure()
        .stderr(predicates::str::contains("Collision"));
    assert_eq!(fs::read(&vault_path).unwrap(), with_file_snapshot);

    h.cmd()
        .args(["set", "PLAIN", "--file"])
        .arg(&cert_path)
        .assert()
        .failure()
        .stderr(predicates::str::contains("text secret"));
    assert_eq!(fs::read(&vault_path).unwrap(), with_file_snapshot);

    let collision_import = h.project.join("collision.env");
    fs::write(&collision_import, "CERT_PATH=text-collision\n").unwrap();
    h.cmd()
        .arg("import")
        .arg(&collision_import)
        .assert()
        .failure()
        .stderr(predicates::str::contains("Collision"));
    assert_eq!(fs::read(&vault_path).unwrap(), with_file_snapshot);
}

#[test]
fn real_world_run_manages_secret_environment_and_temp_files() {
    let h = ScenarioHarness::new();
    h.init_local();

    let special = "SPECIAL_CANARY 'single' \"double\" $HOME `id` ; & | < > ^ % ! =\r\nline2\tend";
    h.set_text("SPECIAL", special.as_bytes());
    h.set_text("EMPTY", b"");
    h.set_text("UNICODE", "héllo 世界 🔐".as_bytes());

    let result_path = h.project.join("child-result.json");
    h.set_text(
        "SCENARIO_HELPER_OUTPUT",
        result_path.to_string_lossy().as_bytes(),
    );
    h.set_text("SCENARIO_FILE_VARS", b"CERT_PATH,SCRIPT_PATH");

    let cert_bytes = b"certificate CANARY data\0with binary\n\x28\xb5\x2f\xfd";
    let cert_path = h.project.join("cert.pem");
    fs::write(&cert_path, cert_bytes).unwrap();
    h.cmd()
        .args(["set", "CERT", "--file"])
        .arg(&cert_path)
        .args(["--env-var", "CERT_PATH"])
        .assert()
        .success();

    let script_bytes = b"#!/bin/sh\necho run-script-canary\n";
    let script_path = h.project.join("run.sh");
    fs::write(&script_path, script_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    h.cmd()
        .args(["set", "SCRIPT", "--file"])
        .arg(&script_path)
        .args(["--env-var", "SCRIPT_PATH"])
        .assert()
        .success();

    let token_path = h.project.join("run.token");
    h.cmd()
        .args(["token", "-o"])
        .arg(&token_path)
        .assert()
        .success();
    let token = fs::read_to_string(&token_path).unwrap().trim().to_string();

    let check_result = |result_path: &Path, expect_host_var: bool| -> Value {
        let result: Value =
            serde_json::from_slice(&fs::read(result_path).expect("helper result missing"))
                .expect("helper result invalid JSON");
        let env = result["env"].as_object().expect("helper env object");

        assert_eq!(env_string(env, "SPECIAL"), Some(special));
        assert_eq!(env_string(env, "EMPTY"), Some(""));
        assert_eq!(env_string(env, "UNICODE"), Some("héllo 世界 🔐"));
        assert_eq!(
            env_string(env, "SCENARIO_HELPER_OUTPUT"),
            Some(result_path.to_string_lossy().as_ref())
        );

        for sensitive in ["ENVSEAL_IDENTITY", "ENVSEAL_IDENTITY_FILE", "ENVSEAL_TOKEN"] {
            assert!(
                env_get(env, sensitive).is_none(),
                "sensitive env variable {sensitive} leaked to child"
            );
        }
        if expect_host_var {
            assert_eq!(env_string(env, "KEEP_HOST_VAR"), Some("host-value"));
        } else {
            assert!(env_get(env, "KEEP_HOST_VAR").is_none());
        }

        let files = result["files"].as_object().expect("helper files object");
        for (env_name, expected, suffix, mode) in [
            ("CERT_PATH", cert_bytes.as_slice(), ".pem", 0o600u32),
            ("SCRIPT_PATH", script_bytes.as_slice(), ".sh", 0o700u32),
        ] {
            let file = files
                .get(env_name)
                .unwrap_or_else(|| panic!("missing file result for {env_name}"));
            assert_eq!(file["missing"], Value::Null);
            assert_eq!(
                file["is_file"], true,
                "{env_name} temp is not a regular file"
            );
            assert_eq!(file["is_symlink"], false, "{env_name} temp is a symlink");
            assert_eq!(
                file["content_b64"]
                    .as_str()
                    .map(|encoded| STANDARD.decode(encoded))
                    .transpose()
                    .unwrap(),
                Some(expected.to_vec())
            );
            assert_eq!(file["len"].as_u64(), Some(expected.len() as u64));

            let temp_path = PathBuf::from(file["path"].as_str().expect("temp path"));
            assert!(
                !temp_path.exists(),
                "temp secret leaked after run: {}",
                temp_path.display()
            );
            assert_eq!(
                temp_path.parent().unwrap().canonicalize().unwrap(),
                h.temp_dir.canonicalize().unwrap(),
                "temp secret was not created in the isolated temp directory"
            );
            let file_name = temp_path.file_name().unwrap().to_string_lossy();
            assert!(
                file_name.starts_with(".envseal_") && file_name.ends_with(suffix),
                "unexpected temp secret filename: {file_name}"
            );
            #[cfg(unix)]
            assert_eq!(
                file["mode"].as_u64(),
                Some(mode as u64),
                "mode for {env_name}"
            );

            assert_eq!(file["hardlink_ok"], true, "failed to hardlink {env_name}");
            let hardlink = PathBuf::from(file["hardlink_path"].as_str().unwrap());
            let shredded = fs::read(&hardlink).expect("hardlink disappeared");
            assert_eq!(shredded.len(), expected.len());
            assert!(
                shredded.iter().all(|byte| *byte == 0),
                "temp secret was not overwritten before deletion: {env_name}"
            );
            fs::remove_file(&hardlink).unwrap();
        }

        result
    };

    // First run: normal mode with a real token in ENVSEAL_TOKEN.
    let output = {
        let mut cmd = h.cmd();
        cmd.env("KEEP_HOST_VAR", "host-value")
            .env("ENVSEAL_IDENTITY_FILE", "/definitely/not/here")
            .env("ENVSEAL_TOKEN", &token)
            .args([
                "run",
                "--",
                std::env::current_exe().unwrap().to_str().unwrap(),
                "--exact",
                HELPER_TEST_NAME,
                "--nocapture",
            ]);
        cmd.output().unwrap()
    };
    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("SPECIAL_CANARY"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("certificate CANARY"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("SPECIAL_CANARY"));
    check_result(&result_path, true);
    assert!(
        fs::read_dir(&h.temp_dir).unwrap().next().is_none(),
        "run left files in the isolated temp directory"
    );

    // Second run: --clear removes host variables but still injects secrets.
    fs::remove_file(&result_path).unwrap();
    let output = {
        let mut cmd = h.cmd();
        cmd.env("KEEP_HOST_VAR", "host-value")
            .env("ENVSEAL_TOKEN", &token)
            .args([
                "run",
                "--clear",
                "--",
                std::env::current_exe().unwrap().to_str().unwrap(),
                "--exact",
                HELPER_TEST_NAME,
                "--nocapture",
            ]);
        cmd.output().unwrap()
    };
    assert!(
        output.status.success(),
        "run --clear failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    check_result(&result_path, false);
    assert!(
        fs::read_dir(&h.temp_dir).unwrap().next().is_none(),
        "run --clear left files in the isolated temp directory"
    );

    // Spawn failure must still clean up generated temp files.
    let failed = h
        .cmd()
        .args(["run", "--", "envseal-command-that-does-not-exist-xyz"])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("Failed to execute command"));
    assert!(
        fs::read_dir(&h.temp_dir).unwrap().next().is_none(),
        "failed spawn left temp secret files behind"
    );
}

struct FakeEditor {
    content: Vec<u8>,
    append: bool,
    backup_hardlink: Option<PathBuf>,
    env_marker: Option<PathBuf>,
    perms_marker: Option<PathBuf>,
    outside_symlink: Option<PathBuf>,
    exit_code: Option<i32>,
}

impl FakeEditor {
    fn append(content: impl Into<Vec<u8>>) -> Self {
        Self {
            content: content.into(),
            append: true,
            backup_hardlink: None,
            env_marker: None,
            perms_marker: None,
            outside_symlink: None,
            exit_code: None,
        }
    }
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn octal_printf_bytes(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        out.push_str(&format!("\\0{byte:03o}"));
    }
    out
}

#[cfg(windows)]
fn powershell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn write_fake_editor(h: &ScenarioHarness, name: &str, spec: &FakeEditor) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script_path = h.project.join(format!("{name}.sh"));
        let path = |p: &Path| shell_quote(&p.to_string_lossy());
        let mut script =
            String::from("#!/bin/sh\nset -eu\nTARGET=\"$1\"\nDIR=$(dirname \"$TARGET\")\n");
        if let Some(marker) = &spec.env_marker {
            script.push_str(&format!(
                "if [ -n \"${{ENVSEAL_IDENTITY:-}}${{ENVSEAL_IDENTITY_FILE:-}}${{ENVSEAL_TOKEN:-}}\" ]; then printf leaked > {}; else printf clean > {}; fi\n",
                path(marker),
                path(marker)
            ));
        }
        if let Some(marker) = &spec.perms_marker {
            script.push_str(&format!("ls -ld \"$TARGET\" > {}\n", path(marker)));
        }
        if spec.backup_hardlink.is_some() || spec.outside_symlink.is_some() {
            let backup_payload = octal_printf_bytes(b"editor-backup-secret-canary");
            script.push_str(&format!(
                "mkdir -p \"$DIR/nested/swap\"\nprintf '%b' '{backup_payload}' > \"$DIR/nested/swap/file.swp\"\n"
            ));
        }
        if let Some(link) = &spec.backup_hardlink {
            script.push_str(&format!(
                "ln \"$DIR/nested/swap/file.swp\" {}\n",
                path(link)
            ));
        }
        if let Some(target) = &spec.outside_symlink {
            script.push_str(&format!(
                "ln -s {} \"$DIR/nested/swap/link-outside\"\n",
                path(target)
            ));
        }
        let op = if spec.append { ">>" } else { ">" };
        let payload = octal_printf_bytes(&spec.content);
        script.push_str(&format!("printf '%b' '{payload}' {op} \"$TARGET\"\n"));
        if let Some(code) = spec.exit_code {
            script.push_str(&format!("exit {code}\n"));
        }
        fs::write(&script_path, script).unwrap();
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
        script_path.to_string_lossy().into_owned()
    }

    #[cfg(windows)]
    {
        let script_path = h.project.join(format!("{name}.ps1"));
        let mut script = String::from("$ErrorActionPreference = 'Stop'\n$target = $args[0]\n$dir = Split-Path -Parent $target\n");
        if let Some(marker) = &spec.env_marker {
            script.push_str(&format!(
                "if ($env:ENVSEAL_IDENTITY -or $env:ENVSEAL_IDENTITY_FILE -or $env:ENVSEAL_TOKEN) {{ [IO.File]::WriteAllText({}, 'leaked') }} else {{ [IO.File]::WriteAllText({}, 'clean') }}\n",
                powershell_quote(&marker.to_string_lossy()),
                powershell_quote(&marker.to_string_lossy())
            ));
        }
        if let Some(marker) = &spec.perms_marker {
            // Unix permission bits are not meaningful on Windows; record that the hook ran.
            script.push_str(&format!(
                "[IO.File]::WriteAllText({}, 'windows')\n",
                powershell_quote(&marker.to_string_lossy())
            ));
        }
        if spec.backup_hardlink.is_some() || spec.outside_symlink.is_some() {
            script.push_str(
                "$nested = Join-Path $dir 'nested\\swap'\n[IO.Directory]::CreateDirectory($nested) | Out-Null\n$backup = Join-Path $nested 'file.swp'\n[IO.File]::WriteAllBytes($backup, [Convert]::FromBase64String('ZWRpdG9yLWJhY2t1cC1zZWNyZXQtY2FuYXJ5'))\n",
            );
        }
        if let Some(link) = &spec.backup_hardlink {
            script.push_str(&format!(
                "try {{ New-Item -ItemType HardLink -Path {} -Target $backup -Force | Out-Null }} catch {{}}\n",
                powershell_quote(&link.to_string_lossy())
            ));
        }
        if let Some(target) = &spec.outside_symlink {
            script.push_str(&format!(
                "try {{ New-Item -ItemType SymbolicLink -Path (Join-Path $nested 'link-outside') -Target {} -Force | Out-Null }} catch {{}}\n",
                powershell_quote(&target.to_string_lossy())
            ));
        }
        let mode = if spec.append { "Append" } else { "Create" };
        let b64 = STANDARD.encode(&spec.content);
        script.push_str(&format!(
            "$bytes = [Convert]::FromBase64String('{b64}')\n$fs = [IO.File]::Open($target, [IO.FileMode]::{mode}, [IO.FileAccess]::Write)\n$fs.Write($bytes, 0, $bytes.Length)\n$fs.Close()\n"
        ));
        if let Some(code) = spec.exit_code {
            script.push_str(&format!("exit {code}\n"));
        }
        fs::write(&script_path, script).unwrap();
        format!(
            "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\"",
            script_path.display()
        )
    }
}

#[test]
fn real_world_edit_shreds_temp_backups_and_keeps_vault_atomic_on_failure() {
    let h = ScenarioHarness::with_project_name("project with spaces");
    h.init_local();
    h.set_text("KEEP", b"old value");

    let env_marker = h.project.join("editor-env.txt");
    let perms_marker = h.project.join("editor-perms.txt");
    let backup_hardlink = h.project.join("backup-hardlink");
    let outside_canary = h.project.join("outside-canary.txt");
    fs::write(&outside_canary, b"preserve outside").unwrap();

    let editor = write_fake_editor(
        &h,
        "good_editor",
        &FakeEditor {
            backup_hardlink: Some(backup_hardlink.clone()),
            env_marker: Some(env_marker.clone()),
            perms_marker: Some(perms_marker.clone()),
            outside_symlink: Some(outside_canary.clone()),
            ..FakeEditor::append(b"UPDATED='edited value with spaces'\n")
        },
    );

    let output = {
        let mut cmd = h.cmd();
        cmd.env("EDITOR", &editor)
            .env("ENVSEAL_IDENTITY_FILE", "/definitely/not/here")
            .env("ENVSEAL_TOKEN", "editor-token-canary")
            .arg("edit");
        cmd.output().unwrap()
    };
    assert!(
        output.status.success(),
        "edit failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read_to_string(&env_marker).unwrap(), "clean");
    #[cfg(unix)]
    {
        let perms = fs::read_to_string(&perms_marker).unwrap();
        assert!(
            perms.starts_with("-rw-------"),
            "temp edit file must be mode 0600, got: {perms}"
        );
    }
    assert_eq!(fs::read(&outside_canary).unwrap(), b"preserve outside");
    assert_eq!(get_raw(&h, "KEEP"), b"old value");
    assert_eq!(get_raw(&h, "UPDATED"), b"edited value with spaces");
    let backup_len = b"editor-backup-secret-canary".len();
    assert_eq!(
        fs::metadata(&backup_hardlink).unwrap().len(),
        backup_len as u64
    );
    assert!(
        fs::read(&backup_hardlink)
            .unwrap()
            .iter()
            .all(|byte| *byte == 0),
        "editor backup file was not shredded"
    );
    fs::remove_file(&backup_hardlink).unwrap();
    assert_temp_dir_empty(&h, "successful edit");

    let vault_path = h.project.join(".envseal");
    let snapshot = fs::read(&vault_path).unwrap();

    // NUL content in editor output is rejected without changing the vault.
    let bad_editor = write_fake_editor(&h, "nul_editor", &FakeEditor::append(b"BAD_EDIT=A\0B\n"));
    h.cmd()
        .env("EDITOR", bad_editor)
        .arg("edit")
        .assert()
        .failure()
        .stderr(predicates::str::contains("NUL"));
    assert_eq!(fs::read(&vault_path).unwrap(), snapshot);
    assert_temp_dir_empty(&h, "rejected NUL edit");

    // A failing editor leaves the vault untouched and shreds any backups it created.
    let failing_editor = write_fake_editor(
        &h,
        "failing_editor",
        &FakeEditor {
            backup_hardlink: Some(backup_hardlink.clone()),
            exit_code: Some(7),
            ..FakeEditor::append(b"SHOULD_NOT_SAVE='x'\n")
        },
    );
    h.cmd()
        .env("EDITOR", failing_editor)
        .arg("edit")
        .assert()
        .failure()
        .stderr(predicates::str::contains("Editor exited with error status"));
    assert_eq!(fs::read(&vault_path).unwrap(), snapshot);
    assert_eq!(fs::read(&backup_hardlink).unwrap(), vec![0; backup_len]);
    fs::remove_file(&backup_hardlink).unwrap();
    assert_temp_dir_empty(&h, "failing edit");
}

#[test]
fn real_world_ci_token_is_scoped_rotated_and_revoked() {
    let h = ScenarioHarness::new();
    h.init_local();
    h.set_text("DB_URL", b"postgres://user:p@ss@db/app");
    h.set_text("SIGNING_KEY", b"top-secret-signing-key");
    h.cmd()
        .args(["set", "-t", "dev", "DEV_ONLY"])
        .write_stdin("dev-only-value")
        .assert()
        .success();

    let token_path = h.project.join("ci token.tok");
    let token_output = h
        .cmd()
        .args([
            "token",
            "-t",
            "dev",
            "-n",
            "ci-deploy",
            "-d",
            "deploy job",
            "--exp",
            "3600",
            "-o",
        ])
        .arg(&token_path)
        .args(["DB_URL", "DEV_ONLY"])
        .output()
        .unwrap();
    assert!(
        token_output.status.success(),
        "token creation failed: {}",
        String::from_utf8_lossy(&token_output.stderr)
    );
    assert!(
        token_output.stdout.is_empty(),
        "token written with -o must not also be printed to stdout"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&token_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let token_text = fs::read_to_string(&token_path).unwrap();
    let token = token_text.trim().to_string();
    assert!(token.starts_with("envseal_"));
    assert!(!token_output.stdout.starts_with(b"envseal_"));

    let token_get = |token_arg: &str, tag: Option<&str>, key: &str| {
        let mut cmd = h.cmd();
        cmd.env_remove("ENVSEAL_IDENTITY")
            .env_remove("ENVSEAL_IDENTITY_FILE");
        cmd.arg("get");
        if let Some(tag) = tag {
            cmd.args(["-t", tag]);
        }
        cmd.arg(key).arg("--token").arg(token_arg);
        cmd.output().expect("run token get")
    };

    let output = token_get(token_path.to_str().unwrap(), Some("dev"), "DB_URL");
    assert!(
        output.status.success(),
        "token get failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "DB_URL: postgres://user:p@ss@db/app\n"
    );

    // A scoped token cannot be used for another tag.
    let output = token_get(&token_path.to_string_lossy(), None, "DB_URL");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Token scope mismatch"));

    // Token passed through ENVSEAL_TOKEN works without any identity.
    let output = {
        let mut cmd = h.cmd();
        cmd.env_remove("ENVSEAL_IDENTITY")
            .env_remove("ENVSEAL_IDENTITY_FILE")
            .env("ENVSEAL_TOKEN", &token)
            .args(["get", "-t", "dev", "DB_URL"])
            .output()
            .unwrap()
    };
    assert!(
        output.status.success(),
        "ENVSEAL_TOKEN get failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "DB_URL: postgres://user:p@ss@db/app\n"
    );

    // Key restrictions are enforced inside the token key material.
    let restricted_path = h.project.join("restricted tok");
    h.cmd()
        .args(["token", "-t", "dev", "-n", "restricted", "-o"])
        .arg(&restricted_path)
        .arg("DB_URL")
        .assert()
        .success();
    let output = token_get(&restricted_path.to_string_lossy(), Some("dev"), "DB_URL");
    assert!(output.status.success());
    let output = token_get(&restricted_path.to_string_lossy(), Some("dev"), "DEV_ONLY");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("lacks permission"));

    // Expired tokens are rejected.
    let expired_path = h.project.join("expired tok");
    h.cmd()
        .args(["token", "-t", "dev", "--exp", "0", "-o"])
        .arg(&expired_path)
        .args(["DB_URL"])
        .assert()
        .success();
    let output = token_get(&expired_path.to_string_lossy(), Some("dev"), "DB_URL");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Token expired"));

    // Tampering with the signature is rejected.
    let mut tampered = token.clone().into_bytes();
    let tamper_index = tampered.len() - 10;
    tampered[tamper_index] = if tampered[tamper_index] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let tampered = String::from_utf8(tampered).unwrap();
    let output = token_get(&tampered, Some("dev"), "DB_URL");
    assert!(!output.status.success());

    // Rotating the DEK invalidates all previously issued tokens.
    h.cmd().arg("rotate").assert().success();
    let output = token_get(&token_path.to_string_lossy(), Some("dev"), "DB_URL");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("revoked or invalid"),
        "unexpected revoked-token error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(get_raw(&h, "DB_URL"), b"postgres://user:p@ss@db/app");
    assert!(
        !token_get(&restricted_path.to_string_lossy(), Some("dev"), "DB_URL")
            .status
            .success()
    );
}

#[test]
fn real_world_recipient_add_decrypts_and_revocation_locks_out_old_key() {
    let h = ScenarioHarness::new();
    h.init_local();
    h.set_text("TEAM_SECRET", b"teammate-visible");

    let teammate = age::x25519::Identity::generate();
    let teammate_pub = teammate.to_public().to_string();
    let teammate_secret = teammate.to_string().expose_secret().to_string();

    let vault_path = h.project.join(".envseal");
    let snapshot = fs::read(&vault_path).unwrap();
    h.cmd()
        .args(["recipient", "add", "not-a-real-key"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("No valid"));
    assert_eq!(fs::read(&vault_path).unwrap(), snapshot);

    let pub_file = h.project.join("teammate.pub");
    fs::write(&pub_file, format!("{teammate_pub}\n")).unwrap();
    h.cmd()
        .args(["recipient", "add"])
        .arg(&pub_file)
        .assert()
        .success();
    let after_add = fs::read(&vault_path).unwrap();
    h.cmd()
        .args(["recipient", "add"])
        .arg(&pub_file)
        .assert()
        .success()
        .stderr(predicates::str::contains("already present"));
    assert_eq!(fs::read(&vault_path).unwrap(), after_add);

    let recipients = h.cmd().args(["recipient", "list"]).output().unwrap();
    assert!(recipients.status.success());
    let recipients_text = String::from_utf8_lossy(&recipients.stdout);
    assert!(recipients_text.contains(&h.recipient));
    assert!(recipients_text.contains(&teammate_pub));

    // The new recipient can decrypt without the original identity.
    let output = {
        let mut cmd = h.cmd();
        cmd.env_remove("ENVSEAL_IDENTITY")
            .env("ENVSEAL_IDENTITY", &teammate_secret)
            .args(["get", "TEAM_SECRET"])
            .output()
            .unwrap()
    };
    assert!(
        output.status.success(),
        "teammate get failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "TEAM_SECRET: teammate-visible\n"
    );

    // Revoking the original recipient re-encrypts the envelope and locks it out.
    h.cmd()
        .args(["recipient", "remove", &h.recipient])
        .assert()
        .success();
    h.cmd()
        .args(["get", "TEAM_SECRET"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("Access Denied"));
    let output = {
        let mut cmd = h.cmd();
        cmd.env_remove("ENVSEAL_IDENTITY")
            .env("ENVSEAL_IDENTITY", &teammate_secret)
            .args(["get", "TEAM_SECRET"])
            .output()
            .unwrap()
    };
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "TEAM_SECRET: teammate-visible\n"
    );

    // The last recipient cannot be removed.
    let vault_path = h.project.join(".envseal");
    let before_last_remove = fs::read(&vault_path).unwrap();
    let output = {
        let mut cmd = h.cmd();
        cmd.env_remove("ENVSEAL_IDENTITY")
            .env("ENVSEAL_IDENTITY", &teammate_secret)
            .args(["recipient", "remove", &teammate_pub])
            .output()
            .unwrap()
    };
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Cannot remove the last recipient"));
    assert_eq!(fs::read(&vault_path).unwrap(), before_last_remove);
}

#[test]
fn real_world_global_overrides_resolve_from_nested_directories_and_clean_temp_files() {
    let h = ScenarioHarness::new();
    h.init_local();
    h.set_text("SHARED", b"local-base");
    h.set_text("LOCAL_ONLY", b"local-only");
    h.cmd()
        .args(["set", "-t", "dev", "SHARED"])
        .write_stdin("local-dev")
        .assert()
        .success();

    h.init_global();
    h.cmd()
        .args(["-G", "link", "app"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("No group named"));

    h.cmd()
        .args(["-G", "set", "-g", "app", "SHARED"])
        .write_stdin("global-base")
        .assert()
        .success();
    h.cmd()
        .args(["-G", "set", "-g", "app", "-t", "dev", "SHARED"])
        .write_stdin("global-dev")
        .assert()
        .success();
    h.cmd()
        .args(["-G", "set", "-g", "app", "GLOBAL_ONLY"])
        .write_stdin("global-only")
        .assert()
        .success();

    let global_cert_bytes = b"global cert \0 binary \x28\xb5\x2f\xfd";
    let global_cert_file = h.project.join("global cert.pem");
    fs::write(&global_cert_file, global_cert_bytes).unwrap();
    h.cmd()
        .args(["-G", "set", "-g", "app", "GLOBAL_CERT", "--file"])
        .arg(&global_cert_file)
        .args(["--env-var", "GLOBAL_CERT_PATH"])
        .assert()
        .success();
    h.cmd().args(["-G", "link", "app"]).assert().success();

    let nested = h.project.join("nested dir");
    fs::create_dir_all(&nested).unwrap();
    let result_path = h.root.join("override-result.json");

    let result = run_helper_success(&h, &nested, &["--override", "SHARED"], &result_path, &[]);
    let env = result["env"].as_object().unwrap();
    assert_eq!(env_string(env, "SHARED"), Some("global-base"));
    assert_eq!(env_string(env, "LOCAL_ONLY"), Some("local-only"));
    assert!(env_get(env, "GLOBAL_ONLY").is_none());
    assert!(env_get(env, "GLOBAL_CERT_PATH").is_none());
    for sensitive in ["ENVSEAL_IDENTITY", "ENVSEAL_IDENTITY_FILE", "ENVSEAL_TOKEN"] {
        assert!(env_get(env, sensitive).is_none());
    }
    assert_temp_dir_empty(&h, "override run");

    let result = run_helper_success(
        &h,
        &h.project,
        &[
            "--tag",
            "dev",
            "--override",
            "SHARED",
            "--global-tag",
            "dev",
        ],
        &result_path,
        &[],
    );
    let env = result["env"].as_object().unwrap();
    assert_eq!(env_string(env, "SHARED"), Some("global-dev"));
    assert_eq!(env_string(env, "LOCAL_ONLY"), Some("local-only"));

    let result = run_helper_success(
        &h,
        &h.project,
        &["--with-global"],
        &result_path,
        &[("SCENARIO_FILE_VARS", "GLOBAL_CERT_PATH")],
    );
    let env = result["env"].as_object().unwrap();
    assert_eq!(env_string(env, "SHARED"), Some("global-base"));
    assert_eq!(env_string(env, "LOCAL_ONLY"), Some("local-only"));
    assert_eq!(env_string(env, "GLOBAL_ONLY"), Some("global-only"));
    let file = result["files"]["GLOBAL_CERT_PATH"]
        .as_object()
        .expect("missing global override file secret");
    assert_eq!(file["is_file"], true);
    assert_eq!(file["is_symlink"], false);
    assert_eq!(
        file["content_b64"]
            .as_str()
            .map(|encoded| STANDARD.decode(encoded))
            .transpose()
            .unwrap(),
        Some(global_cert_bytes.to_vec())
    );
    let temp_path = PathBuf::from(file["path"].as_str().unwrap());
    assert!(!temp_path.exists(), "global override temp secret leaked");
    assert_eq!(file["hardlink_ok"], true);
    let hardlink = PathBuf::from(file["hardlink_path"].as_str().unwrap());
    let shredded = fs::read(&hardlink).expect("override hardlink disappeared");
    assert_eq!(shredded.len(), global_cert_bytes.len());
    assert!(
        shredded.iter().all(|byte| *byte == 0),
        "global override temp secret was not shredded"
    );
    fs::remove_file(&hardlink).unwrap();
    assert_temp_dir_empty(&h, "with-global run");

    let missing_result = h.root.join("missing-override-result.json");
    let _ = fs::remove_file(&missing_result);
    let exe = std::env::current_exe().unwrap();
    let output = h
        .cmd()
        .env("SCENARIO_HELPER_OUTPUT", &missing_result)
        .args(["run", "--override", "MISSING_KEY", "--"])
        .arg(&exe)
        .args(["--exact", HELPER_TEST_NAME, "--nocapture"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Override key(s) not found"));
    assert!(!missing_result.exists());
    assert_temp_dir_empty(&h, "failed override run");

    let conflict = h
        .cmd()
        .args([
            "-G",
            "run",
            "--with-global",
            "--",
            "envseal-command-that-does-not-exist-xyz",
        ])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
    assert!(String::from_utf8_lossy(&conflict.stderr)
        .contains("Cannot use --override or --with-global"));
}

#[test]
fn real_world_load_evaluates_in_a_real_shell_without_leaking_file_secrets() {
    let h = ScenarioHarness::new();
    h.init_local();

    let identity_path = h.config.join("identity.txt");
    fs::write(
        &identity_path,
        format!("# isolated scenario identity\n{}\n", h.identity_secret),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&identity_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let values: BTreeMap<String, Vec<u8>> = BTreeMap::from([
        ("SINGLE_QUOTE".into(), b"can't stop the shell".to_vec()),
        (
            "DOUBLE_META".into(),
            b"\"double\" $HOME $(touch pwned) `id` ; & | < > ^ % ! = # \\".to_vec(),
        ),
        ("UNICODE".into(), "héllo 世界 🔐".as_bytes().to_vec()),
        ("SPACES".into(), b"  leading and trailing  ".to_vec()),
        (
            "MULTILINE".into(),
            b"line one\nline two\nline three".to_vec(),
        ),
    ]);
    for (key, value) in &values {
        h.set_text(key, value);
    }

    let file_bytes = b"file secret CANARY for load\n\0binary payload";
    let file_path = h.project.join("load-secret.bin");
    fs::write(&file_path, file_bytes).unwrap();
    h.cmd()
        .args(["set", "LOAD_FILE", "--file"])
        .arg(&file_path)
        .args(["--env-var", "LOAD_FILE_PATH"])
        .assert()
        .success();

    let result_path = h.project.join("load-eval-result.json");
    let helper = std::env::current_exe().unwrap();
    let envseal = ScenarioHarness::envseal_bin();

    #[cfg(unix)]
    let output = {
        let script_path = h.project.join("load-eval.sh");
        fs::write(
            &script_path,
            "#!/bin/sh\nset -eu\neval \"$(\"$ENVSEAL_BIN\" load)\"\nexec \"$SCENARIO_HELPER_EXE\" --exact scenario_child_helper --nocapture\n",
        )
        .unwrap();
        h.raw_cmd("/bin/sh", &h.project)
            .env_remove("ENVSEAL_IDENTITY")
            .env_remove("ENVSEAL_IDENTITY_FILE")
            .env_remove("ENVSEAL_TOKEN")
            .env("ENVSEAL_BIN", &envseal)
            .env("SCENARIO_HELPER_EXE", &helper)
            .env("SCENARIO_HELPER_OUTPUT", &result_path)
            .arg(&script_path)
            .output()
            .unwrap()
    };

    #[cfg(windows)]
    let output = {
        let script_path = h.project.join("load-eval.ps1");
        fs::write(
            &script_path,
            r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$env:SHELL = 'powershell'
$out = & $env:ENVSEAL_BIN load
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Invoke-Expression ($out -join "`n")
& $env:SCENARIO_HELPER_EXE --exact scenario_child_helper --nocapture
exit $LASTEXITCODE
"#,
        )
        .unwrap();
        h.raw_cmd("powershell.exe", &h.project)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(&script_path)
            .env_remove("ENVSEAL_IDENTITY")
            .env_remove("ENVSEAL_IDENTITY_FILE")
            .env_remove("ENVSEAL_TOKEN")
            .env("ENVSEAL_BIN", &envseal)
            .env("SCENARIO_HELPER_EXE", &helper)
            .env("SCENARIO_HELPER_OUTPUT", &result_path)
            .output()
            .unwrap()
    };

    assert!(
        output.status.success(),
        "shell load eval failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr_text = String::from_utf8_lossy(&output.stderr);
    assert!(stderr_text.contains("Skipping file secret 'LOAD_FILE'"));
    assert!(!stderr_text.contains("file secret CANARY"));

    let result: Value =
        serde_json::from_slice(&fs::read(&result_path).expect("shell helper result missing"))
            .expect("shell helper result invalid JSON");
    let env = result["env"].as_object().expect("shell helper env object");
    for (key, value) in &values {
        let expected = String::from_utf8(value.clone()).unwrap();
        assert_eq!(
            env_string(env, key),
            Some(expected.as_str()),
            "shell eval mismatch for {key}"
        );
    }
    assert!(env_get(env, "LOAD_FILE").is_none());
    assert!(env_get(env, "LOAD_FILE_PATH").is_none());
    for sensitive in ["ENVSEAL_IDENTITY", "ENVSEAL_IDENTITY_FILE", "ENVSEAL_TOKEN"] {
        assert!(env_get(env, sensitive).is_none());
    }
    assert_temp_dir_empty(&h, "load shell eval");
}

#[test]
fn real_world_git_merge_driver_combines_teammate_changes_and_rejects_plaintext_env() {
    let h = ScenarioHarness::with_project_name("repo with spaces 世界");
    git_ok(&h, &["init"]);
    git_ok(&h, &["config", "user.email", "scenario@example.com"]);
    git_ok(&h, &["config", "user.name", "EnvSeal Scenario"]);
    git_ok(&h, &["config", "core.autocrlf", "false"]);
    git_ok(&h, &["symbolic-ref", "HEAD", "refs/heads/main"]);

    h.init_local();
    h.cmd().arg("git-setup").assert().success();
    h.set_text("SHARED", b"base-value");
    h.set_text("KEEP", b"keep-value");

    let cert_v1 = b"certificate version one\n";
    let cert_v2 = b"certificate version two\0\x28\xb5\x2f\xfd";
    let fixtures = h.root.join("fixtures");
    fs::create_dir_all(&fixtures).unwrap();
    let cert_v1_path = fixtures.join("cert v1.pem");
    let cert_v2_path = fixtures.join("cert v2.pem");
    fs::write(&cert_v1_path, cert_v1).unwrap();
    fs::write(&cert_v2_path, cert_v2).unwrap();
    h.cmd()
        .args(["set", "CERT", "--file"])
        .arg(&cert_v1_path)
        .args(["--env-var", "CERT_PATH"])
        .assert()
        .success();

    git_ok(&h, &["add", ".envseal", ".gitattributes", ".gitignore"]);
    git_ok(&h, &["commit", "-m", "initial encrypted secrets"]);

    git_ok(&h, &["checkout", "-b", "feature"]);
    h.set_text("FEATURE", b"feature-value");
    h.set_text("FEATURE_ONLY", b"feature-only");
    h.cmd()
        .args(["set", "CERT", "--file"])
        .arg(&cert_v2_path)
        .args(["--env-var", "CERT_PATH"])
        .assert()
        .success();
    git_ok(&h, &["add", ".envseal"]);
    git_ok(&h, &["commit", "-m", "feature secrets"]);

    git_ok(&h, &["checkout", "main"]);
    h.set_text("SHARED", b"main-value");
    h.set_text("MAIN_ONLY", b"main-only");
    git_ok(&h, &["add", ".envseal"]);
    git_ok(&h, &["commit", "-m", "main secrets"]);

    git_ok(&h, &["merge", "feature", "-m", "merge feature"]);
    assert_eq!(get_raw(&h, "SHARED"), b"main-value");
    assert_eq!(get_raw(&h, "KEEP"), b"keep-value");
    assert_eq!(get_raw(&h, "FEATURE"), b"feature-value");
    assert_eq!(get_raw(&h, "FEATURE_ONLY"), b"feature-only");
    assert_eq!(get_raw(&h, "MAIN_ONLY"), b"main-only");
    assert_eq!(get_file_bytes(&h, "CERT"), cert_v2);

    // The installed pre-commit hook rejects plaintext .env files in a real repo.
    fs::write(h.project.join(".env"), "PLAINTEXT_SECRET=do-not-commit\n").unwrap();
    git_ok(&h, &["add", ".env"]);
    let commit = git_output(&h, &["commit", "-m", "must be rejected"]);
    assert!(!commit.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&commit.stdout),
        String::from_utf8_lossy(&commit.stderr)
    );
    assert!(
        combined.contains("COMMIT REJECTED"),
        "pre-commit hook output: {combined}"
    );
    git_ok(&h, &["reset", "--", ".env"]);
    fs::remove_file(h.project.join(".env")).unwrap();

    // Conflicting edits on both branches halt the merge without corrupting ours.
    git_ok(&h, &["checkout", "-b", "conflict"]);
    h.set_text("SHARED", b"conflict-value");
    git_ok(&h, &["add", ".envseal"]);
    git_ok(&h, &["commit", "-m", "conflicting change"]);

    git_ok(&h, &["checkout", "main"]);
    h.set_text("SHARED", b"main-final");
    git_ok(&h, &["add", ".envseal"]);
    git_ok(&h, &["commit", "-m", "main change"]);

    let merge = git_output(&h, &["merge", "conflict", "-m", "should conflict"]);
    assert!(!merge.status.success());
    assert_eq!(get_raw(&h, "SHARED"), b"main-final");
    assert_eq!(get_raw(&h, "FEATURE"), b"feature-value");
    let status = git_ok(&h, &["status", "--porcelain"]);
    assert!(String::from_utf8_lossy(&status.stdout).contains("UU .envseal"));

    git_ok(&h, &["merge", "--abort"]);
    let status = git_ok(&h, &["status", "--porcelain"]);
    assert!(
        status.stdout.is_empty(),
        "unexpected worktree status after abort: {}",
        String::from_utf8_lossy(&status.stdout)
    );
    let merge_leftovers: Vec<_> = fs::read_dir(&h.project)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".merge_file"))
        .collect();
    assert!(
        merge_leftovers.is_empty(),
        "merge driver left temporary files behind: {merge_leftovers:?}"
    );
    assert_temp_dir_empty(&h, "real git merge workflow");
}
