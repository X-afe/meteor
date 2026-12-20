// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::proto::c2v1::ExecutorType;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunExecutor {
    Powershell,
    CmdPrompt,
    Bash,
    Python,
}

impl From<ExecutorType> for RunExecutor {
    fn from(value: ExecutorType) -> Self {
        match value {
            ExecutorType::Powershell => Self::Powershell,
            ExecutorType::CommandPrompt => Self::CmdPrompt,
            ExecutorType::Bash | ExecutorType::Unspecified => Self::Bash,
            ExecutorType::Python => Self::Python,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ArtDependency {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub prereq_command: Option<String>,
    #[serde(default)]
    pub get_prereq_command: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPayload {
    pub command: String,
    pub cleanup_command: Option<String>,
    pub executor: RunExecutor,
    pub test_name: Option<String>,
    pub process_cmd_hash: String,
    pub elevation_required: bool,
    pub dependencies: Vec<ArtDependency>,
    pub dependency_executor: Option<RunExecutor>,
}

#[derive(Debug, Deserialize)]
struct ArtDocument {
    #[serde(default)]
    attack_technique: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    atomic_tests: Vec<ArtAtomicTest>,
}

#[derive(Debug, Deserialize)]
struct ArtAtomicTest {
    name: String,
    #[serde(default)]
    supported_platforms: Vec<String>,
    #[serde(default)]
    input_arguments: HashMap<String, ArtInputArg>,
    #[serde(default)]
    elevation_required: bool,
    #[serde(default)]
    dependency_executor_name: Option<String>,
    #[serde(default)]
    dependencies: Vec<ArtDependency>,
    #[serde(default)]
    executor: Option<ArtExecutor>,
}

#[derive(Debug, Deserialize)]
struct ArtInputArg {
    #[serde(default)]
    default: Option<serde_yaml::Value>,
}

#[derive(Debug, Deserialize)]
struct ArtExecutor {
    name: String,
    #[serde(default)]
    elevation_required: bool,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    cleanup_command: Option<String>,
}

/// Resolves an `ExecuteTask.payload` string, supporting both Atomic Red Team YAML
/// documents (`atomic_tests`) and raw command strings, and computes the canonical
/// SHA-256 hash (`process_cmd_hash`) of the rendered command.
pub fn resolve_payload(
    payload: &str,
    fallback_executor: ExecutorType,
    target_os: &str,
    art_test: Option<&str>,
) -> Result<ResolvedPayload, String> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Err("task payload is empty".to_string());
    }

    match serde_yaml::from_str::<ArtDocument>(trimmed) {
        Ok(doc) if !doc.atomic_tests.is_empty() || doc.attack_technique.is_some() => {
            return resolve_art_document(doc, fallback_executor, target_os, art_test);
        }
        Ok(_) if looks_like_art_yaml(trimmed) => {
            return Err("malformed ART YAML document: missing atomic_tests entries".to_string());
        }
        Err(err) if looks_like_art_yaml(trimmed) => {
            return Err(format!("invalid ART YAML payload: {err}"));
        }
        _ => {}
    }

    let executor = if fallback_executor == ExecutorType::Unspecified {
        default_executor_for_os(target_os)
    } else {
        RunExecutor::from(fallback_executor)
    };

    Ok(ResolvedPayload {
        process_cmd_hash: compute_cmd_hash(trimmed),
        command: trimmed.to_string(),
        cleanup_command: None,
        executor,
        test_name: None,
        elevation_required: false,
        dependencies: Vec::new(),
        dependency_executor: None,
    })
}

fn looks_like_art_yaml(trimmed: &str) -> bool {
    trimmed.lines().any(|line| {
        let l = line.trim_start();
        l.starts_with("atomic_tests:") || l.starts_with("attack_technique:")
    })
}

fn resolve_art_document(
    doc: ArtDocument,
    fallback_executor: ExecutorType,
    target_os: &str,
    art_test: Option<&str>,
) -> Result<ResolvedPayload, String> {
    let test = select_atomic_test(&doc.atomic_tests, target_os, art_test).ok_or_else(|| {
        format!(
            "no compatible atomic_tests entry for platform '{}'{} in {}",
            target_os,
            art_test
                .map(|t| format!(" (art_test='{t}')"))
                .unwrap_or_default(),
            doc.display_name
                .as_deref()
                .or(doc.attack_technique.as_deref())
                .unwrap_or("ART YAML")
        )
    })?;

    let art_exec = test
        .executor
        .as_ref()
        .ok_or_else(|| format!("atomic test '{}' has no executor", test.name))?;

    let raw_cmd = art_exec
        .command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("atomic test '{}' has empty executor.command", test.name))?;

    let mut vars = HashMap::with_capacity(test.input_arguments.len());
    for (k, arg) in &test.input_arguments {
        if let Some(val) = &arg.default {
            vars.insert(k.clone(), yaml_value_to_string(val));
        }
    }

    let rendered = interpolate_variables(raw_cmd, &vars);
    let cleanup = art_exec
        .cleanup_command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|c| interpolate_variables(c, &vars));

    let executor = map_art_executor(&art_exec.name).unwrap_or_else(|| {
        if fallback_executor == ExecutorType::Unspecified {
            default_executor_for_os(target_os)
        } else {
            RunExecutor::from(fallback_executor)
        }
    });

    let dependencies = test
        .dependencies
        .iter()
        .map(|dep| ArtDependency {
            description: dep.description.trim().to_string(),
            prereq_command: dep
                .prereq_command
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| interpolate_variables(s, &vars)),
            get_prereq_command: dep
                .get_prereq_command
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| interpolate_variables(s, &vars)),
        })
        .collect();

    let dependency_executor = test
        .dependency_executor_name
        .as_deref()
        .and_then(map_art_executor);

    Ok(ResolvedPayload {
        process_cmd_hash: compute_cmd_hash(&rendered),
        command: rendered,
        cleanup_command: cleanup,
        executor,
        test_name: Some(test.name.clone()),
        elevation_required: test.elevation_required || art_exec.elevation_required,
        dependencies,
        dependency_executor,
    })
}

fn select_atomic_test<'a>(
    tests: &'a [ArtAtomicTest],
    target_os: &str,
    art_test: Option<&str>,
) -> Option<&'a ArtAtomicTest> {
    let norm_os = normalize_platform(target_os);
    let platform_matches = |t: &&ArtAtomicTest| {
        t.supported_platforms.is_empty()
            || t.supported_platforms
                .iter()
                .any(|p| normalize_platform(p) == norm_os)
    };

    if let Some(selector) = art_test.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(idx) = selector.parse::<usize>()
            && idx >= 1
            && let Some(t) = tests.get(idx - 1)
            && platform_matches(&t)
        {
            return Some(t);
        }
        return tests
            .iter()
            .filter(platform_matches)
            .find(|t| t.name.eq_ignore_ascii_case(selector));
    }

    tests
        .iter()
        .find(|t| {
            t.supported_platforms
                .iter()
                .any(|p| normalize_platform(p) == norm_os)
        })
        .or_else(|| tests.iter().find(|t| t.supported_platforms.is_empty()))
}

fn normalize_platform(p: &str) -> &str {
    match p.trim().to_ascii_lowercase().as_str() {
        "windows" | "win" => "windows",
        "linux" => "linux",
        "macos" | "darwin" => "macos",
        _ => "other",
    }
}

fn map_art_executor(name: &str) -> Option<RunExecutor> {
    match name.trim().to_ascii_lowercase().as_str() {
        "powershell" | "pwsh" => Some(RunExecutor::Powershell),
        "command_prompt" | "cmd" => Some(RunExecutor::CmdPrompt),
        "bash" | "sh" | "zsh" => Some(RunExecutor::Bash),
        "python" | "python3" => Some(RunExecutor::Python),
        _ => None,
    }
}

fn default_executor_for_os(target_os: &str) -> RunExecutor {
    if normalize_platform(target_os) == "windows" {
        RunExecutor::Powershell
    } else {
        RunExecutor::Bash
    }
}

fn yaml_value_to_string(v: &serde_yaml::Value) -> String {
    match v {
        serde_yaml::Value::Null => String::new(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::String(s) => s.clone(),
        other => serde_yaml::to_string(other)
            .unwrap_or_default()
            .trim()
            .to_string(),
    }
}

fn interpolate_variables(template: &str, vars: &HashMap<String, String>) -> String {
    let mut out = template.to_string();
    for (key, value) in vars {
        let placeholder = format!("#{{{key}}}");
        out = out.replace(&placeholder, value);
    }
    out
}

/// Computes canonical lowercase hex SHA-256 of the rendered command string.
pub fn compute_cmd_hash(command: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(command.trim().as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_command_fallback_computes_deterministic_hash() {
        let resolved =
            resolve_payload("whoami /all", ExecutorType::Powershell, "windows", None).unwrap();
        assert_eq!(resolved.command, "whoami /all");
        assert_eq!(resolved.executor, RunExecutor::Powershell);
        assert!(resolved.test_name.is_none());
        assert_eq!(resolved.process_cmd_hash, compute_cmd_hash("whoami /all"));
        assert_eq!(resolved.process_cmd_hash.len(), 64);

        let cmd =
            resolve_payload("whoami /all", ExecutorType::CommandPrompt, "windows", None).unwrap();
        assert_eq!(cmd.executor, RunExecutor::CmdPrompt);
    }

    #[test]
    fn parses_art_yaml_interpolates_args_and_selects_platform_and_art_test() {
        let art_yaml = r#"
attack_technique: T1087.001
display_name: Local Account Discovery
atomic_tests:
  - name: Enumerate Windows Users
    supported_platforms:
      - windows
    input_arguments:
      output_file:
        default: C:\Temp\users.txt
    executor:
      name: powershell
      command: "Get-LocalUser | Out-File #{output_file}"
  - name: Enumerate Linux Users
    supported_platforms:
      - linux
    input_arguments:
      passwd_path:
        default: /etc/passwd
    executor:
      name: bash
      command: "cut -d: -f1 #{passwd_path}"
      cleanup_command: "echo cleaned #{passwd_path}"
  - name: Enumerate Linux Groups
    supported_platforms:
      - linux
    executor:
      name: bash
      command: "cat /etc/group"
"#;

        let linux = resolve_payload(art_yaml, ExecutorType::Unspecified, "linux", None).unwrap();
        assert_eq!(linux.test_name.as_deref(), Some("Enumerate Linux Users"));
        assert_eq!(linux.executor, RunExecutor::Bash);
        assert_eq!(linux.command, "cut -d: -f1 /etc/passwd");
        assert_eq!(
            linux.cleanup_command.as_deref(),
            Some("echo cleaned /etc/passwd")
        );
        assert_eq!(
            linux.process_cmd_hash,
            compute_cmd_hash("cut -d: -f1 /etc/passwd")
        );

        let named = resolve_payload(
            art_yaml,
            ExecutorType::Unspecified,
            "linux",
            Some("Enumerate Linux Groups"),
        )
        .unwrap();
        assert_eq!(named.command, "cat /etc/group");

        let by_idx =
            resolve_payload(art_yaml, ExecutorType::Unspecified, "linux", Some("3")).unwrap();
        assert_eq!(by_idx.test_name.as_deref(), Some("Enumerate Linux Groups"));

        let windows =
            resolve_payload(art_yaml, ExecutorType::Unspecified, "windows", None).unwrap();
        assert_eq!(
            windows.test_name.as_deref(),
            Some("Enumerate Windows Users")
        );
        assert_eq!(windows.executor, RunExecutor::Powershell);
        assert_eq!(
            windows.command,
            "Get-LocalUser | Out-File C:\\Temp\\users.txt"
        );
    }

    #[test]
    fn rejects_incompatible_os_and_maps_command_prompt_to_cmd() {
        let win_only = r#"
attack_technique: T1033
atomic_tests:
  - name: Win CMD Discovery
    supported_platforms:
      - windows
    executor:
      name: command_prompt
      command: "whoami /all"
"#;
        let err = resolve_payload(win_only, ExecutorType::Unspecified, "linux", None).unwrap_err();
        assert!(err.contains("no compatible atomic_tests"));

        let win = resolve_payload(win_only, ExecutorType::Unspecified, "windows", None).unwrap();
        assert_eq!(win.executor, RunExecutor::CmdPrompt);
    }

    #[test]
    fn empty_payload_returns_error() {
        let err = resolve_payload("   \n ", ExecutorType::Bash, "linux", None).unwrap_err();
        assert!(err.contains("empty"));
    }

    #[test]
    fn rejects_malformed_art_yaml_instead_of_shell_fallback() {
        let bad_yaml = "attack_technique: T1087.001\natomic_tests:\n  - name: [unclosed\n";
        let err = resolve_payload(bad_yaml, ExecutorType::Bash, "linux", None).unwrap_err();
        assert!(err.contains("invalid ART YAML payload"), "got: {err}");
    }

    #[test]
    fn parses_elevation_required_dependencies_input_args_and_art_test_selector() {
        let art_yaml = r##"
attack_technique: T1003.008
display_name: OS Credential Dumping
atomic_tests:
  - name: Unprivileged Check
    supported_platforms:
      - linux
    executor:
      name: bash
      command: "id"
  - name: Shadow Read With Dependencies
    supported_platforms:
      - linux
    input_arguments:
      target_file:
        default: /etc/shadow
      tool_name:
        default: cat
    dependency_executor_name: bash
    dependencies:
      - description: "Ensure reader tool exists"
        prereq_command: "command -v #{tool_name}"
        get_prereq_command: "echo install #{tool_name}"
    executor:
      name: bash
      elevation_required: true
      command: "#{tool_name} #{target_file}"
      cleanup_command: "echo done #{target_file}"
  - name: Top Level Elevation Flag
    supported_platforms:
      - linux
    elevation_required: true
    executor:
      name: bash
      command: "whoami"
"##;

        let first =
            resolve_payload(art_yaml, ExecutorType::Unspecified, "linux", Some("1")).unwrap();
        assert_eq!(first.test_name.as_deref(), Some("Unprivileged Check"));
        assert!(!first.elevation_required);
        assert!(first.dependencies.is_empty());
        assert!(first.dependency_executor.is_none());

        let second = resolve_payload(
            art_yaml,
            ExecutorType::Unspecified,
            "linux",
            Some("shadow read with dependencies"),
        )
        .unwrap();
        assert_eq!(
            second.test_name.as_deref(),
            Some("Shadow Read With Dependencies")
        );
        assert!(second.elevation_required);
        assert_eq!(second.command, "cat /etc/shadow");
        assert_eq!(
            second.cleanup_command.as_deref(),
            Some("echo done /etc/shadow")
        );
        assert_eq!(second.dependency_executor, Some(RunExecutor::Bash));
        assert_eq!(second.dependencies.len(), 1);
        assert_eq!(
            second.dependencies[0].description,
            "Ensure reader tool exists"
        );
        assert_eq!(
            second.dependencies[0].prereq_command.as_deref(),
            Some("command -v cat")
        );
        assert_eq!(
            second.dependencies[0].get_prereq_command.as_deref(),
            Some("echo install cat")
        );

        let third =
            resolve_payload(art_yaml, ExecutorType::Unspecified, "linux", Some("3")).unwrap();
        assert_eq!(third.test_name.as_deref(), Some("Top Level Elevation Flag"));
        assert!(third.elevation_required);

        let missing = resolve_payload(
            art_yaml,
            ExecutorType::Unspecified,
            "linux",
            Some("Does Not Exist"),
        )
        .unwrap_err();
        assert!(missing.contains("art_test='Does Not Exist'"));
    }
}
