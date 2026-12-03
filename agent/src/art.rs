// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::proto::c2v1::ExecutorType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPayload {
    pub command: String,
    pub cleanup_command: Option<String>,
    pub executor: ExecutorType,
    pub test_name: Option<String>,
    pub process_cmd_hash: String,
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
) -> Result<ResolvedPayload, String> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Err("task payload is empty".to_string());
    }

    if let Ok(doc) = serde_yaml::from_str::<ArtDocument>(trimmed)
        && (!doc.atomic_tests.is_empty() || doc.attack_technique.is_some())
    {
        return resolve_art_document(doc, fallback_executor, target_os);
    }

    let executor = if fallback_executor == ExecutorType::Unspecified {
        default_executor_for_os(target_os)
    } else {
        fallback_executor
    };

    Ok(ResolvedPayload {
        process_cmd_hash: compute_cmd_hash(trimmed),
        command: trimmed.to_string(),
        cleanup_command: None,
        executor,
        test_name: None,
    })
}

fn resolve_art_document(
    doc: ArtDocument,
    fallback_executor: ExecutorType,
    target_os: &str,
) -> Result<ResolvedPayload, String> {
    let test = select_atomic_test(&doc.atomic_tests, target_os).ok_or_else(|| {
        format!(
            "no compatible atomic_tests entry for platform '{}' in {}",
            target_os,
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
            fallback_executor
        }
    });

    Ok(ResolvedPayload {
        process_cmd_hash: compute_cmd_hash(&rendered),
        command: rendered,
        cleanup_command: cleanup,
        executor,
        test_name: Some(test.name.clone()),
    })
}

fn select_atomic_test<'a>(
    tests: &'a [ArtAtomicTest],
    target_os: &str,
) -> Option<&'a ArtAtomicTest> {
    let norm_os = normalize_platform(target_os);
    tests
        .iter()
        .find(|t| {
            t.supported_platforms
                .iter()
                .any(|p| normalize_platform(p) == norm_os)
        })
        .or_else(|| tests.iter().find(|t| t.supported_platforms.is_empty()))
        .or_else(|| tests.first())
}

fn normalize_platform(p: &str) -> &str {
    match p.trim().to_ascii_lowercase().as_str() {
        "windows" | "win" => "windows",
        "linux" => "linux",
        "macos" | "darwin" => "macos",
        _ => "other",
    }
}

fn map_art_executor(name: &str) -> Option<ExecutorType> {
    match name.trim().to_ascii_lowercase().as_str() {
        "powershell" | "pwsh" | "command_prompt" => Some(ExecutorType::Powershell),
        "bash" | "sh" | "zsh" => Some(ExecutorType::Bash),
        "python" | "python3" => Some(ExecutorType::Python),
        _ => None,
    }
}

fn default_executor_for_os(target_os: &str) -> ExecutorType {
    if normalize_platform(target_os) == "windows" {
        ExecutorType::Powershell
    } else {
        ExecutorType::Bash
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
        let resolved = resolve_payload("whoami /all", ExecutorType::Powershell, "windows").unwrap();
        assert_eq!(resolved.command, "whoami /all");
        assert_eq!(resolved.executor, ExecutorType::Powershell);
        assert!(resolved.test_name.is_none());
        assert_eq!(resolved.process_cmd_hash, compute_cmd_hash("whoami /all"));
        assert_eq!(resolved.process_cmd_hash.len(), 64);
    }

    #[test]
    fn parses_art_yaml_interpolates_args_and_selects_platform() {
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
"#;

        let linux = resolve_payload(art_yaml, ExecutorType::Unspecified, "linux").unwrap();
        assert_eq!(linux.test_name.as_deref(), Some("Enumerate Linux Users"));
        assert_eq!(linux.executor, ExecutorType::Bash);
        assert_eq!(linux.command, "cut -d: -f1 /etc/passwd");
        assert_eq!(
            linux.cleanup_command.as_deref(),
            Some("echo cleaned /etc/passwd")
        );
        assert_eq!(
            linux.process_cmd_hash,
            compute_cmd_hash("cut -d: -f1 /etc/passwd")
        );

        let windows = resolve_payload(art_yaml, ExecutorType::Unspecified, "windows").unwrap();
        assert_eq!(
            windows.test_name.as_deref(),
            Some("Enumerate Windows Users")
        );
        assert_eq!(windows.executor, ExecutorType::Powershell);
        assert_eq!(
            windows.command,
            "Get-LocalUser | Out-File C:\\Temp\\users.txt"
        );
    }

    #[test]
    fn empty_payload_returns_error() {
        let err = resolve_payload("   \n ", ExecutorType::Bash, "linux").unwrap_err();
        assert!(err.contains("empty"));
    }
}
