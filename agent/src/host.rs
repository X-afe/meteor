// SPDX-License-Identifier: MPL-2.0

use std::fs;
use std::net::UdpSocket;

use crate::proto::c2v1::{Heartbeat, RegisterRequest};

/// Collects static host registration metadata for the orchestrator.
pub fn collect_register_request(agent_id: &str) -> RegisterRequest {
    RegisterRequest {
        agent_id: agent_id.to_string(),
        hostname: detect_hostname(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        ip_addresses: detect_ip_addresses(),
        privilege_level: detect_privilege_level(),
        proto_version: "v1".to_string(),
    }
}

/// Samples current host CPU and memory metrics for periodic heartbeat telemetry.
pub fn collect_heartbeat(active_workers: u32, queue_depth: u32) -> Heartbeat {
    Heartbeat {
        cpu_pct: sample_cpu_pct(),
        memory_mb: sample_memory_mb(),
        active_workers,
        queue_depth,
    }
}

/// Resolves the system hostname, falling back to "unknown-host".
pub fn detect_hostname() -> String {
    if let Ok(name) = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")) {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown-host".to_string()
}

fn detect_ip_addresses() -> Vec<String> {
    let mut ips = Vec::new();
    // Connect a UDP socket (no packets sent) to discover the primary outbound interface IP.
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
        && sock.connect("192.0.2.1:80").is_ok()
        && let Ok(addr) = sock.local_addr()
    {
        let ip = addr.ip().to_string();
        if ip != "0.0.0.0" {
            ips.push(ip);
        }
    }
    if ips.is_empty() {
        ips.push("127.0.0.1".to_string());
    }
    ips
}

#[cfg(windows)]
fn detect_privilege_level() -> String {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return "user".to_string();
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        if ok && elevation.TokenIsElevated != 0 {
            return "admin".to_string();
        }
    }
    "user".to_string()
}

#[cfg(unix)]
fn detect_privilege_level() -> String {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:")
                && rest.split_whitespace().nth(1) == Some("0")
            {
                return "root".to_string();
            }
        }
    }
    "user".to_string()
}

#[cfg(not(any(unix, windows)))]
fn detect_privilege_level() -> String {
    "user".to_string()
}

#[cfg(target_os = "linux")]
fn sample_cpu_pct() -> f64 {
    if let Ok(loadavg) = fs::read_to_string("/proc/loadavg")
        && let Some(first) = loadavg.split_whitespace().next()
        && let Ok(one_min) = first.parse::<f64>()
    {
        return (one_min * 100.0).min(100.0);
    }
    0.0
}

#[cfg(not(target_os = "linux"))]
fn sample_cpu_pct() -> f64 {
    0.0
}

#[cfg(target_os = "linux")]
fn sample_memory_mb() -> u64 {
    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        for line in meminfo.lines() {
            if let Some(val) = line.strip_prefix("MemTotal:") {
                total_kb = parse_kb(val);
            } else if let Some(val) = line.strip_prefix("MemAvailable:") {
                avail_kb = parse_kb(val);
            }
        }
        return total_kb.saturating_sub(avail_kb) / 1024;
    }
    0
}

#[cfg(windows)]
fn sample_memory_mb() -> u64 {
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    unsafe {
        let mut status = MEMORYSTATUSEX {
            dwLength: size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        if GlobalMemoryStatusEx(&mut status).is_ok() {
            let used = status.ullTotalPhys.saturating_sub(status.ullAvailPhys);
            return used / (1024 * 1024);
        }
    }
    0
}

#[cfg(not(any(target_os = "linux", windows)))]
fn sample_memory_mb() -> u64 {
    0
}

#[cfg(target_os = "linux")]
fn parse_kb(raw: &str) -> u64 {
    raw.split_whitespace()
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}
