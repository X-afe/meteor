// SPDX-License-Identifier: MPL-2.0

use std::collections::HashSet;
use std::fs;
use std::net::UdpSocket;
#[cfg(any(target_os = "linux", windows))]
use std::sync::{Mutex, OnceLock};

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

/// Returns true when the current agent process holds elevated privileges (root or admin).
pub fn is_elevated() -> bool {
    matches!(detect_privilege_level().as_str(), "root" | "admin")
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
    let mut seen = HashSet::new();

    #[cfg(target_os = "linux")]
    if let Ok(raw) = fs::read_to_string("/proc/net/fib_trie") {
        for ip in parse_proc_fib_trie(&raw) {
            if seen.insert(ip.clone()) {
                ips.push(ip);
            }
        }
    }

    #[cfg(windows)]
    for ip in detect_windows_ip_addresses() {
        if seen.insert(ip.clone()) {
            ips.push(ip);
        }
    }

    // Fallback UDP socket probes (no packets sent) across management/lab/internet subnets
    // for non-Linux targets or if OS interface enumeration yielded no addresses.
    if ips.is_empty() {
        for target in ["10.250.0.1:80", "192.168.10.1:80", "192.0.2.1:80"] {
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
                && sock.connect(target).is_ok()
                && let Ok(addr) = sock.local_addr()
            {
                let ip = addr.ip();
                if !ip.is_unspecified() && !ip.is_loopback() {
                    let ip_str = ip.to_string();
                    if seen.insert(ip_str.clone()) {
                        ips.push(ip_str);
                    }
                }
            }
        }
    }
    if ips.is_empty() {
        ips.push("127.0.0.1".to_string());
    }
    ips
}

#[cfg(windows)]
fn detect_windows_ip_addresses() -> Vec<String> {
    use std::net::Ipv4Addr;

    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let mut ips = Vec::new();
    let mut seen = HashSet::new();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u64> = vec![0u64; (buf_len as usize).div_ceil(size_of::<u64>())];
    buf_len = (buf.len() * size_of::<u64>()) as u32;

    let mut status = unsafe {
        GetAdaptersAddresses(
            AF_INET.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
            &raw mut buf_len,
        )
    };
    if status == ERROR_BUFFER_OVERFLOW.0 {
        buf.resize((buf_len as usize).div_ceil(size_of::<u64>()), 0);
        buf_len = (buf.len() * size_of::<u64>()) as u32;
        status = unsafe {
            GetAdaptersAddresses(
                AF_INET.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &raw mut buf_len,
            )
        };
    }
    if status != NO_ERROR.0 || buf_len == 0 {
        return ips;
    }

    let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !adapter.is_null() {
        let ad = unsafe { &*adapter };
        if ad.OperStatus == IfOperStatusUp {
            let mut unicast = ad.FirstUnicastAddress;
            while !unicast.is_null() {
                let ua = unsafe { &*unicast };
                let sock_ptr = ua.Address.lpSockaddr;
                if !sock_ptr.is_null()
                    && ua.Address.iSockaddrLength >= size_of::<SOCKADDR_IN>() as i32
                    && unsafe { (*sock_ptr).sa_family } == AF_INET
                {
                    let sin = unsafe { std::ptr::read_unaligned(sock_ptr.cast::<SOCKADDR_IN>()) };
                    let b = unsafe { sin.sin_addr.S_un.S_un_b };
                    let ip = Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
                    if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() {
                        let s = ip.to_string();
                        if seen.insert(s.clone()) {
                            ips.push(s);
                        }
                    }
                }
                unicast = ua.Next;
            }
        }
        adapter = ad.Next;
    }
    ips
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_fib_trie(raw: &str) -> Vec<String> {
    let mut ips = Vec::new();
    let mut seen = HashSet::new();
    let mut last_candidate: Option<std::net::Ipv4Addr> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(ip_str) = trimmed.strip_prefix("|-- ") {
            last_candidate = ip_str.trim().parse::<std::net::Ipv4Addr>().ok();
            continue;
        }
        if trimmed.contains("/32 host LOCAL")
            && let Some(ip) = last_candidate.take()
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_multicast()
        {
            let s = ip.to_string();
            if seen.insert(s.clone()) {
                ips.push(s);
            }
        }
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
    static PREV_CPU: OnceLock<Mutex<Option<(u64, u64)>>> = OnceLock::new();

    let Ok(stat) = fs::read_to_string("/proc/stat") else {
        return 0.0;
    };
    let Some(first_line) = stat.lines().find(|l| l.starts_with("cpu ")) else {
        return 0.0;
    };
    let values: Vec<u64> = first_line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if values.len() < 4 {
        return 0.0;
    }

    let idle = values[3].saturating_add(values.get(4).copied().unwrap_or(0));
    let total: u64 = values.iter().copied().sum();

    let lock = PREV_CPU.get_or_init(|| Mutex::new(None));
    let Ok(mut guard) = lock.lock() else {
        return 0.0;
    };
    let pct = match *guard {
        Some((prev_total, prev_idle)) => {
            let dt = total.saturating_sub(prev_total);
            let di = idle.saturating_sub(prev_idle);
            if dt > 0 {
                ((dt.saturating_sub(di) as f64) / (dt as f64) * 100.0).clamp(0.0, 100.0)
            } else {
                0.0
            }
        }
        None => 0.0,
    };
    *guard = Some((total, idle));
    pct
}

#[cfg(windows)]
fn sample_cpu_pct() -> f64 {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::GetSystemTimes;

    static PREV_CPU: OnceLock<Mutex<Option<(u64, u64)>>> = OnceLock::new();

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    let mut idle_ft = FILETIME::default();
    let mut kernel_ft = FILETIME::default();
    let mut user_ft = FILETIME::default();

    let ok = unsafe {
        GetSystemTimes(
            Some(&raw mut idle_ft),
            Some(&raw mut kernel_ft),
            Some(&raw mut user_ft),
        )
        .is_ok()
    };
    if !ok {
        return 0.0;
    }

    let idle = filetime_to_u64(idle_ft);
    let total = filetime_to_u64(kernel_ft).saturating_add(filetime_to_u64(user_ft));

    let lock = PREV_CPU.get_or_init(|| Mutex::new(None));
    let Ok(mut guard) = lock.lock() else {
        return 0.0;
    };
    let pct = match *guard {
        Some((prev_total, prev_idle)) => {
            let dt = total.saturating_sub(prev_total);
            let di = idle.saturating_sub(prev_idle);
            if dt > 0 {
                ((dt.saturating_sub(di) as f64) / (dt as f64) * 100.0).clamp(0.0, 100.0)
            } else {
                0.0
            }
        }
        None => 0.0,
    };
    *guard = Some((total, idle));
    pct
}

#[cfg(not(any(target_os = "linux", windows)))]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_non_loopback_local_ips_from_fib_trie() {
        let sample = r#"
Local:
  +-- 0.0.0.0/0 2 0 2
     +-- 10.250.0.0/24 2 0 2
        |-- 10.250.0.30
           /32 host LOCAL
        |-- 10.250.0.255
           /32 broadcast BROADCAST
     +-- 127.0.0.0/8 2 0 2
        |-- 127.0.0.1
           /32 host LOCAL
     +-- 172.16.50.12/32 0 0 0
        |-- 172.16.50.12
           /32 host LOCAL
"#;
        let ips = parse_proc_fib_trie(sample);
        assert_eq!(ips, vec!["10.250.0.30", "172.16.50.12"]);
    }
}
