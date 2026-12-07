// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-mdns: real mDNS/Avahi service discovery.
//!
//! Wraps `avahi-browse -art` (browse + resolve + terminate) to list
//! services on the local network, `avahi-resolve -n`/`-a` for
//! name↔address lookups, and `avahi-publish` for temporary service
//! advertisement. Binaries env-overridable: `SIGMAOS_AVAHI_BROWSE`,
//! `SIGMAOS_AVAHI_RESOLVE`, `SIGMAOS_AVAHI_PUBLISH`.

use std::fmt;
use std::process::Command;
use std::time::Duration;

#[derive(Debug)]
pub enum MdnsError {
    Backend { tool: &'static str, stderr: String },
    Parse(String),
    Timeout,
}

impl fmt::Display for MdnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend { tool, stderr } => write!(f, "{tool}: {}", stderr.trim()),
            Self::Parse(m) => write!(f, "parse error: {m}"),
            Self::Timeout => write!(f, "browse timed out"),
        }
    }
}

impl std::error::Error for MdnsError {}

/// One discovered mDNS service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsService {
    /// Interface name (`eth0`, `wlan0`, ...).
    pub interface: String,
    /// Protocol (`IPv4`/`IPv6`).
    pub protocol: String,
    /// Service type (`_http._tcp`, ...).
    pub service_type: String,
    /// Instance name.
    pub name: String,
    /// Resolved hostname (`host.local`).
    pub host: String,
    /// Resolved address (empty if unresolved).
    pub address: String,
    /// Resolved port (0 if unresolved).
    pub port: u16,
}

/// Loose service-type validation: `_<name>._tcp`/`_<name>._udp`.
pub fn validate_service_type(t: &str) -> bool {
    let t = t.trim();
    t.starts_with('_')
        && (t.ends_with("._tcp") || t.ends_with("._udp"))
        && t.len() > 7
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// mDNS backend over avahi tools.
pub struct Mdns {
    browse: String,
    resolve: String,
    publish: String,
    browse_secs: u64,
}

impl Mdns {
    pub fn new() -> Self {
        Self {
            browse: std::env::var("SIGMAOS_AVAHI_BROWSE").unwrap_or_else(|_| "avahi-browse".into()),
            resolve: std::env::var("SIGMAOS_AVAHI_RESOLVE")
                .unwrap_or_else(|_| "avahi-resolve".into()),
            publish: std::env::var("SIGMAOS_AVAHI_PUBLISH")
                .unwrap_or_else(|_| "avahi-publish".into()),
            browse_secs: std::env::var("SIGMAOS_MDNS_BROWSE_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3),
        }
    }

    /// `avahi-browse -art -t <secs>` for a service type; parse output.
    /// With `-t`, browse terminates itself after N seconds.
    pub fn browse(&self, service_type: &str) -> Result<Vec<MdnsService>, MdnsError> {
        if !validate_service_type(service_type) {
            return Err(MdnsError::Parse(format!(
                "invalid service type {service_type:?}"
            )));
        }
        let out = Command::new(&self.browse)
            .args(["-art", "-t", &self.browse_secs.to_string(), service_type])
            .output()
            .map_err(|_| MdnsError::Backend {
                tool: "avahi-browse",
                stderr: "not found".into(),
            })?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() && stdout.is_empty() {
            return Err(MdnsError::Backend {
                tool: "avahi-browse",
                stderr: if stderr.is_empty() {
                    "avahi daemon unreachable?".into()
                } else {
                    stderr
                },
            });
        }
        parse_browse(&stdout)
    }

    /// All services of common types on the network.
    pub fn browse_all(&self, types: &[&str]) -> Result<Vec<MdnsService>, MdnsError> {
        let mut all = Vec::new();
        for t in types {
            match self.browse(t) {
                Ok(mut svcs) => all.append(&mut svcs),
                // One failing type shouldn't kill the whole browse.
                Err(e) => eprintln!("sigmaos-mdns: browse {t}: {e}"),
            }
        }
        all.sort_by(|a, b| {
            a.service_type
                .cmp(&b.service_type)
                .then(a.name.cmp(&b.name))
        });
        all.dedup();
        Ok(all)
    }

    /// `avahi-resolve -n NAME` → addresses.
    pub fn resolve_name(&self, name: &str) -> Result<Vec<String>, MdnsError> {
        let out = Command::new(&self.resolve)
            .args(["-n", name])
            .output()
            .map_err(|_| MdnsError::Backend {
                tool: "avahi-resolve",
                stderr: "not found".into(),
            })?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() {
            return Err(MdnsError::Backend {
                tool: "avahi-resolve",
                stderr: if stderr.is_empty() { stdout } else { stderr },
            });
        }
        Ok(stdout
            .lines()
            .filter_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(" ")))
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// `avahi-resolve -a ADDRESS` → hostnames.
    pub fn resolve_address(&self, addr: &str) -> Result<Vec<String>, MdnsError> {
        let out = Command::new(&self.resolve)
            .args(["-a", addr])
            .output()
            .map_err(|_| MdnsError::Backend {
                tool: "avahi-resolve",
                stderr: "not found".into(),
            })?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() {
            return Err(MdnsError::Backend {
                tool: "avahi-resolve",
                stderr: if stderr.is_empty() { stdout } else { stderr },
            });
        }
        Ok(stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// Publish a service via `avahi-publish` (detached; caller manages
    /// lifetime by keeping the returned child or using a timeout).
    pub fn publish(&self, name: &str, type_: &str, port: u16) -> Result<(), MdnsError> {
        if !validate_service_type(type_) {
            return Err(MdnsError::Parse(format!("invalid service type {type_:?}")));
        }
        let child = Command::new(&self.publish)
            .args([name, type_, &port.to_string(), "--replace"])
            .spawn()
            .map_err(|_| MdnsError::Backend {
                tool: "avahi-publish",
                stderr: "not found".into(),
            })?;
        // avahi-publish runs until killed; we spawn detached and let
        // the caller decide — but for CLI use we return after confirming
        // it started (sleep briefly, check it didn't die instantly).
        let mut child = child;
        std::thread::sleep(Duration::from_millis(300));
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => Err(MdnsError::Backend {
                tool: "avahi-publish",
                stderr: format!("exited with {status}"),
            }),
            Ok(_) => {
                // Detach: don't wait — the publish daemon keeps running.
                let _ = child;
                Ok(())
            }
            Err(e) => Err(MdnsError::Backend {
                tool: "avahi-publish",
                stderr: e.to_string(),
            }),
        }
    }
}

impl Default for Mdns {
    fn default() -> Self {
        Self::new()
    }
}

/// Parse `avahi-browse -art` output into services.
///
/// Line formats:
///   `+  eth0 IPv4 _http._tcp     My Web Server`   (service found)
///   `=  eth0 IPv4 _http._tcp     My Web Server hostname.local port 80 "txt=..."`
///   `-  eth0 IPv4 _http._tcp     My Web Server`   (service gone)
pub fn parse_browse(out: &str) -> Result<Vec<MdnsService>, MdnsError> {
    let mut svcs: Vec<MdnsService> = Vec::new();
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        // Head fields: marker, interface, protocol, service type.
        let mut head = t.split_whitespace();
        let marker = head.next().unwrap_or("");
        if marker != "+" && marker != "=" {
            continue;
        }
        let Some(interface) = head.next().map(str::to_string) else {
            continue;
        };
        let protocol = head.next().unwrap_or("").to_string();
        let service_type = head.next().unwrap_or("").to_string();
        // Everything after the service-type token is the instance
        // name — which may itself contain spaces.
        let Some(remainder) = rest_after_tokens(t, 4) else {
            continue;
        };
        let remainder = remainder.trim();
        if remainder.is_empty() || service_type.is_empty() {
            continue;
        }
        let mut name = remainder.to_string();
        let mut host = String::new();
        let mut address = String::new();
        let mut port = 0u16;
        if marker == "=" {
            // Resolved form: "NAME HOSTNAME port N [key=value ...]".
            // Find the LAST " port <digits>" — the name may contain
            // spaces (and theoretically the word "port").
            if let Some((before, after)) = rfind_port_field(remainder) {
                // before = "NAME HOSTNAME" — host is its last token.
                let b = before.trim_end();
                if let Some(sp) = b.rfind(char::is_whitespace) {
                    host = b[sp + 1..].to_string();
                    name = b[..sp].trim().to_string();
                } else {
                    host = b.to_string();
                    name.clear();
                }
                port = after
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                // Scan the tail after the port number for key=value.
                let tail = after.splitn(2, char::is_whitespace).nth(1).unwrap_or("");
                for tok in tail.split_whitespace() {
                    if let Some((k, v)) = tok.split_once('=') {
                        match k {
                            "address" | "ipv4" | "ipv6" => address = v.to_string(),
                            "hostname" => host = v.to_string(),
                            _ => {}
                        }
                    }
                }
            }
        }
        if name.is_empty() {
            continue;
        }
        // Update existing "+" entry or insert resolved "=" data.
        if marker == "=" {
            if let Some(existing) = svcs.iter_mut().find(|s| {
                s.interface == interface && s.service_type == service_type && s.name == name
            }) {
                existing.host = host;
                existing.address = address;
                existing.port = port;
            } else {
                svcs.push(MdnsService {
                    interface,
                    protocol,
                    service_type,
                    name,
                    host,
                    address,
                    port,
                });
            }
        } else {
            svcs.push(MdnsService {
                interface,
                protocol,
                service_type,
                name,
                host: String::new(),
                address: String::new(),
                port: 0,
            });
        }
    }
    Ok(svcs)
}

/// Return the substring after the first `n` whitespace-separated
/// tokens (i.e. the remainder of the line).
fn rest_after_tokens(line: &str, n: usize) -> Option<&str> {
    let mut idx = 0usize;
    let bytes = line.as_bytes();
    let mut seen = 0usize;
    while idx < bytes.len() && seen < n {
        // skip whitespace
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        // skip token
        while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        seen += 1;
    }
    if seen < n {
        return None;
    }
    Some(&line[idx..])
}

/// Find the last ` port <digits>` field; return (before, after) where
/// `after` starts at the digits.
fn rfind_port_field(s: &str) -> Option<(&str, &str)> {
    let mut found = None;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 5 < bytes.len() {
        if bytes[i..].starts_with(b" port") {
            // must be preceded by whitespace/start and followed by space+digit
            let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
            let rest = &s[i + 5..];
            let rest_trim = rest.trim_start();
            let digits_start = s.len() - rest_trim.len();
            if prev_ok
                && digits_start > i + 5
                && rest_trim
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
            {
                found = Some((&s[..i], rest_trim));
            }
        }
        i += 1;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_service_type() {
        assert!(validate_service_type("_http._tcp"));
        assert!(validate_service_type("_ipp._tcp"));
        assert!(validate_service_type("_smb._tcp"));
        assert!(!validate_service_type("http._tcp"));
        assert!(!validate_service_type("_http._tcp.bad!"));
        assert!(!validate_service_type(""));
    }

    #[test]
    fn test_parse_browse() {
        let out = "+  2 IPv4 _http._tcp     My Web Server\n\
                   =  2 IPv4 _http._tcp     My Web Server host.local port 80 \"txt=a\"\n\
                   +  2 IPv4 _ipp._tcp      Office Printer\n\
                   =  2 IPv4 _ipp._tcp      Office Printer printer.local port 631 address=192.168.1.50\n\
                   -  2 IPv4 _http._tcp     Gone Service\n";
        let svcs = parse_browse(out).unwrap();
        assert_eq!(svcs.len(), 2); // '-' line skipped, '+' deduped with '='
        let web = svcs
            .iter()
            .find(|s| s.service_type == "_http._tcp")
            .unwrap();
        assert_eq!(web.name, "My Web Server");
        assert_eq!(web.port, 80);
        let ipp = svcs.iter().find(|s| s.service_type == "_ipp._tcp").unwrap();
        assert_eq!(ipp.address, "192.168.1.50");
        assert_eq!(ipp.host, "printer.local");
    }
}
