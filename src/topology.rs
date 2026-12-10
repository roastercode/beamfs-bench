// SPDX-License-Identifier: GPL-2.0-only
//
// Author: Aurelien DESBRIERES <aurelien@hackers.camp>

//! Which nodes make the lab, so the harness can drive more than one.
//!
//! The four domains of the aarch64 cluster were literals in a dozen
//! files: their names, their addresses, which one is the master and
//! which one holds the USB media. That is one cluster on one host. The
//! lab now has two: aarch64 under hvf on the Mac, reached through ssh
//! tunnels on `127.0.0.1` with one port per node, and x86-64 under KVM
//! on spartian.
//!
//! The topology is read once, from `$BEAMFS_BENCH_LAB`, or else from
//! `~/.config/beamfs-bench/lab` when it exists. Without either, the
//! built-in default is the four literals as they were: nothing changes
//! unless asked, as in `lab`.
//!
//! One line per node; `#` starts a comment:
//!
//! ```text
//! name             role    machine   endpoint      driver domain
//! beamfs-master    master  qemuarm64 192.168.56.10 local  beamfs-master
//! ```
//!
//! - `name` is the node's hostname, the one the worker reports.
//! - `role` is `master`, `usb` (the node that holds the FS-test media)
//!   or `compute`; exactly one master and one usb.
//! - `machine` is the Yocto machine; one per cluster.
//! - `endpoint` is `host` or `host:port`, how ssh reaches the node.
//! - `driver` is `local` (libvirt on this host) or `agent` (the Mac's
//!   beamfs-labagent, which lifecycle refuses until 0.22.0).
//! - `domain` is the libvirt domain.

use std::sync::OnceLock;

/// What a node is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The orchestrator, never a FS-test victim.
    Master,
    /// The node that holds the USB FS-test media.
    Usb,
    /// Any other compute node.
    Compute,
}

/// Who starts and stops the node's domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    /// libvirt `qemu:///system` on this host.
    Local,
    /// The Mac's beamfs-labagent, through its tunnel.
    Agent,
}

/// One node of the lab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub role: Role,
    pub machine: String,
    pub endpoint: String,
    pub driver: Driver,
    pub domain: String,
}

/// The cluster the harness was written for, as it was compiled in.
pub const DEFAULT_LAB: &str = "\
beamfs-master    master  qemuarm64 192.168.56.10 local beamfs-master
beamfs-compute01 usb     qemuarm64 192.168.56.11 local beamfs-compute01
beamfs-compute02 compute qemuarm64 192.168.56.12 local beamfs-compute02
beamfs-compute03 compute qemuarm64 192.168.56.13 local beamfs-compute03
";

/// Split `host:port` into its host and port; a bare host has no port.
#[must_use]
pub fn split_endpoint(ep: &str) -> (&str, Option<u16>) {
    match ep.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            match p.parse::<u16>() {
                Ok(n) if n > 0 => (h, Some(n)),
                _ => (ep, None),
            }
        }
        _ => (ep, None),
    }
}

/// The host part of an endpoint.
#[must_use]
pub fn host_of(ep: &str) -> &str {
    split_endpoint(ep).0
}

/// `-p PORT` for ssh when the endpoint names a port, nothing otherwise.
#[must_use]
pub fn port_args(ep: &str) -> Vec<String> {
    split_endpoint(ep)
        .1
        .map_or_else(Vec::new, |p| vec!["-p".to_string(), p.to_string()])
}

/// The same, as text to put before `user@host` in a shell command.
#[must_use]
pub fn port_opt(ep: &str) -> String {
    split_endpoint(ep)
        .1
        .map_or_else(String::new, |p| format!("-p {p} "))
}

fn valid_endpoint(ep: &str) -> bool {
    let (host, port) = split_endpoint(ep);
    if ep.contains(':') && port.is_none() {
        return false;
    }
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn valid_word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// Read a topology.
///
/// # Errors
///
/// On a line that is not six fields, an unknown role or driver, a bad
/// endpoint or name, a name, endpoint or domain given twice, anything
/// but exactly one master and one usb node, or two machines.
pub fn parse(text: &str) -> Result<Vec<Node>, String> {
    let mut nodes: Vec<Node> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let at = i + 1;
        let f: Vec<&str> = line.split_whitespace().collect();
        let [name, role, machine, endpoint, driver, domain] = f.as_slice() else {
            return Err(format!(
                "line {at}: {} fields, 6 expected (name role machine endpoint driver domain)",
                f.len()
            ));
        };
        let role = match *role {
            "master" => Role::Master,
            "usb" => Role::Usb,
            "compute" => Role::Compute,
            r => return Err(format!("line {at}: role {r}: master, usb or compute")),
        };
        let driver = match *driver {
            "local" => Driver::Local,
            "agent" => Driver::Agent,
            d => return Err(format!("line {at}: driver {d}: local or agent")),
        };
        if !valid_endpoint(endpoint) {
            return Err(format!("line {at}: endpoint {endpoint}: host or host:port"));
        }
        if !valid_word(name) || !valid_word(machine) || !valid_word(domain) {
            return Err(format!(
                "line {at}: names are letters, digits, '-', '_' and '.', 64 at most"
            ));
        }
        nodes.push(Node {
            name: (*name).to_string(),
            role,
            machine: (*machine).to_string(),
            endpoint: (*endpoint).to_string(),
            driver,
            domain: (*domain).to_string(),
        });
    }
    if nodes.is_empty() {
        return Err("no node".to_string());
    }
    for (i, a) in nodes.iter().enumerate() {
        for b in &nodes[i + 1..] {
            if a.name == b.name {
                return Err(format!("node {} given twice", a.name));
            }
            if a.endpoint == b.endpoint {
                return Err(format!("endpoint {} given twice", a.endpoint));
            }
            if a.domain == b.domain {
                return Err(format!("domain {} given twice", a.domain));
            }
        }
    }
    for (role, word) in [(Role::Master, "master"), (Role::Usb, "usb")] {
        let n = nodes.iter().filter(|x| x.role == role).count();
        if n != 1 {
            return Err(format!("{n} {word} nodes, exactly 1 expected"));
        }
    }
    if let Some(n) = nodes.iter().find(|x| x.machine != nodes[0].machine) {
        return Err(format!(
            "{} runs {} while {} runs {}: one machine per cluster",
            n.name, n.machine, nodes[0].name, nodes[0].machine
        ));
    }
    Ok(nodes)
}

fn lab_path() -> Option<std::path::PathBuf> {
    if let Ok(v) = std::env::var("BEAMFS_BENCH_LAB") {
        if !v.trim().is_empty() {
            return Some(v.trim().into());
        }
    }
    let home = std::env::var("HOME").ok()?;
    let p = std::path::PathBuf::from(home).join(".config/beamfs-bench/lab");
    p.exists().then_some(p)
}

/// A topology that cannot be read stops the harness before it touches
/// a node: a run on the wrong nodes is worse than no run.
fn calc_nodes() -> (String, Vec<Node>) {
    let (origin, text) = match lab_path() {
        None => ("built-in default".to_string(), DEFAULT_LAB.to_string()),
        Some(p) => match std::fs::read_to_string(&p) {
            Ok(t) => (p.display().to_string(), t),
            Err(e) => {
                eprintln!("beamfs-bench: lab topology {}: {e}", p.display());
                std::process::exit(2);
            }
        },
    };
    match parse(&text) {
        Ok(n) => (origin, n),
        Err(e) => {
            eprintln!("beamfs-bench: lab topology ({origin}): {e}");
            std::process::exit(2);
        }
    }
}

fn loaded() -> &'static (String, Vec<Node>) {
    static N: OnceLock<(String, Vec<Node>)> = OnceLock::new();
    N.get_or_init(calc_nodes)
}

/// Every node, in the topology's order.
#[must_use]
pub fn nodes() -> &'static [Node] {
    &loaded().1
}

/// Where the topology was read from: a path, or the built-in default.
#[must_use]
pub fn origin() -> &'static str {
    loaded().0.as_str()
}

/// `beamfs-bench lab`: the topology in use, where it was read from,
/// and one ssh probe per node, through the path lifecycle uses, port
/// included. Touches nothing on the nodes beyond `ssh ... true`.
///
/// Returns 0 when every node answered, 1 otherwise.
#[must_use]
pub fn report() -> i32 {
    println!("lab topology: {}", origin());
    println!(
        "{:<18} {:<8} {:<10} {:<22} {:<6} {:<18} ssh",
        "name", "role", "machine", "endpoint", "driver", "domain"
    );
    let key = crate::lab::ssh_key();
    let mut down = 0u32;
    for n in nodes() {
        let state = if crate::lifecycle::ssh_probe(&n.endpoint, key) {
            "ok".to_string()
        } else {
            down += 1;
            format!("no: {}", crate::lifecycle::last_probe_error(&n.endpoint))
        };
        println!(
            "{:<18} {:<8} {:<10} {:<22} {:<6} {:<18} {state}",
            n.name,
            format!("{:?}", n.role).to_lowercase(),
            n.machine,
            n.endpoint,
            format!("{:?}", n.driver).to_lowercase(),
            n.domain
        );
    }
    i32::from(down > 0)
}

fn one(role: Role) -> &'static Node {
    nodes()
        .iter()
        .find(|n| n.role == role)
        .unwrap_or_else(|| unreachable!("parse checks there is one {role:?}"))
}

/// The orchestrator.
#[must_use]
pub fn master() -> &'static Node {
    one(Role::Master)
}

/// The node that holds the USB FS-test media.
#[must_use]
pub fn usb() -> &'static Node {
    one(Role::Usb)
}

/// The cluster's Yocto machine.
#[must_use]
pub fn machine() -> &'static str {
    nodes()[0].machine.as_str()
}

/// (endpoint, hostname) per node, the shape `cluster` always used.
#[must_use]
pub fn cluster_nodes() -> &'static [(&'static str, &'static str)] {
    static C: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    C.get_or_init(|| {
        nodes()
            .iter()
            .map(|n| (n.endpoint.as_str(), n.name.as_str()))
            .collect()
    })
}

/// (domain, endpoint) per node, the shape `lifecycle` always used.
#[must_use]
pub fn vms() -> &'static [(&'static str, &'static str)] {
    static V: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    V.get_or_init(|| {
        nodes()
            .iter()
            .map(|n| (n.domain.as_str(), n.endpoint.as_str()))
            .collect()
    })
}

/// The libvirt domains.
#[must_use]
pub fn domains() -> &'static [&'static str] {
    static D: OnceLock<Vec<&'static str>> = OnceLock::new();
    D.get_or_init(|| nodes().iter().map(|n| n.domain.as_str()).collect())
}

/// The endpoints.
#[must_use]
pub fn endpoints() -> &'static [&'static str] {
    static E: OnceLock<Vec<&'static str>> = OnceLock::new();
    E.get_or_init(|| nodes().iter().map(|n| n.endpoint.as_str()).collect())
}

/// Refuse a topology lifecycle cannot drive yet.
///
/// # Errors
///
/// When a node is driven by the Mac's agent.
pub fn require_local() -> Result<(), String> {
    match nodes().iter().find(|n| n.driver == Driver::Agent) {
        None => Ok(()),
        Some(n) => Err(format!(
            "{} is driven by the Mac's agent; this beamfs-bench drives local libvirt \
             domains only (the agent driver comes in 0.22.0)",
            n.name
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing set, nothing changed: the default is the four literals.
    #[test]
    fn the_default_is_the_old_constants() {
        let n = parse(DEFAULT_LAB).expect("default parses");
        let pairs: Vec<(&str, &str)> = n
            .iter()
            .map(|x| (x.endpoint.as_str(), x.name.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("192.168.56.10", "beamfs-master"),
                ("192.168.56.11", "beamfs-compute01"),
                ("192.168.56.12", "beamfs-compute02"),
                ("192.168.56.13", "beamfs-compute03"),
            ]
        );
        assert!(n
            .iter()
            .all(|x| x.name == x.domain && x.driver == Driver::Local && x.machine == "qemuarm64"));
        assert_eq!(n[0].role, Role::Master);
        assert_eq!(n[1].role, Role::Usb);
        assert_eq!(n[2].role, Role::Compute);
    }

    #[test]
    fn a_tunnelled_cluster_parses() {
        let t = "# Mac, hvf\n\
                 beamfs-master master qemuarm64 127.0.0.1:2301 agent beamfs-master\n\
                 beamfs-compute01 usb qemuarm64 127.0.0.1:2302 agent beamfs-compute01 # media\n\n";
        let n = parse(t).expect("parses");
        assert_eq!(n.len(), 2);
        assert_eq!(split_endpoint(&n[1].endpoint), ("127.0.0.1", Some(2302)));
        assert_eq!(n[1].driver, Driver::Agent);
    }

    #[test]
    fn endpoints_and_ports() {
        assert_eq!(split_endpoint("192.168.56.10"), ("192.168.56.10", None));
        assert_eq!(split_endpoint("127.0.0.1:2301"), ("127.0.0.1", Some(2301)));
        assert_eq!(
            port_args("127.0.0.1:2301"),
            vec!["-p".to_string(), "2301".to_string()]
        );
        assert!(port_args("192.168.56.10").is_empty());
        assert_eq!(port_opt("127.0.0.1:2301"), "-p 2301 ");
        assert_eq!(port_opt("h"), "");
        assert_eq!(host_of("127.0.0.1:2301"), "127.0.0.1");
        for bad in ["", "h:", "h:0", "h:70000", "h:x", ":22", "h;rm:22", "a b"] {
            assert!(!valid_endpoint(bad), "{bad}");
        }
    }

    #[test]
    fn a_broken_topology_is_refused() {
        assert!(parse("m master a h1 local d1\nu usb a h2 local d2\n").is_ok());
        for (bad, why) in [
            ("", "no node"),
            ("m master a h1 local d1\n", "no usb"),
            ("m master a h1 local d1\nu usb a h2 local d2\nn master a h3 local d3\n", "two masters"),
            ("m master a h1 local d1\nu usb b h2 local d2\n", "two machines"),
            ("m master a h1 local d1\nm usb a h2 local d2\n", "same name"),
            ("m master a h1 local d1\nu usb a h1 local d2\n", "same endpoint"),
            ("m master a h1 local d1\nu usb a h2 local d1\n", "same domain"),
            ("m master a h1 local d1\nu disk a h2 local d2\n", "role"),
            ("m master a h1 local d1\nu usb a h2 ssh d2\n", "driver"),
            ("m master a h1 local d1\nu usb a h2 local\n", "fields"),
            ("m master a h1:0 local d1\nu usb a h2 local d2\n", "port"),
            ("m master a h1 local d/1\nu usb a h2 local d2\n", "domain characters"),
        ] {
            assert!(parse(bad).is_err(), "{why}");
        }
    }
}
