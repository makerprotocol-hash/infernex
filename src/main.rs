use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::net::ToSocketAddrs;
use std::time::Duration;

mod audit;
mod crypto;
mod net;
mod scope;
mod web;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy)]
struct Engine { name: &'static str, executable: &'static str, description: &'static str, upstream: &'static str }
const ENGINES: &[Engine] = &[
    Engine { name: "nmap", executable: "nmap", description: "Network discovery and port scanning", upstream: "https://nmap.org/download.html" },
    Engine { name: "metasploit", executable: "msfconsole", description: "Metasploit Framework console", upstream: "https://docs.metasploit.com/" },
    Engine { name: "tshark", executable: "tshark", description: "Command-line packet analysis", upstream: "https://www.wireshark.org/download.html" },
    Engine { name: "wireshark", executable: "wireshark", description: "Wireshark graphical application", upstream: "https://www.wireshark.org/download.html" },
    Engine { name: "sqlmap", executable: "sqlmap", description: "SQL injection testing in authorized labs", upstream: "https://github.com/sqlmapproject/sqlmap" },
    Engine { name: "john", executable: "john", description: "Password hash auditing", upstream: "https://www.openwall.com/john/" },
    Engine { name: "hydra", executable: "hydra", description: "Login security auditing", upstream: "https://github.com/vanhauser-thc/thc-hydra" },
];

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() { return repl(); }
    dispatch(&args)
}
fn dispatch(args: &[String]) -> ExitCode {
    dispatch_with_aliases(args, 0)
}
fn dispatch_with_aliases(args: &[String], depth: usize) -> ExitCode {
    if depth >= 8 { eprintln!("Alias expansion limit reached."); return ExitCode::from(2); }
    if !is_builtin_command(&args[0]) {
        if let Some(value) = alias_value(&args[0]) {
            match tokenize(&value) {
                Ok(mut expanded) if !expanded.is_empty() => {
                    expanded.extend_from_slice(&args[1..]);
                    return dispatch_with_aliases(&expanded, depth + 1);
                }
                _ => { eprintln!("Configured alias '{}' is invalid.", args[0]); return ExitCode::from(2); }
            }
        }
    }
    match args[0].as_str() {
        "help" | "--help" | "-h" => { banner(); help(); ExitCode::SUCCESS }
        "version" | "--version" | "-V" => { println!("INFERNEX (nex) {VERSION}"); ExitCode::SUCCESS }
        "doctor" => doctor(),
        "roadmap" => roadmap_command(&args[1..]),
        "config" => config_command(&args[1..]),
        "hash" => hash_command(&args[1..]),
        "audit" => audit_command(&args[1..]),
        "web" => web_command(&args[1..]),
        "net" => net_command(&args[1..]),
        "scope" => scope_command(&args[1..]),
        "theme" => theme_command(&args[1..]),
        "alias" => alias_command(&args[1..]),
        "engines" => engines_command(&args[1..]),
        "install" => install_command(&args[1..]),
        "update" => { println!("Self-update is not available yet; use official INFERNEX releases when published."); ExitCode::SUCCESS }
        "exit" | "quit" => ExitCode::SUCCESS,
        name => run_engine(name, &args[1..]),
    }
}
fn repl() -> ExitCode {
    banner();
    println!("Type 'help' for commands, 'exit' to leave.");
    let stdin = io::stdin();
    loop {
        print!("{}nex>{}", prompt_color(), prompt_reset());
        if io::stdout().flush().is_err() { return ExitCode::FAILURE; }
        let mut line = String::new();
        match stdin.read_line(&mut line) {
            Ok(0) => return ExitCode::SUCCESS,
            Ok(_) => {},
            Err(e) => { eprintln!("Input error: {e}"); return ExitCode::FAILURE; }
        }
        let line = line.trim();
        if line.is_empty() { continue; }
        let words = match tokenize(line) { Ok(w) => w, Err(e) => { eprintln!("Command syntax error: {e}"); continue; } };
        if words.is_empty() { continue; }
        if matches!(words[0].as_str(), "exit" | "quit") { break; }
        let _status = dispatch(&words);
    }
    ExitCode::SUCCESS
}
// Quote-aware tokenizer; child arguments are passed directly without shell evaluation.
fn tokenize(input: &str) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == q { quote = None; }
            else if c == '\\' && q == '"' {
                match chars.peek().copied() {
                    Some('"') | Some('\\') => current.push(chars.next().unwrap()),
                    _ => current.push(c),
                }
            } else { current.push(c); }
            started = true;
        } else if c == '"' || c == '\'' {
            quote = Some(c);
            started = true;
        } else if c == '\\' {
            match chars.peek().copied() {
                Some(next) if next.is_whitespace() || next == '"' || next == '\'' || next == '\\' => {
                    current.push(chars.next().unwrap());
                }
                _ => current.push(c),
            }
            started = true;
        } else if c.is_whitespace() {
            if started { out.push(std::mem::take(&mut current)); started = false; }
        } else {
            current.push(c);
            started = true;
        }
    }
    if quote.is_some() { return Err("unclosed quote"); }
    if started { out.push(current); }
    Ok(out)
}
fn banner() {
    if colors_enabled() {
        println!("\x1b[38;5;208m       .-=================-.\x1b[0m");
        println!("\x1b[38;5;202m     .'   .:::::::::::.   '.\x1b[0m");
        println!("\x1b[38;5;196m    /   .::  \x1b[38;5;208mINFERNEX\x1b[38;5;196m  ::.   \\\x1b[0m");
        println!("\x1b[38;5;202m   |   ::   \x1b[38;5;214mNATIVE CORE\x1b[38;5;202m   ::   |\x1b[0m");
        println!("\x1b[38;5;208m    \\   '::.         .::'   /\x1b[0m");
        println!("\x1b[38;5;202m     '.    ':::::::::'    .'\x1b[0m");
        println!("\x1b[38;5;208m       '-=================-'\x1b[0m");
        println!("\x1b[38;5;202m  ONE TERMINAL. INDEPENDENT ENGINES. BUILT IN RUST.\x1b[0m");
    } else {
        println!("       .-=================-.");
        println!("     .'   .:::::::::::.   '.");
        println!("    /   .::  INFERNEX  ::.   \\");
        println!("   |   ::   NATIVE CORE   ::   |");
        println!("    \\   '::.         .::'   /");
        println!("     '.    ':::::::::'    .'");
        println!("       '-=================-'");
        println!("  ONE TERMINAL. INDEPENDENT ENGINES. BUILT IN RUST.");
    }
    println!("  Version {VERSION}  |  Type 'roadmap' to view active build stages\n");
}

fn roadmap_command(args: &[String]) -> ExitCode {
    match args {
        _ if args.is_empty() || matches!(args, [action] if action == "next") => {
            println!("INFERNEX — ACTIVE BUILD ROADMAP");
            println!("Vision: native-first networking, cryptography, assessment and research engines.");
            println!("\nDELIVERY STAGES");
            println!("  [IN PROGRESS] M0  Reliable core and contribution workflow");
            println!("  [IN PROGRESS] M1  Modular native engine architecture");
            println!("  [IN PROGRESS] M2  Native network diagnostics (interfaces and initial Linux route inventory; DNS/TLS/HTTP remain planned)");
            println!("  [IN PROGRESS] M3  Crypto and file-integrity toolkit (hashing and explicit manifests implemented)");
            println!("  [PLANNED]     M4  Vulnerability assessment and findings");
            println!("  [PLANNED]     M5  Web and API security assessment");
            println!("  [PLANNED]     M6  Host and endpoint security");
            println!("  [PLANNED]     M7  Forensics and traffic analysis");
            println!("  [PLANNED]     M8  Reverse engineering and defensive triage");
            println!("  [PLANNED]     M9  Cloud, identity and supply-chain security");
            println!("  [PLANNED]     M10 Research labs, fuzzing and safe validation");
            println!("  [PLANNED]     M11 Stable all-in-one release");
            println!("\nCURRENT FOCUS");
            println!("  1. Complete NET-02B: add the Windows native route-table adapter and validate Linux/Windows behavior.");
            println!("  2. Add bounded DNS record queries and reverse-DNS consistency checks.");
            println!("  3. Add native TLS certificate and protocol inspection.");
            println!("\nRun 'nex roadmap show' for the complete roadmap and task queue.");
            println!("Roadmap statuses are targets, not claims that planned engines already exist.");
            ExitCode::SUCCESS
        }
        [action] if action == "show" => {
            print!("{}", include_str!("../docs/ROADMAP.md"));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Usage: nex roadmap [next|show]");
            ExitCode::from(2)
        }
    }
}
fn help() {
    println!("Usage: nex <command> [arguments]");
    println!("  help                         Show help");
    println!("  version                      Show version");
    println!("  doctor                       Check basic environment");
    println!("  roadmap [show|next]           View the active INFERNEX build roadmap");
    println!("  config show|path             Inspect INFERNEX configuration");
    println!("  net interfaces                List local interface addresses (read-only)\n  net routes                    List local routes (Linux read-only; Windows planned)");
    println!("  net resolve <hostname>        Resolve a hostname using system DNS");
    println!("  net cidr <network/prefix>      Inspect an IPv4/IPv6 network range");
    println!("  net inspect <ip>               Classify an IPv4/IPv6 address");
    println!("  net port <host> <port>         Test one TCP destination port");
    println!("  net scan <ip> <start> <end>    Bounded native TCP scan (max 256 ports)");
    println!("  net service <ip> <port>        Identify a service from its banner");
    println!("  net udp <ip> <port>            Bounded UDP request/response diagnostic");
    println!("  scope add|remove <target>      Manage authorized targets");
    println!("  scope list|check <target>      Inspect authorization scope");
    println!("  audit template <target> <file> Create a blank Markdown audit report (no overwrite)");
    println!("  web headers <host> <port>     Passive HTTP header audit (authorized scope required)");
    println!("  hash <sha256|sha512> <file>    Calculate a file digest");
    println!("  hash verify <algorithm> ...   Verify a file digest");
    println!("  engines [check|info <name>]  Inspect optional compatibility integrations");
    println!("  install <engine>             Install optional Nmap integration or show guidance");
    println!("  theme list|set <name>        Manage terminal theme");
    println!("  alias list|add|remove         Manage safe command aliases");
    println!("  <engine> [original args...]  Run an optional external integration");
    println!("\nExamples:\n  nex nmap -sV 192.0.2.10\n  nex metasploit\n  nex theme set ember");
    println!("\nOnly assess systems and networks you own or are explicitly authorized to test.");
}
fn scope_command(args: &[String]) -> ExitCode {
    let result = match args {
        [action, value] if action == "add" => scope::add(value).map(|entry| {
            println!("Authorized scope entry added: {entry}");
        }),
        [action, value] if action == "remove" => scope::remove(value).map(|entry| {
            println!("Authorized scope entry removed: {entry}");
        }),
        [action] if action == "list" => scope::list().map(|entries| {
            if entries.is_empty() {
                println!("No authorized targets recorded. Active network commands are denied by default.");
            } else {
                println!("Authorized targets:");
                for entry in entries { println!("  {entry}"); }
            }
        }),
        [action, target] if action == "check" => scope::check(target).map(|allowed| {
            if allowed { println!("AUTHORIZED: {target}"); }
            else { println!("DENIED: {target} is not in the recorded scope."); }
        }),
        _ => {
            eprintln!("Usage: nex scope add <ip|cidr|hostname> | remove <entry> | list | check <target>");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => { eprintln!("Scope operation failed: {error}"); ExitCode::from(1) }
    }
}

fn require_authorized_target(target: &str) -> bool {
    match scope::check(target) {
        Ok(true) => true,
        Ok(false) => {
            eprintln!("DENIED: '{target}' is not in INFERNEX authorized scope.");
            eprintln!("Add an explicitly authorized target with: nex scope add {target}");
            false
        }
        Err(error) => {
            eprintln!("Authorization scope could not be verified; refusing network activity: {error}");
            false
        }
    }
}


fn net_interfaces_command() -> ExitCode {
    match net::list_interfaces() {
        Ok(interfaces) if interfaces.is_empty() => {
            println!("No local interface addresses were reported by the operating system.");
            ExitCode::SUCCESS
        }
        Ok(interfaces) => {
            println!("INFERNEX local interface inventory (read-only)");
            for entry in interfaces {
                let mut flags = Vec::new();
                if entry.loopback { flags.push("loopback"); }
                if entry.link_local { flags.push("link-local"); }
                let flag_text = if flags.is_empty() { String::from("—") } else { flags.join(", ") };
                println!("{}  {}/{}  netmask={}  broadcast={}  [{}]",
                    entry.name,
                    entry.ip,
                    entry.prefix_len,
                    entry.netmask,
                    entry.broadcast.map(|ip| ip.to_string()).unwrap_or_else(|| "—".to_string()),
                    flag_text
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Could not enumerate local network interfaces: {error}");
            ExitCode::from(1)
        }
    }
}


fn net_routes_command() -> ExitCode {
    match net::list_routes() {
        Ok(routes) if routes.is_empty() => {
            println!("The operating system reported no active routes.");
            ExitCode::SUCCESS
        }
        Ok(routes) => {
            println!("INFERNEX local route inventory (read-only)");
            println!("{:<5} {:<43} {:<22} {:<10} {:<10} {}", "FAMILY", "DESTINATION", "NEXT HOP", "METRIC", "DEFAULT", "INTERFACE");
            for route in routes {
                let family = if route.destination.is_ipv4() { "IPv4" } else { "IPv6" };
                let destination = format!("{}/{}", route.destination, route.prefix_len);
                let next_hop = route.next_hop.map(|ip| ip.to_string()).unwrap_or_else(|| "on-link".to_string());
                println!("{:<5} {:<43} {:<22} {:<10} {:<10} {}",
                    family, destination, next_hop, route.metric,
                    if route.default_route { "yes" } else { "no" }, route.interface);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Could not enumerate local routes: {error}");
            ExitCode::from(1)
        }
    }
}

fn net_command(args: &[String]) -> ExitCode {
    match args {
        [action] if action == "interfaces" => net_interfaces_command(),
        [action] if action == "routes" => net_routes_command(),
        [action, hostname] if action == "resolve" => {
            match net::resolve_hostname(hostname) {
                Ok(addresses) if addresses.is_empty() => {
                    println!("No addresses returned for {hostname}.");
                    ExitCode::from(1)
                }
                Ok(addresses) => {
                    println!("DNS results for {hostname}:");
                    for ip in addresses { println!("  {ip}"); }
                    ExitCode::SUCCESS
                }
                Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                    eprintln!("Provide a hostname, not a URL or path.");
                    ExitCode::from(2)
                }
                Err(error) => { eprintln!("DNS resolution failed for {hostname}: {error}"); ExitCode::from(1) }
            }
        }
        [action, cidr] if action == "cidr" => cidr_command(cidr),
        [action, address] if action == "inspect" => inspect_ip_command(address),
        [action, host, port] if action == "port" => net_port_command(host, port),
        [action, target, start, end] if action == "scan" => net_scan_command(target, start, end),
        [action, target, port] if action == "service" => net_service_command(target, port),
        [action, target, port] if action == "udp" => net_udp_command(target, port),
        _ => { eprintln!("Usage: nex net interfaces | nex net routes | nex net resolve <hostname> | nex net cidr <network/prefix> | nex net inspect <ip> | nex net port <host> <port> | nex net scan <ip> <start-port> <end-port> | nex net service <ip> <port> | nex net udp <ip> <port>"); ExitCode::from(2) }
    }
}

const SCAN_TIMEOUT: Duration = Duration::from_millis(350);

// Native, bounded TCP connect scan. Requires one literal IP and caps each run at 256 ports.
fn net_scan_command(target_text: &str, start_text: &str, end_text: &str) -> ExitCode {
    let Ok(target) = target_text.parse::<std::net::IpAddr>() else {
        eprintln!("Target must be one literal IPv4 or IPv6 address; hostnames and CIDR ranges are not accepted.");
        return ExitCode::from(2);
    };
    let Some((start, end)) = net::parse_scan_range(start_text, end_text) else {
        eprintln!("Invalid port range. Use ports 1-65535, ascending, with no more than {} ports per run.", net::MAX_SCAN_PORTS);
        return ExitCode::from(2);
    };
    println!("INFERNEX native TCP scan");
    if !require_authorized_target(&target.to_string()) { return ExitCode::from(3); }
    println!("Target: {target}");
    println!("Ports: {start}-{end} ({} total)", end - start + 1);
    println!("Timeout: {} ms per port; no stealth or evasion techniques", SCAN_TIMEOUT.as_millis());
    let mut open = 0u16;
    let mut refused = 0u16;
    for port in start..=end {
        let address = std::net::SocketAddr::new(target, port);
        match net::tcp_connect(&address, SCAN_TIMEOUT) {
            Ok(_) => { println!("OPEN       {port}/tcp"); open += 1; }
            Err(error) => {
                let label = if error.kind() == io::ErrorKind::ConnectionRefused { refused += 1; "CLOSED" } else { "NO RESPONSE" };
                println!("{label:10} {port}/tcp");
            }
        }
    }
    let total = end - start + 1;
    println!("\nScan complete: {open} open, {refused} refused, {} no response.", total - open - refused);
    println!("No response can indicate filtering, routing failure, or timeout; it does not prove a port is closed.");
    ExitCode::SUCCESS
}

// Sends one fixed, harmless diagnostic datagram to one explicitly scoped UDP endpoint.
fn net_udp_command(target_text: &str, port_text: &str) -> ExitCode {
    let Ok(target) = target_text.parse::<std::net::IpAddr>() else {
        eprintln!("UDP diagnostics require one literal IPv4 or IPv6 address.");
        return ExitCode::from(2);
    };
    let Some(port) = net::parse_tcp_port(port_text) else {
        eprintln!("Port must be an integer between 1 and 65535.");
        return ExitCode::from(2);
    };
    if !require_authorized_target(&target.to_string()) { return ExitCode::from(3); }

    let destination = std::net::SocketAddr::new(target, port);
    const PROBE: &[u8] = b"INFERNEX-UDP-DIAGNOSTIC";
    println!("INFERNEX native UDP diagnostic");
    println!("Target: {destination}");
    println!("Sent one {}-byte diagnostic datagram; waiting up to 2 seconds.", PROBE.len());
    match net::udp_exchange(destination, PROBE, Duration::from_secs(2), 512) {
        Ok(response) => {
            println!("RESPONSE: received {} bytes from the selected UDP endpoint.", response.len());
            let sample: String = response.iter().take(160).map(|byte| {
                if byte.is_ascii_graphic() || *byte == b' ' { *byte as char } else { '.' }
            }).collect();
            if !sample.is_empty() { println!("Response sample: {sample}"); }
            ExitCode::SUCCESS
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock || error.kind() == io::ErrorKind::TimedOut => {
            println!("NO RESPONSE: no UDP reply arrived within 2 seconds.");
            println!("UDP is connectionless; no response does not prove the port is closed.");
            ExitCode::from(1)
        }
        Err(error) => {
            eprintln!("UDP diagnostic failed: {error}");
            ExitCode::from(1)
        }
    }
}

// Checks one explicitly supplied TCP port; this is a connectivity diagnostic, not a scanner.

const SERVICE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_BANNER_BYTES: usize = 512;

fn net_service_command(target_text: &str, port_text: &str) -> ExitCode {
    let Ok(target) = target_text.parse::<std::net::IpAddr>() else {
        eprintln!("Service identification requires one literal IPv4 or IPv6 address.");
        return ExitCode::from(2);
    };
    let Some(port) = net::parse_tcp_port(port_text) else {
        eprintln!("Port must be an integer between 1 and 65535.");
        return ExitCode::from(2);
    };
    if !require_authorized_target(&target.to_string()) { return ExitCode::from(3); }

    let address = std::net::SocketAddr::new(target, port);
    println!("INFERNEX native service identification");
    println!("Target: {address}");
    let banner = match net::identify_service_banner(address, port, SERVICE_TIMEOUT, MAX_BANNER_BYTES) {
        Ok(banner) => banner,
        Err(error) => {
            eprintln!("Could not identify service at {address}: {error}");
            return ExitCode::from(1);
        }
    };
    let service = net::classify_service_banner(port, &banner);
    println!("Identified protocol: {service}");
    if banner.is_empty() {
        println!("No readable application banner was received; this result is inconclusive.");
    } else {
        let printable: String = banner.iter().take(160).map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' { *byte as char }
            else if *byte == b'\r' || *byte == b'\n' { ' ' }
            else { '.' }
        }).collect();
        println!("Banner sample: {printable}");
    }
    println!("Identification is based on observed protocol data, not port number alone; banners can be absent or misleading.");
    ExitCode::SUCCESS
}

fn net_port_command(host: &str, port_text: &str) -> ExitCode {
    if !require_authorized_target(host) { return ExitCode::from(3); }
    let Some(port) = net::parse_tcp_port(port_text) else {
        eprintln!("Port must be an integer between 1 and 65535.");
        return ExitCode::from(2);
    };
    let addresses: Vec<_> = match (host, port).to_socket_addrs() {
        Ok(values) => values.collect(),
        Err(error) => {
            eprintln!("Could not resolve {host}:{port}: {error}");
            return ExitCode::from(1);
        }
    };
    if addresses.is_empty() {
        eprintln!("No destination addresses found for {host}.");
        return ExitCode::from(1);
    }
    println!("Checking one TCP connection to {host}:{port} (2-second timeout per address)...");
    for address in addresses {
        match net::tcp_connect(&address, Duration::from_secs(2)) {
            Ok(_) => {
                println!("OPEN: TCP connection succeeded to {address}.");
                return ExitCode::SUCCESS;
            }
            Err(error) => println!("No connection to {address}: {error}"),
        }
    }
    eprintln!("Could not establish a TCP connection to {host}:{port}.");
    ExitCode::from(1)
}

fn inspect_ip_command(value: &str) -> ExitCode {
    let Ok(ip) = value.parse::<std::net::IpAddr>() else {
        eprintln!("Invalid IP address: '{value}'. Provide a plain IPv4 or IPv6 address.");
        return ExitCode::from(2);
    };
    println!("Address: {ip}");
    println!("Family: {}", if ip.is_ipv4() { "IPv4" } else { "IPv6" });
    println!("Loopback: {}", ip.is_loopback());
    println!("Private: {}", net::is_private_ip(ip));
    println!("Link-local: {}", net::is_link_local_ip(ip));
    println!("Multicast: {}", ip.is_multicast());
    println!("Unspecified: {}", ip.is_unspecified());
    match ip {
        std::net::IpAddr::V4(v4) => println!("Broadcast: {}", v4.is_broadcast()),
        std::net::IpAddr::V6(_) => println!("Broadcast: not applicable to IPv6"),
    }
    println!("Note: address classification does not establish reachability or authorization.");
    ExitCode::SUCCESS
}

fn cidr_command(value: &str) -> ExitCode {
    let Some((address, prefix_text)) = value.split_once('/') else {
        eprintln!("CIDR must use address/prefix notation, such as 192.0.2.0/24.");
        return ExitCode::from(2);
    };
    if prefix_text.contains('/') {
        eprintln!("CIDR contains more than one prefix separator.");
        return ExitCode::from(2);
    }
    let Ok(prefix) = prefix_text.parse::<u8>() else {
        eprintln!("CIDR prefix must be a valid number.");
        return ExitCode::from(2);
    };
    if let Ok(ip) = address.parse::<std::net::Ipv4Addr>() {
        if prefix > 32 { eprintln!("IPv4 prefix must be between 0 and 32."); return ExitCode::from(2); }
        let raw = u32::from(ip);
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        let network = raw & mask;
        let broadcast = network | !mask;
        let total = 1u128 << (32 - prefix);
        println!("IPv4 network: {}/{}", std::net::Ipv4Addr::from(network), prefix);
        println!("Netmask: {}", std::net::Ipv4Addr::from(mask));
        println!("First address: {}", std::net::Ipv4Addr::from(network));
        println!("Last address: {}", std::net::Ipv4Addr::from(broadcast));
        println!("Total addresses: {total}");
        println!("Usable host addresses (traditional subnet rule): {}", if prefix >= 31 { total } else { total.saturating_sub(2) });
        return ExitCode::SUCCESS;
    }
    if let Ok(ip) = address.parse::<std::net::Ipv6Addr>() {
        if prefix > 128 { eprintln!("IPv6 prefix must be between 0 and 128."); return ExitCode::from(2); }
        let raw = u128::from(ip);
        let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
        let network = raw & mask;
        let host_bits = 128 - prefix;
        let total = if host_bits == 128 { "2^128".to_string() } else { (1u128 << host_bits).to_string() };
        println!("IPv6 network: {}/{}", std::net::Ipv6Addr::from(network), prefix);
        println!("Network mask: {}", std::net::Ipv6Addr::from(mask));
        println!("First address: {}", std::net::Ipv6Addr::from(network));
        println!("Last address: {}", std::net::Ipv6Addr::from(network | !mask));
        println!("Total addresses: {total}");
        println!("Note: IPv6 subnet size is the full address count; no traditional broadcast/host subtraction is applied.");
        return ExitCode::SUCCESS;
    }
    eprintln!("Invalid IP address in CIDR: '{address}'.");
    ExitCode::from(2)
}

fn web_command(args: &[String]) -> ExitCode {
    match args {
        [action, host, port_text] if action == "headers" => {
            let port = match net::parse_tcp_port(port_text) {
                Some(port) => port,
                None => {
                    eprintln!("Invalid TCP port. Use a value from 1 through 65535.");
                    return ExitCode::from(2);
                }
            };
            if !require_authorized_target(host) {
                return ExitCode::from(3);
            }
            println!("INFERNEX passive HTTP security-header audit");
            println!("Target: {host}:{port}");
            println!("Mode: one HEAD request; no payloads; redirects are not followed.");
            println!("Note: plaintext HTTP only. HTTPS/TLS inspection is a separate planned engine.");
            let response = match web::inspect_http(host, port) {
                Ok(response) => response,
                Err(error) => {
                    eprintln!("HTTP inspection failed: {error}");
                    return ExitCode::from(1);
                }
            };
            println!("Observed response: {}", response.status_line);
            match web::audit_headers(host, port, &response) {
                Ok(report) => {
                    let counts = report.counts();
                    println!("Findings: {} total ({} medium, {} low, {} informational)",
                        counts.total, counts.medium, counts.low, counts.informational);
                    println!("{}", report.to_markdown());
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("Could not create audit findings: {error}");
                    ExitCode::from(1)
                }
            }
        }
        _ => {
            eprintln!("Usage: nex web headers <authorized-host> <port>");
            ExitCode::from(2)
        }
    }
}

fn audit_command(args: &[String]) -> ExitCode {
    match args {
        [action, target, output] if action == "template" => {
            let report = match audit::AuditReport::new("INFERNEX Security Audit", target.as_str()) {
                Ok(report) => report,
                Err(error) => {
                    eprintln!("Cannot create audit report: {error}");
                    return ExitCode::from(2);
                }
            };
            let mut file = match fs::OpenOptions::new().write(true).create_new(true).open(output) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    eprintln!("Refusing to overwrite existing report: {output}");
                    return ExitCode::from(1);
                }
                Err(error) => {
                    eprintln!("Cannot create report '{output}': {error}");
                    return ExitCode::from(1);
                }
            };
            if let Err(error) = file.write_all(report.to_markdown().as_bytes()) {
                eprintln!("Could not write report '{output}': {error}");
                return ExitCode::from(1);
            }
            println!("Created empty audit report for {target}: {output}");
            println!("No assessment was performed; add evidence-backed findings before sharing the report.");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Usage: nex audit template <target> <output.md>");
            ExitCode::from(2)
        }
    }
}

fn hash_command(args: &[String]) -> ExitCode {
    let algorithm = |name: &str| match name {
        "sha256" => Some(crypto::HashAlgorithm::Sha256),
        "sha512" => Some(crypto::HashAlgorithm::Sha512),
        _ => None,
    };

    match args {
        [name, path] => {
            let Some(algorithm) = algorithm(name) else {
                eprintln!("Unsupported hash algorithm '{name}'. Use sha256 or sha512.");
                return ExitCode::from(2);
            };
            match crypto::hash_file(path, algorithm) {
                Ok(digest) => { println!("{}  {}", digest, path); ExitCode::SUCCESS }
                Err(error) => { eprintln!("Cannot hash '{}': {}", path, error); ExitCode::FAILURE }
            }
        }
        [action, name, path, expected] if action == "verify" => {
            let Some(algorithm) = algorithm(name) else {
                eprintln!("Unsupported hash algorithm '{name}'. Use sha256 or sha512.");
                return ExitCode::from(2);
            };
            match crypto::verify_file(path, algorithm, expected) {
                Ok(true) => {
                    println!("OK: {name} matches for '{}'.", path);
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    match crypto::hash_file(path, algorithm) {
                        Ok(actual) => {
                            eprintln!("MISMATCH: expected {}, got {}", expected, actual);
                            ExitCode::from(1)
                        }
                        Err(error) => {
                            eprintln!("Cannot hash '{}': {}", path, error);
                            ExitCode::FAILURE
                        }
                    }
                }
                Err(error) => {
                    eprintln!("Cannot verify '{}': {}", path, error);
                    ExitCode::from(2)
                }
            }
        }
        _ => {
            eprintln!("Usage: nex hash <sha256|sha512> <file> | nex hash verify <sha256|sha512> <file> <expected-hex>");
            ExitCode::from(2)
        }
    }
}
fn config_command(args: &[String]) -> ExitCode {
    match args {
        [action] if action == "path" => {
            match config_path() {
                Some(path) => { println!("{}", path.display()); ExitCode::SUCCESS }
                None => { eprintln!("Cannot determine config directory on this system."); ExitCode::FAILURE }
            }
        }
        [action] if action == "show" => {
            let Some(path) = config_path() else {
                eprintln!("Cannot determine config directory on this system.");
                return ExitCode::FAILURE;
            };
            let contents = fs::read_to_string(&path).unwrap_or_default();
            let theme = contents.lines()
                .find_map(|line| {
                    let (key, value) = line.split_once('=')?;
                    if key.trim() == "theme" { Some(value.trim()) } else { None }
                })
                .unwrap_or("ember (default)");
            let alias_count = contents.lines()
                .filter(|line| line.split_once('=').map(|(key, _)| key.trim().starts_with("alias.")).unwrap_or(false))
                .count();
            println!("Config file: {}", path.display());
            println!("Theme: {theme}");
            println!("Saved aliases: {alias_count}");
            println!("Alias values are not displayed.");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Usage: nex config show | nex config path");
            ExitCode::from(2)
        }
    }
}

fn doctor() -> ExitCode {
    println!("INFERNEX diagnostics");
    println!("Core version: {VERSION}");
    println!("Operating system: {} ({})", env::consts::OS, env::consts::ARCH);
    println!("Config file: {}", config_path().map(|p| p.display().to_string()).unwrap_or_else(|| "unavailable".into()));
    println!("Color output: {}", if colors_enabled() { "enabled" } else { "disabled (NO_COLOR)" });
    let available = ENGINES.iter().filter(|engine| executable_available(engine.executable)).count();
    println!("Optional engines: {available}/{} detected on PATH", ENGINES.len());
    if available < ENGINES.len() {
        println!("Missing engines:");
        for engine in ENGINES.iter().filter(|engine| !executable_available(engine.executable)) {
            println!("  {:12} {}", engine.name, engine.upstream);
        }
    }
    println!("Diagnostics do not install software or modify system settings.");
    ExitCode::SUCCESS
}
fn engines_command(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        None => { println!("Supported integrations (not bundled):"); for e in ENGINES { println!("  {:12} [{}] {}", e.name, e.executable, e.description); } ExitCode::SUCCESS }
        Some("check") => {
            let mut missing = 0;
            for e in ENGINES {
                let found = executable_available(e.executable);
                println!("{} {:12} {}", if found { "[FOUND]" } else { "[MISSING]" }, e.name, e.executable);
                if !found { missing += 1; }
            }
            println!("\n{} available, {} missing.", ENGINES.len() - missing, missing);
            ExitCode::SUCCESS
        }
        Some("info") if args.len() == 2 => {
            let Some(engine) = ENGINES.iter().find(|e| e.name == args[1]) else {
                eprintln!("Unknown engine '{}'. Run 'nex engines'.", args[1]);
                return ExitCode::from(2);
            };
            println!("{} — {}", engine.name, engine.description);
            println!("Executable: {}", engine.executable);
            println!("Status: {}", if executable_available(engine.executable) { "available on PATH" } else { "not found on PATH" });
            println!("Official upstream: {}", engine.upstream);
            if engine.name == "nmap" {
                println!("Install: nex install nmap");
            } else {
                println!("Install guidance: nex install {}", engine.name);
            }
            ExitCode::SUCCESS
        }
        _ => { eprintln!("Usage: nex engines [check | info <engine>]"); ExitCode::from(2) }
    }
}
fn executable_path(exe: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        #[cfg(windows)]
        let candidates = vec![dir.join(format!("{exe}.exe")), dir.join(format!("{exe}.cmd")), dir.join(exe)];
        #[cfg(not(windows))]
        let candidates = vec![dir.join(exe)];
        if let Some(found) = candidates.into_iter().find(|candidate| candidate.is_file()) {
            return Some(found);
        }
    }

    // The official Windows Nmap installer commonly uses these locations.
    // Resolve the executable directly so Nmap still works if its installer
    // did not add the directory to PATH.
    #[cfg(windows)]
    if exe.eq_ignore_ascii_case("nmap") {
        for variable in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(root) = env::var_os(variable) {
                let candidate = PathBuf::from(root).join("Nmap").join("nmap.exe");
                if candidate.is_file() { return Some(candidate); }
            }
        }
    }
    None
}

fn executable_available(exe: &str) -> bool {
    executable_path(exe).is_some()
}
fn install_command(args: &[String]) -> ExitCode {
    if args.len() != 1 {
        eprintln!("Usage: nex install <engine>");
        return ExitCode::from(2);
    }
    let name = args[0].as_str();
    let Some(engine) = ENGINES.iter().find(|e| e.name == name) else {
        eprintln!("Unknown engine '{name}'. Run 'nex engines'.");
        return ExitCode::from(2);
    };
    if executable_available(engine.executable) {
        println!("{} is already available on PATH.", engine.name);
        return ExitCode::SUCCESS;
    }
    if engine.name == "nmap" {
        return install_nmap();
    }
    println!("Installation guidance for {} ({})", engine.name, engine.executable);
    println!("Official upstream: {}", engine.upstream);
    println!("INFERNEX does not yet automate installation of this engine.");
    println!("Use the upstream project's official source and review its license before installing.");
    println!("After installation, run 'nex engines check'.");
    ExitCode::SUCCESS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinuxPackageManager { Apt, Dnf, Yum, Pacman, Zypper }

fn detect_linux_package_manager() -> Option<LinuxPackageManager> {
    if executable_available("apt-get") { Some(LinuxPackageManager::Apt) }
    else if executable_available("dnf") { Some(LinuxPackageManager::Dnf) }
    else if executable_available("yum") { Some(LinuxPackageManager::Yum) }
    else if executable_available("pacman") { Some(LinuxPackageManager::Pacman) }
    else if executable_available("zypper") { Some(LinuxPackageManager::Zypper) }
    else { None }
}

fn linux_nmap_install_command(manager: LinuxPackageManager) -> (&'static str, &'static [&'static str]) {
    match manager {
        LinuxPackageManager::Apt => ("sudo", &["apt-get", "install", "-y", "nmap"]),
        LinuxPackageManager::Dnf => ("sudo", &["dnf", "install", "-y", "nmap"]),
        LinuxPackageManager::Yum => ("sudo", &["yum", "install", "-y", "nmap"]),
        LinuxPackageManager::Pacman => ("sudo", &["pacman", "-S", "--needed", "--noconfirm", "nmap"]),
        LinuxPackageManager::Zypper => ("sudo", &["zypper", "--non-interactive", "install", "nmap"]),
    }
}

fn install_nmap() -> ExitCode {
    #[cfg(windows)]
    {
        println!("Automatic Nmap installation is not enabled on Windows yet.");
        println!("Download the official Nmap installer from https://nmap.org/download.html");
        println!("Review the installer options, including Npcap, before proceeding.");
        return ExitCode::SUCCESS;
    }
    #[cfg(target_os = "linux")]
    {
        let Some(manager) = detect_linux_package_manager() else {
            eprintln!("No supported package manager found (apt-get, dnf, yum, pacman, zypper).");
            eprintln!("Install Nmap from https://nmap.org/download.html");
            return ExitCode::from(1);
        };
        let (program, args) = linux_nmap_install_command(manager);
        println!("INFERNEX is ready to request Nmap installation using {program} {}.", args.join(" "));
        println!("This will modify your system and may install additional dependencies.");
        println!("Only continue if you trust your configured package repositories.");
        print!("Type YES to authorize this package-manager operation: ");
        if io::stdout().flush().is_err() { return ExitCode::FAILURE; }
        let mut confirmation = String::new();
        if io::stdin().read_line(&mut confirmation).is_err() { return ExitCode::FAILURE; }
        if confirmation.trim() != "YES" {
            println!("Installation cancelled. No package manager was started.");
            return ExitCode::SUCCESS;
        }
        match Command::new(program).args(args).status() {
            Ok(status) if status.success() => {
                if executable_available("nmap") {
                    println!("Nmap installation completed and nmap is available on PATH.");
                    ExitCode::SUCCESS
                } else {
                    println!("Package manager completed. Open a new terminal or check PATH with 'nex engines check'.");
                    ExitCode::from(1)
                }
            }
            Ok(status) => {
                eprintln!("Package manager exited with status {}.", status.code().unwrap_or(1));
                ExitCode::from(status.code().unwrap_or(1).clamp(1, 255) as u8)
            }
            Err(error) => { eprintln!("Could not start package manager: {error}"); ExitCode::FAILURE }
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        println!("Automatic Nmap installation is supported only on Windows/Linux guidance and Linux package managers.");
        println!("Official upstream: https://nmap.org/download.html");
        ExitCode::SUCCESS
    }
}
fn theme_command(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("list") => { println!("ember\nspectrum\nmono"); ExitCode::SUCCESS }
        Some("set") if args.len() >= 2 => {
            let theme = args[1].to_lowercase();
            if !["ember", "spectrum", "mono"].contains(&theme.as_str()) { eprintln!("Unknown theme '{theme}'. Run 'nex theme list'."); return ExitCode::from(2); }
            let Some(path) = config_path() else { eprintln!("Cannot determine config directory."); return ExitCode::FAILURE; };
            if let Some(parent) = path.parent() { if let Err(e) = fs::create_dir_all(parent) { eprintln!("Cannot create config directory: {e}"); return ExitCode::FAILURE; } }
            if let Err(e) = set_config_value(&path, "theme", &theme) { eprintln!("Cannot save theme: {e}"); return ExitCode::FAILURE; }
            println!("Theme saved: {theme}"); ExitCode::SUCCESS
        }
        _ => { eprintln!("Usage: nex theme <list|set <name>>"); ExitCode::from(2) }
    }
}
fn alias_command(args: &[String]) -> ExitCode {
    match args {
        [action] if action == "list" => {
            let Some(path) = config_path() else { eprintln!("Cannot determine config directory."); return ExitCode::FAILURE; };
            let config = fs::read_to_string(path).unwrap_or_default();
            let mut found = false;
            for line in config.lines() {
                if let Some((key, value)) = line.split_once('=') {
                    if let Some(name) = key.strip_prefix("alias.") { println!("{name} = {value}"); found = true; }
                }
            }
            if !found { println!("No aliases configured."); }
            ExitCode::SUCCESS
        }
        [action, name] if action == "remove" => {
            if !valid_alias_name(name) { eprintln!("Invalid alias name."); return ExitCode::from(2); }
            let Some(path) = config_path() else { eprintln!("Cannot determine config directory."); return ExitCode::FAILURE; };
            if let Err(e) = remove_config_value(&path, &format!("alias.{name}")) { eprintln!("Cannot update config: {e}"); return ExitCode::FAILURE; }
            println!("Alias removed: {name}");
            ExitCode::SUCCESS
        }
        [action, name, command @ ..] if action == "add" && !command.is_empty() => {
            if !valid_alias_name(name) || is_builtin_command(name) { eprintln!("Invalid or reserved alias name."); return ExitCode::from(2); }
            let value = command.iter().map(|part| quote_token(part)).collect::<Vec<_>>().join(" ");
            if tokenize(&value).map(|v| v.is_empty()).unwrap_or(true) { eprintln!("Alias command is invalid."); return ExitCode::from(2); }
            let Some(path) = config_path() else { eprintln!("Cannot determine config directory."); return ExitCode::FAILURE; };
            if let Some(parent) = path.parent() { if let Err(e) = fs::create_dir_all(parent) { eprintln!("Cannot create config directory: {e}"); return ExitCode::FAILURE; } }
            if let Err(e) = set_config_value(&path, &format!("alias.{name}"), &value) { eprintln!("Cannot save alias: {e}"); return ExitCode::FAILURE; }
            println!("Alias saved: {name} = {value}");
            ExitCode::SUCCESS
        }
        _ => { eprintln!("Usage: nex alias list | nex alias add <name> <command> [args...] | nex alias remove <name>"); ExitCode::from(2) }
    }
}
fn alias_value(name: &str) -> Option<String> {
    let path = config_path()?;
    let config = fs::read_to_string(path).ok()?;
    config.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        if key.trim() == format!("alias.{name}") { Some(value.to_string()) } else { None }
    })
}
fn valid_alias_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 32 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}
fn is_builtin_command(name: &str) -> bool {
    matches!(name, "help" | "version" | "doctor" | "roadmap" | "audit" | "web" | "hash" | "net" | "theme" | "engines" | "install" | "update" | "alias" | "config" | "scope" | "exit" | "quit") || ENGINES.iter().any(|engine| engine.name == name)
}
fn remove_config_value(path: &std::path::Path, key: &str) -> io::Result<()> {
    let existing = fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = existing.lines().filter(|line| line.split_once('=').map(|(k, _)| k.trim() != key).unwrap_or(true)).collect();
    fs::write(path, if lines.is_empty() { String::new() } else { format!("{}\n", lines.join("\n")) })
}

fn set_config_value(path: &std::path::Path, key: &str, value: &str) -> io::Result<()> {
    let existing = fs::read_to_string(path).unwrap_or_default();
    let mut lines = Vec::new();
    let mut replaced = false;
    for line in existing.lines() {
        if line.split_once('=').map(|(k, _)| k.trim() == key).unwrap_or(false) {
            if !replaced { lines.push(format!("{key}={value}")); replaced = true; }
        } else { lines.push(line.to_string()); }
    }
    if !replaced { lines.push(format!("{key}={value}")); }
    fs::write(path, format!("{}\n", lines.join("\n")))
}
fn colors_enabled() -> bool {
    env::var_os("NO_COLOR").map(|value| !value.is_empty()).unwrap_or(true)
}

fn prompt_color() -> &'static str {
    if !colors_enabled() { return ""; }
    let theme = config_path()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|contents| contents.lines().find_map(|line| line.strip_prefix("theme=")).map(str::trim).map(str::to_owned));
    match theme.as_deref() {
        Some("spectrum") => "\x1b[38;5;45m",
        Some("mono") => "\x1b[38;5;250m",
        _ => "\x1b[38;5;208m",
    }
}

fn prompt_reset() -> &'static str {
    if colors_enabled() { "\x1b[0m" } else { "" }
}

// Encode one argument so the REPL tokenizer reconstructs it exactly.
fn quote_token(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    { env::var_os("APPDATA").map(|p| PathBuf::from(p).join("INFERNEX").join("config.ini")) }
    #[cfg(not(windows))]
    { env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).or_else(|| env::var_os("HOME").map(|p| PathBuf::from(p).join(".config"))).map(|p| p.join("infernex").join("config.ini")) }
}
fn run_engine(name: &str, args: &[String]) -> ExitCode {
    let Some(engine) = ENGINES.iter().find(|e| e.name == name) else { eprintln!("Unknown command or engine '{name}'. Run 'nex help' or 'nex engines'."); return ExitCode::from(2); };
    let Some(program) = executable_path(engine.executable) else {
        eprintln!("Engine '{}' is not installed or not discoverable. Run 'nex install {}'.", engine.name, engine.name);
        return ExitCode::from(127);
    };
    match Command::new(program).args(args).status() {
        Ok(s) => ExitCode::from(s.code().unwrap_or(1).clamp(0, 255) as u8),
        Err(e) if e.kind() == io::ErrorKind::NotFound => { eprintln!("Engine '{}' is not installed or not on PATH. Run 'nex install {}'.", engine.name, engine.name); ExitCode::from(127) }
        Err(e) => { eprintln!("Could not start {}: {e}", engine.name); ExitCode::FAILURE }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test] fn tokenizes_plain_args() { assert_eq!(tokenize("nmap -sV host").unwrap(), vec!["nmap", "-sV", "host"]); }
    #[test] fn tokenizes_quoted_args() { assert_eq!(tokenize("web --url \"https://example.test/a b\"").unwrap(), vec!["web", "--url", "https://example.test/a b"]); }
    #[test] fn rejects_unclosed_quote() { assert!(tokenize("nmap \"host").is_err()); }
    #[test] fn alias_argument_encoding_round_trips_spaces_and_windows_paths() {
        let original = vec!["nmap".to_string(), "-oN".to_string(), "report file.txt".to_string(), r#"C:\Users\Public\scan output.txt"#.to_string(), r#"say \"hello\""#.to_string()];
        let encoded = original.iter().map(|part| quote_token(part)).collect::<Vec<_>>().join(" ");
        assert_eq!(tokenize(&encoded).unwrap(), original);
    }
    #[test] fn preserves_windows_path_backslashes() { assert_eq!(tokenize(r#"hash sha256 C:\Users\Public\file.bin"#).unwrap(), vec!["hash", "sha256", r#"C:\Users\Public\file.bin"#]); }
    #[test] fn metasploit_alias_maps_to_console() { assert!(ENGINES.iter().any(|e| e.name == "metasploit" && e.executable == "msfconsole")); }
    #[test] fn linux_package_manager_commands_are_explicit_and_target_nmap() {
        assert_eq!(linux_nmap_install_command(LinuxPackageManager::Apt), ("sudo", &["apt-get", "install", "-y", "nmap"][..]));
        assert_eq!(linux_nmap_install_command(LinuxPackageManager::Dnf), ("sudo", &["dnf", "install", "-y", "nmap"][..]));
        assert_eq!(linux_nmap_install_command(LinuxPackageManager::Yum), ("sudo", &["yum", "install", "-y", "nmap"][..]));
        assert_eq!(linux_nmap_install_command(LinuxPackageManager::Pacman), ("sudo", &["pacman", "-S", "--needed", "--noconfirm", "nmap"][..]));
        assert_eq!(linux_nmap_install_command(LinuxPackageManager::Zypper), ("sudo", &["zypper", "--non-interactive", "install", "nmap"][..]));
    }
    #[test] fn ip_inspection_classifies_loopback_and_private_addresses() {
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let private: std::net::IpAddr = "192.168.1.10".parse().unwrap();
        let public_example: std::net::IpAddr = "203.0.113.10".parse().unwrap();
        assert!(loopback.is_loopback());
        assert!(net::is_private_ip(private));
        assert!(!net::is_private_ip(public_example));
    }
    #[test] fn ip_inspection_supports_ipv6_classification() {
        let loopback: std::net::IpAddr = "::1".parse().unwrap();
        let unique_local: std::net::IpAddr = "fd00::1".parse().unwrap();
        assert!(loopback.is_loopback());
        assert!(net::is_private_ip(unique_local));
    }
    #[test] fn ip_inspection_detects_ipv4_link_local() {
        let address: std::net::IpAddr = "169.254.10.20".parse().unwrap();
        assert!(net::is_link_local_ip(address));
    }
    #[test] fn ip_inspection_detects_ipv6_link_local_and_unique_local() {
        let link_local: std::net::IpAddr = "fe80::1".parse().unwrap();
        let unique_local: std::net::IpAddr = "fd12::1".parse().unwrap();
        assert!(net::is_link_local_ip(link_local));
        assert!(!net::is_link_local_ip(unique_local));
        assert!(net::is_private_ip(unique_local));
    }
    #[test] fn cidr_v4_calculates_network_boundaries() {
        let ip = std::net::Ipv4Addr::new(192, 0, 2, 17);
        let prefix = 24u8;
        let raw = u32::from(ip);
        let mask = u32::MAX << (32 - prefix);
        assert_eq!(std::net::Ipv4Addr::from(raw & mask).to_string(), "192.0.2.0");
        assert_eq!(std::net::Ipv4Addr::from((raw & mask) | !mask).to_string(), "192.0.2.255");
    }
    #[test] fn cidr_v6_calculates_network_boundaries() {
        let ip: std::net::Ipv6Addr = "2001:db8:abcd::1".parse().unwrap();
        let prefix = 32u8;
        let mask = u128::MAX << (128 - prefix);
        assert_eq!(std::net::Ipv6Addr::from(u128::from(ip) & mask).to_string(), "2001:db8::");
    }
    #[test] fn config_update_preserves_other_settings() {
        let path = env::temp_dir().join(format!("infernex-config-test-{}", std::process::id()));
        fs::write(&path, "theme=mono\naliases=true\n").unwrap();
        set_config_value(&path, "theme", "ember").unwrap();
        let saved = fs::read_to_string(&path).unwrap();
        assert!(saved.contains("theme=ember"));
        assert!(saved.contains("aliases=true"));
        fs::remove_file(path).unwrap();
    }
}
