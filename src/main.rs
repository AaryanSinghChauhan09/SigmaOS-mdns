#![forbid(unsafe_code)]
//! SigmaOS-mdns — mDNS service discovery via avahi.
//!
//! Commands:
//!   browse TYPE [TYPE...]     Browse service types (default common set)
//!   all                       Browse common service types
//!   resolve NAME              Resolve hostname → addresses
//!   resolve -a ADDRESS        Reverse-resolve address → hostnames
//!   publish NAME TYPE PORT    Advertise a service (avahi-publish)
//!
//! Env: SIGMAOS_AVAHI_BROWSE, SIGMAOS_AVAHI_RESOLVE, SIGMAOS_AVAHI_PUBLISH,
//! SIGMAOS_MDNS_BROWSE_SECS.

use std::process::ExitCode;

use mdns::{validate_service_type, Mdns};

const COMMON_TYPES: &[&str] = &[
    "_http._tcp",
    "_https._tcp",
    "_ssh._tcp",
    "_smb._tcp",
    "_ipp._tcp",
    "_printer._tcp",
    "_googlecast._tcp",
    "_spotify-connect._tcp",
    "_rdp._tcp",
    "_afpovertcp._tcp",
];

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("sigmaos-mdns: {msg}");
    ExitCode::FAILURE
}

const USAGE: &str = "usage: sigmaos-mdns <command>\n\
         \n\
         commands:\n\
         \x20 browse TYPE [TYPE...]\n\
         \x20 all\n\
         \x20 resolve NAME\n\
         \x20 resolve -a ADDRESS\n\
         \x20 publish NAME TYPE PORT";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn help() -> ! {
    println!("{USAGE}");
    std::process::exit(0);
}

fn print_services(svcs: &[mdns::MdnsService]) {
    for s in svcs {
        println!(
            "{} {} {} {}{}",
            s.service_type,
            s.name,
            s.host,
            s.address,
            if s.port > 0 {
                format!(":{}", s.port)
            } else {
                String::new()
            }
        );
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        help();
    }
    let m = Mdns::new();
    match args[0].as_str() {
        "browse" => {
            if args.len() < 2 {
                usage();
            }
            let mut all = Vec::new();
            for t in &args[1..] {
                if !validate_service_type(t) {
                    return fail(format_args!("invalid service type {t:?}"));
                }
                match m.browse(t) {
                    Ok(mut svcs) => all.append(&mut svcs),
                    Err(e) => return fail(e),
                }
            }
            print_services(&all);
            ExitCode::SUCCESS
        }
        "all" => match m.browse_all(COMMON_TYPES) {
            Ok(svcs) => {
                print_services(&svcs);
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        "resolve" => {
            let Some(target) = args.get(1) else { usage() };
            if target == "-a" {
                let Some(addr) = args.get(2) else { usage() };
                match m.resolve_address(addr) {
                    Ok(names) => {
                        for n in names {
                            println!("{n}");
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(e),
                }
            } else {
                match m.resolve_name(target) {
                    Ok(addrs) => {
                        for a in addrs {
                            println!("{a}");
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(e),
                }
            }
        }
        "publish" => {
            let (Some(name), Some(ty), Some(port)) = (args.get(1), args.get(2), args.get(3)) else {
                usage()
            };
            let port: u16 = match port.parse() {
                Ok(p) => p,
                Err(_) => return fail(format_args!("invalid port {port:?}")),
            };
            match m.publish(name, ty, port) {
                Ok(()) => {
                    println!("publishing {name} {ty} :{port}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        _ => usage(),
    }
}
