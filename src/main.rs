#![windows_subsystem = "windows"]
//! Holdfast: an original open source antivirus for Windows.
mod amsi;
mod clam;
mod driver;
mod engine;
mod firewall;
mod guard;
mod optimize;
mod quarantine;
mod rollback;
mod scan;
mod service;
mod store;
mod ui;
mod update;
mod vault;
mod vpn;
mod web;
mod win;

use engine::{Engine, Level};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering::Relaxed;

const HELP: &str = "Holdfast antivirus

  holdfast                      open the app
  holdfast scan <path>...       scan files or folders (reports only)
      --quarantine              also move confirmed threats to quarantine
      --fresh                   ignore results remembered from earlier scans
  holdfast quick                scan the places malware usually lands (reports only)
  holdfast update               download the latest detection rules
  holdfast install-clamav       add the ClamAV engine
  holdfast add-hashes <file>    import SHA-256 hashes of known malware (text or CSV)
  holdfast quarantine           list quarantined files
  holdfast restore <id>         put a quarantined file back and trust it
  holdfast quarantine --service     list what the Windows service quarantined (needs admin)
  holdfast restore --service <id>   put one of those back, or all of them with --all (needs admin)
  holdfast test-file <path>     write a harmless file that Holdfast treats as a threat
  holdfast guard                run background protection until stopped
  holdfast install-service      run protection as a Windows service that only an administrator can stop
  holdfast uninstall-service    remove that service
  holdfast vpn import <file>    set up the VPN from a WireGuard configuration file
  holdfast vpn connect          turn the VPN on (needs WireGuard for Windows)
  holdfast vpn disconnect       turn the VPN off
  holdfast vpn status           show whether the VPN is on
  holdfast web enable           block malicious/phishing domains across browsers (needs admin)
  holdfast web disable          turn off system-wide Web Shield and restore DNS
  holdfast web status           show Web Shield status
  holdfast amsi install         enable in-memory script blocking (needs admin)
  holdfast amsi uninstall       remove the AMSI script shield
  holdfast amsi status          show AMSI script shield status
  holdfast driver status        show Stage 3 kernel minifilter status
  holdfast firewall list        list programs blocked by Holdfast in Windows Firewall
  holdfast firewall unblock <path>  remove Holdfast firewall rules for a program
  holdfast firewall clear       remove all Holdfast firewall rules
  holdfast rollback list        list Windows shadow copy snapshots
  holdfast rollback snapshot    create a new shadow copy snapshot (needs admin)
  holdfast rollback restore <id> <path>  restore files from a snapshot
  holdfast vault create         set up the password vault (asks for a master passphrase)
  holdfast vault status         show whether the password vault is set up
  holdfast vault list           list what is in the vault, without the passwords
  holdfast vault add <title> <username> [url]  store a password, or generate one
  holdfast vault generate [length]  make a random password
      The passphrase can also come from standard input or HOLDFAST_VAULT_PASS.
  holdfast optimize scan        show how many old temporary files can go
  holdfast optimize clean       remove temporary files untouched for a day
  holdfast optimize startup     list programs that start at sign-in
  holdfast optimize startup disable <name>  stop one of yours from starting (undo with enable)

Scan exit codes: 0 complete with no findings, 1 findings (even if incomplete), 2 incomplete or error";

const SERVICE_QUARANTINE: &str = "The Windows service keeps what it quarantined separately. As administrator, \
    \"holdfast quarantine --service\" lists it and \"holdfast restore --service <id>\" or \"--all\" puts it back.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return report(ui::run());
    }
    // A windowed .exe has no console of its own. This borrows the terminal that started it.
    unsafe { windows_sys::Win32::System::Console::AttachConsole(u32::MAX) };
    win::keep_output_private();
    let rest = &args[1..];
    match args[0].as_str() {
        "scan" | "quick" => scan_command(&args[0], rest),
        "update" => report(update::run().map(|s| println!("{s}"))),
        "install-clamav" => report(clam::install(&|s| println!("{s}..."))),
        "guard" => {
            let result = guard::run();
            if let Err(e) = &result {
                store::log_event("warning", format!("Protection stopped: {e}"));
            }
            report(result)
        }
        "install-service" | "uninstall-service" => report(service::command(&args[0], rest).map(|s| {
            println!("{s}");
            if args[0] == "uninstall-service" {
                println!("{SERVICE_QUARANTINE}");
            }
        })),
        "vpn" => report(vpn::command(rest).map(|s| println!("{s}"))),
        "web" => report(web::command(rest).map(|s| println!("{s}"))),
        "amsi" => report(amsi::command(rest).map(|s| println!("{s}"))),
        "driver" => report(match rest.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["status"] | [] => {
                println!("{}", driver::status());
                Ok(())
            }
            _ => Err("use holdfast driver status".into()),
        }),
        "firewall" => report(firewall::command(rest).map(|s| println!("{s}"))),
        "rollback" => report(rollback::command(rest).map(|s| println!("{s}"))),
        "vault" => report(vault::command(rest).map(|s| println!("{s}"))),
        "optimize" => report(optimize::command(rest).map(|s| println!("{s}"))),
        // Started by Windows only, so it is not in the help.
        "service" => report(service::run()),
        "add-hashes" if rest.len() == 1 => report((|| {
            let text = std::fs::read_to_string(&rest[0]).map_err(|e| e.to_string())?;
            let new = store::parse_hashes(&text);
            println!("{} hashes read", new.len());
            let total = store::add_hashes("bad-hashes.txt", new).map_err(|e| e.to_string())?;
            println!("{total} in the list");
            Ok(())
        })()),
        "quarantine" if rest == ["--service"] => report(quarantine::in_service(&["list"]).map(|s| println!("{s}"))),
        "quarantine" => {
            let items = quarantine::list();
            for i in &items {
                println!("{}  {}  {}", i.id, i.threat, i.path.display());
            }
            if let Some(unlisted) = quarantine::unlisted(items.len()) {
                eprintln!("{unlisted}");
            }
            if service::is_installed() {
                eprintln!("{SERVICE_QUARANTINE}");
            }
            ExitCode::SUCCESS
        }
        "restore" if rest.len() == 2 && rest[0] == "--service" => {
            report(quarantine::in_service(&["restore", &rest[1]]).map(|s| println!("{s}")))
        }
        // Started by the scheduled task of the two commands above only, so it is not in the help.
        "service-quarantine" => report(quarantine::answer_admin(rest)),
        "restore" if rest.len() == 1 => {
            let item = quarantine::list().into_iter().find(|i| i.id == rest[0]);
            report(item.ok_or(format!("no such item in your quarantine. {SERVICE_QUARANTINE}")).and_then(|i| quarantine::restore(&i).map_err(|e| e.to_string())))
        }
        "test-file" if rest.len() == 1 => {
            let new = std::fs::OpenOptions::new().write(true).create_new(true).open(&rest[0]);
            let write = |mut f: std::fs::File| std::io::Write::write_all(&mut f, engine::test_file_content().as_bytes());
            report(new.and_then(write).map_err(|e| e.to_string()))
        }
        "help" | "--help" | "-h" => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{HELP}");
            ExitCode::from(2)
        }
    }
}

fn report(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::from(2)
        }
    }
}

fn scan_command(kind: &str, args: &[String]) -> ExitCode {
    let (flags, paths): (Vec<_>, Vec<_>) = args.iter().partition(|a| a.starts_with("--"));
    if let Some(bad) = flags.iter().find(|f| !["--quarantine", "--fresh"].contains(&f.as_str())) {
        return report(Err(format!("unknown option {bad}")));
    }
    let targets: Vec<PathBuf> =
        if kind == "quick" { scan::quick_targets() } else { paths.iter().map(PathBuf::from).collect() };
    if targets.is_empty() {
        return report(Err("nothing to scan".into()));
    }
    if let Some(missing) = targets.iter().find(|t| !t.exists()) {
        return report(Err(format!("{} does not exist", missing.display())));
    }
    if let Err(e) = clam::start() {
        eprintln!("Warning: {e}");
    }
    let engine = Engine::load();
    println!("{} rules, ClamAV {}", engine.rule_count, if engine.use_clam { "on" } else { "off" });
    let p = scan::Progress::default();
    let began = std::time::Instant::now();
    scan::run(&engine, &targets, kind == "quick", !flags.iter().any(|f| *f == "--fresh"), &p);
    let summary = p.summary(&engine);
    let findings = p.findings.lock().unwrap();
    for f in findings.iter() {
        let level = if f.level == Level::Malicious { "THREAT    " } else { "SUSPICIOUS" };
        println!("{level} {}  {}", f.path.display(), f.threat);
        if f.level == Level::Malicious && flags.iter().any(|f| *f == "--quarantine") {
            match quarantine::add(f) {
                Ok(()) => println!("           moved to quarantine"),
                Err(e) => println!("           NOT removed: {e}"),
            }
        }
    }
    let reasons = p.reasons.lock().unwrap();
    for (path, why) in reasons.iter() {
        println!("UNCHECKED  {}  {why}", path.display());
    }
    println!(
        "{} scanned, {} unchanged, {} not fully checked, {} online-only, {} found, {:.1}s",
        p.scanned.load(Relaxed), p.cached.load(Relaxed), p.incomplete.load(Relaxed), p.cloud_only.load(Relaxed),
        findings.len(), began.elapsed().as_secs_f32()
    );
    if !summary.gaps.is_empty() {
        eprintln!("Scan incomplete. {}", summary.gaps.join(" "));
    }
    ExitCode::from(if summary.found > 0 { 1 } else if !summary.gaps.is_empty() { 2 } else { 0 })
}
