#![windows_subsystem = "windows"]
//! Holdfast: an original open source antivirus for Windows.
mod amsi;
mod clam;
mod driver;
mod engine;
mod firewall;
mod guard;
mod install;
mod notifications;
mod optimize;
mod privacy;
mod quarantine;
mod release;
mod rollback;
mod scan;
mod service;
mod store;
mod tray;
mod ui;
mod update;
mod vault;
mod vpn;
mod web;
mod win;

use engine::{Engine, Finding, Level};
use std::collections::HashSet;
use std::io;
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
  holdfast privacy              list apps that used the camera or microphone (Unix time of last use)
  holdfast updates              list installed apps with updates waiting (winget)
  holdfast install              install for this account, start protection now and at sign-in
  holdfast uninstall            remove the program, shortcut and sign-in entry (keeps vault and quarantine)
  holdfast version              print this program's version
  holdfast app-update [install] check for a signed newer version, and install it
  holdfast release-key <path>   maintainers: make the release signing key (on an offline drive)
  holdfast release-sign <key> <folder> <version>  maintainers: sign a release
  holdfast test-alert           show a harmless alert to check that pop-ups reach this desktop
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
        "privacy" => report(privacy::access().map(|found| {
            if found.is_empty() {
                println!("No app has used the camera or microphone on this account.");
            }
            for a in found {
                println!("{:10} {:6} {}  {}", a.device, if a.in_use { "IN USE" } else { "" }, a.last_used, a.app);
            }
        })),
        "updates" => report(privacy::updates().map(|found| {
            println!("{} app(s) have updates waiting", found.len());
            for u in found {
                println!("{}  {} -> {}  ({})", u.name, u.installed, u.available, u.id);
            }
        })),
        "install" => {
            // An update hands over with --after <pid>: the old program must exit before it can be replaced.
            if let [flag, pid] = rest
                && flag == "--after"
                && let Ok(pid) = pid.parse()
            {
                release::wait_for_exit(pid);
            }
            let done = guard::turn_on();
            if done.is_ok() && !rest.is_empty() {
                // After an update, reopen the app the user was in.
                let _ = std::process::Command::new(store::data_dir().join("Holdfast.exe")).spawn();
            }
            report(done.map(|()| println!("Holdfast is installed for this account and protection is on.")))
        }
        "version" => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "app-update" => report(release::check().and_then(|found| match found {
            None => Ok(println!("Holdfast {} is the latest version.", env!("CARGO_PKG_VERSION"))),
            Some(m) if rest.first().is_some_and(|a| a == "install") => {
                release::install(&m, std::process::id())?;
                Ok(println!("Holdfast {} is verified and installing. Protection restarts in a few seconds.", m.version))
            }
            Some(m) => Ok(println!("Holdfast {} is available. Run holdfast app-update install to install it.", m.version)),
        })),
        "release-key" => match rest {
            [path] => report(release::new_key(std::path::Path::new(path)).map(|public| {
                println!("Release key created. Put this public key in RELEASE_KEY in src/release.rs:\n{public}");
            })),
            _ => report(Err("use holdfast release-key <path on the offline drive>".into())),
        },
        "release-sign" => match rest {
            [key, dir, version] => report(release::sign(std::path::Path::new(key), std::path::Path::new(dir), version).map(|s| println!("{s}"))),
            _ => report(Err("use holdfast release-sign <key file> <folder with holdfast.exe> <version>".into())),
        },
        "uninstall" => {
            let result = install::uninstall();
            // Windows' installed-apps list starts this without a console, so the outcome needs a window there.
            if unsafe { windows_sys::Win32::System::Console::GetConsoleWindow() }.is_null() {
                let text = win::wide(result.as_ref().map_or_else(|e| format!("Holdfast was not uninstalled: {e}."), Clone::clone));
                unsafe { windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(std::ptr::null_mut(), text.as_ptr(), win::wide("Holdfast").as_ptr(), 0) };
            }
            report(result.map(|s| println!("{s}")))
        }
        "test-alert" => report(notifications::test().map(|()| println!("Alert sent. If no pop-up appeared, check Focus assist and Holdfast in Windows notification settings."))),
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

/// Quarantines a file at the user's request, unless they trust it or the list that would tell could not be read.
fn quarantine_untrusted(f: &Finding, trusted: &io::Result<HashSet<store::Hash>>) -> Result<(), String> {
    match trusted {
        Ok(list) if list.contains(&f.sha256) => Err("you trust this file, so it was left in place".into()),
        Ok(_) => quarantine::add(f).map_err(|e| e.to_string()),
        Err(e) => {
            let why = format!("the list of files you trust could not be read: {e}");
            store::log_event("warning", format!("Threat NOT removed: {} ({}): {why}", f.path.display(), f.threat));
            Err(why)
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
    let removing = flags.iter().any(|f| *f == "--quarantine") && findings.iter().any(|f| f.level == Level::Malicious);
    let trusted = removing.then(guard::trusted_files);
    for f in findings.iter() {
        let level = if f.level == Level::Malicious { "THREAT    " } else { "SUSPICIOUS" };
        println!("{level} {}  {}", f.path.display(), f.threat);
        if f.level == Level::Malicious && let Some(trusted) = &trusted {
            match quarantine_untrusted(f, trusted) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_with_quarantine_leaves_threats_in_place_without_the_list_of_trusted_files() {
        use std::os::windows::fs::OpenOptionsExt;
        const CHILD: &str = "HOLDFAST_CLI_TRUST_TEST";
        // The data folder comes from the environment, which all tests share, so this one runs again as its own process.
        let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
            let root = std::env::temp_dir().join(format!("hf-cli-trust-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap();
            let done = win::hidden(std::env::current_exe().unwrap())
                .args(["--exact", "tests::scan_with_quarantine_leaves_threats_in_place_without_the_list_of_trusted_files"])
                .env(CHILD, &root).env("HOLDFAST_DATA", root.join("data"))
                .output().unwrap();
            std::fs::remove_dir_all(&root).unwrap();
            assert!(done.status.success(), "{}{}", String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
            return;
        };
        let path = root.join("sample.txt");
        std::fs::write(&path, "harmless").unwrap();
        let sha256 = <sha2::Sha256 as sha2::Digest>::digest(b"harmless").into();
        store::add_hashes("bad-hashes.txt", [sha256]).unwrap();
        store::add_hashes("allowed.txt", [sha256]).unwrap();
        let list = store::data_dir().join("allowed.txt");
        let scan = || scan_command("scan", &[path.display().to_string(), "--quarantine".into()]);
        let logged = || store::recent_events(100).iter().filter(|e| e.text.contains("Threat NOT removed")).count();

        // Another program has it open and shares nothing.
        let held = std::fs::OpenOptions::new().read(true).share_mode(0).open(&list).unwrap();
        let _ = scan();
        assert!(path.exists(), "a trusted file was moved while the list was locked");
        assert_eq!((logged(), quarantine::list().len()), (1, 0));
        drop(held);
        std::fs::remove_file(&list).unwrap();
        let _ = scan();
        assert!(!path.exists(), "a missing list trusts nothing");
        assert_eq!((logged(), quarantine::list().len()), (1, 1));
    }
}
