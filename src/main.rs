#![forbid(unsafe_code)]
//! sigmaos-system-cleaner — junk/cache scanner + safe cleaner CLI.
//!
//! commands:
//!   scan [--json]              list junk items by reclaimable size
//!   clean <id|path> --yes      delete one item (requires --yes)
//!        [--allow-system]      permit Safety::System items (needs root)
//!   rules                      list built-in scan rules
//!   status                     environment diagnostics
//!   doctor                     environment check

use sigmaos_system_cleaner_lib as cleaner;
use std::io::Write;

fn usage() -> ! {
    eprintln!(
        "usage: sigmaos-system-cleaner <command>\n\
         \n\
         commands:\n\
         \x20 scan [--json]                  scan junk locations, biggest first\n\
         \x20 clean <id|path> --yes          delete an item (destructive)\n\
         \x20     --allow-system             allow Safety::System items\n\
         \x20 rules                          list built-in rules\n\
         \x20 status                         environment diagnostics\n\
         \x20 doctor                         environment check"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let code = match args[0].as_str() {
        "scan" => cmd_scan(&args[1..]),
        "clean" => cmd_clean(&args[1..]),
        "rules" => cmd_rules(),
        "status" => cmd_status(),
        "doctor" => cmd_doctor(),
        "-h" | "--help" | "help" => usage(),
        other => {
            eprintln!("sigmaos-system-cleaner: unknown command '{other}'");
            usage();
        }
    };
    std::process::exit(code);
}

fn cmd_scan(args: &[String]) -> i32 {
    let json = args.iter().any(|a| a == "--json");
    let items = cleaner::scan();
    if items.is_empty() {
        println!("no junk locations found");
        return 0;
    }
    if json {
        println!("[");
        for (i, it) in items.iter().enumerate() {
            let comma = if i + 1 < items.len() { "," } else { "" };
            println!(
                "  {{\"id\":\"{}\",\"description\":\"{}\",\"path\":\"{}\",\"size_bytes\":{},\"entries\":{},\"safety\":\"{:?}\"}}{}",
                it.id,
                it.description.replace('"', "'"),
                it.path.display(),
                it.size_bytes,
                it.entries,
                it.safety,
                comma
            );
        }
        println!("]");
        return 0;
    }
    println!("{:<22} {:>10} {:<8} PATH", "ITEM", "SIZE", "SAFETY");
    for it in &items {
        println!(
            "{:<22} {:>10} {:<8} {}",
            it.id,
            cleaner::human_bytes(it.size_bytes),
            format!("{:?}", it.safety),
            it.path.display()
        );
    }
    println!("--");
    println!(
        "total reclaimable: {} across {} item(s)",
        cleaner::human_bytes(cleaner::total_reclaimable(&items)),
        items.len()
    );
    0
}

fn cmd_clean(args: &[String]) -> i32 {
    let mut yes = false;
    let mut allow_system = false;
    let mut key: Option<String> = None;
    for a in args {
        match a.as_str() {
            "--yes" => yes = true,
            "--allow-system" => allow_system = true,
            _ => key = Some(a.clone()),
        }
    }
    let Some(key) = key else { usage() };
    let items = cleaner::scan();
    let Some(item) = cleaner::find_item(&items, &key) else {
        eprintln!("sigmaos-system-cleaner: no scanned item matches '{key}' (run 'scan' first)");
        return 1;
    };
    if !yes {
        eprintln!(
            "sigmaos-system-cleaner: refusing to delete {} ({}) without --yes",
            item.path.display(),
            cleaner::human_bytes(item.size_bytes)
        );
        return 1;
    }
    eprintln!(
        "deleting {} ({}, {} entries)",
        item.path.display(),
        cleaner::human_bytes(item.size_bytes),
        item.entries
    );
    match cleaner::clean(item, true, allow_system) {
        Ok(freed) => {
            println!("freed {}", cleaner::human_bytes(freed));
            0
        }
        Err(e) => {
            eprintln!("sigmaos-system-cleaner: {e}");
            1
        }
    }
}

fn cmd_rules() -> i32 {
    println!("{:<22} {:<8} {:<6} DESCRIPTION", "ID", "SAFETY", "AGE(d)");
    for (id, safety, age, desc) in cleaner::rules_meta() {
        let age_str = if age == 0 {
            "-".to_string()
        } else {
            age.to_string()
        };
        println!("{id:<22} {:<8} {age_str:<6} {desc}", format!("{safety:?}"));
    }
    0
}

fn cmd_status() -> i32 {
    let home = std::env::var("SIGMAOS_HOME")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| "?".into());
    let tmp = std::env::var("SIGMAOS_TMPDIR")
        .or_else(|_| std::env::var("TMPDIR"))
        .unwrap_or_else(|_| "/tmp".into());
    println!("home: {}", home);
    println!("tmpdir: {}", tmp);
    let items = cleaner::scan();
    println!("junk locations found: {}", items.len());
    0
}

fn cmd_doctor() -> i32 {
    let mut ok = true;
    let home_ok = std::env::var("SIGMAOS_HOME")
        .or_else(|_| std::env::var("HOME"))
        .map(|h| std::path::Path::new(&h).is_dir())
        .unwrap_or(false);
    println!(
        "[{}] home directory resolvable",
        if home_ok {
            "ok"
        } else {
            ok = false;
            "FAIL"
        }
    );
    let items = cleaner::scan();
    println!("[ok] scan completed: {} item(s)", items.len());
    let _ = std::io::stderr().flush();
    if ok {
        0
    } else {
        1
    }
}
