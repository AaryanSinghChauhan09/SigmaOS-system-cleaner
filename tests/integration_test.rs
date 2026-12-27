//! Integration tests for sigmaos-system-cleaner.

use sigmaos_system_cleaner_lib as cleaner;
use std::fs;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    saved: Vec<(&'static str, Option<String>)>,
}
impl EnvGuard {
    fn set(vars: &[(&'static str, &str)]) -> Self {
        let saved = vars
            .iter()
            .map(|(k, _)| (*k, std::env::var(k).ok()))
            .collect();
        for (k, v) in vars {
            std::env::set_var(k, v);
        }
        EnvGuard { saved }
    }
}
impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, v) in &self.saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

#[test]
fn scan_finds_fixture_junk() {
    let _g = ENV_LOCK.lock().unwrap();
    let home = tempfile::tempdir().unwrap();
    // Create a fake thumbnail cache with content.
    let thumbs = home.path().join(".cache/thumbnails/large");
    fs::create_dir_all(&thumbs).unwrap();
    fs::write(thumbs.join("a.png"), vec![0u8; 500]).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let _env = EnvGuard::set(&[
        ("SIGMAOS_HOME", home.path().to_str().unwrap()),
        ("SIGMAOS_TMPDIR", tmp.path().to_str().unwrap()),
    ]);
    let items = cleaner::scan();
    let thumbs_item = items.iter().find(|i| i.id == "thumbs");
    assert!(thumbs_item.is_some(), "thumbs rule should find fixture");
    assert_eq!(thumbs_item.unwrap().size_bytes, 500);
    assert_eq!(thumbs_item.unwrap().safety, cleaner::Safety::Safe);
    // tmp-old requires files >7d old; empty tmp dir → not listed or zero.
    assert!(cleaner::total_reclaimable(&items) >= 500);
}

#[test]
fn scan_skips_missing_locations() {
    let _g = ENV_LOCK.lock().unwrap();
    let home = tempfile::tempdir().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let _env = EnvGuard::set(&[
        ("SIGMAOS_HOME", home.path().to_str().unwrap()),
        ("SIGMAOS_TMPDIR", tmp.path().to_str().unwrap()),
    ]);
    // No .cache etc → only possibly system dirs (which may not exist in CI).
    let items = cleaner::scan();
    assert!(!items.iter().any(|i| i.id == "thumbs"));
}

#[test]
fn find_item_by_id_and_path() {
    let items = vec![cleaner::JunkItem {
        id: "x".into(),
        description: "d".into(),
        path: "/tmp/x".into(),
        size_bytes: 1,
        entries: 1,
        safety: cleaner::Safety::Safe,
    }];
    assert!(cleaner::find_item(&items, "x").is_some());
    assert!(cleaner::find_item(&items, "/tmp/x").is_some());
    assert!(cleaner::find_item(&items, "nope").is_none());
}

#[test]
fn human_bytes_smoke() {
    assert_eq!(cleaner::human_bytes(0), "0 B");
    assert_eq!(cleaner::human_bytes(1024), "1.0 KiB");
    assert_eq!(cleaner::human_bytes(5 * 1024 * 1024), "5.0 MiB");
}
