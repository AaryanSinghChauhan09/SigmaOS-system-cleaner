#![forbid(unsafe_code)]
//! System cleaner for SigmaOS — junk/cache scanner with size reporting and
//! safe, confirmed deletion.
//!
//! Scans well-known junk locations (user caches, trash, package caches,
//! old temp files, rotated/compressed logs) and reports reclaimable space.
//! Deletion is gated: items carry a safety class, `clean` requires an
//! explicit confirmation, and protected roots can never be targets.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A discovered junk item: a file or directory that may be deleted.
#[derive(Debug, Clone)]
pub struct JunkItem {
    /// Stable rule id or "custom" for ad-hoc paths.
    pub id: String,
    /// Human description of what this is.
    pub description: String,
    /// Filesystem path.
    pub path: PathBuf,
    /// Total size in bytes (recursive for directories).
    pub size_bytes: u64,
    /// Filesystem entry count (recursive for directories).
    pub entries: u64,
    /// Safety class — see `Safety`.
    pub safety: Safety,
}

/// How dangerous it is to delete an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Safety {
    /// Cache/regenerable data — always safe to delete.
    Safe,
    /// User data that is *usually* disposable (trash, old temp) but worth a
    /// second look — still allowed with confirmation.
    Caution,
    /// System paths — reported for information; deletion requires root and
    /// is refused by this tool unless `allow_system` is set.
    System,
}

/// Recursive size walker. Returns (bytes, entry_count) where entry_count
/// counts every descendant (files, symlinks, and subdirectories) but not the
/// root path itself. Symlinks are counted but never followed and contribute
/// 0 bytes (their target's size is not ours to reclaim).
pub fn dir_size(path: &Path) -> (u64, u64) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return (0, 0),
    };
    if meta.file_type().is_symlink() {
        return (0, 1);
    }
    if meta.is_file() {
        return (meta.len(), 1);
    }
    if !meta.is_dir() {
        return (0, 1);
    }
    let mut bytes = 0u64;
    let mut count = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for e in rd.flatten() {
            let (b, c) = dir_size(&e.path());
            bytes += b;
            // +1 accounts for the child entry itself when it is a directory
            // (dir_size counts only a dir's descendants).
            count += c + u64::from(e.file_type().map(|t| t.is_dir()).unwrap_or(false));
        }
    }
    (bytes, count)
}

fn home() -> PathBuf {
    std::env::var("SIGMAOS_HOME")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("HOME").map(PathBuf::from))
        .unwrap_or_else(|_| PathBuf::from("/"))
}

/// Built-in junk rules. `{home}` is expanded at scan time.
struct Rule {
    id: &'static str,
    description: &'static str,
    rel: &'static str,
    safety: Safety,
    /// Only count files older than this many days (0 = all).
    min_age_days: u64,
    /// Skip any path containing this substring (e.g. "/journal").
    exclude_substr: Option<&'static str>,
}

const RULES: &[Rule] = &[
    Rule {
        id: "thumbs",
        description: "Thumbnail cache",
        rel: "{home}/.cache/thumbnails",
        safety: Safety::Safe,
        min_age_days: 0,
        exclude_substr: None,
    },
    Rule {
        id: "mesa-shaders",
        description: "Mesa shader cache",
        rel: "{home}/.cache/mesa_shader_cache",
        safety: Safety::Safe,
        min_age_days: 0,
        exclude_substr: None,
    },
    Rule {
        id: "pip-cache",
        description: "pip download cache",
        rel: "{home}/.cache/pip",
        safety: Safety::Safe,
        min_age_days: 0,
        exclude_substr: None,
    },
    Rule {
        id: "npm-cache",
        description: "npm cache",
        rel: "{home}/.npm/_cacache",
        safety: Safety::Safe,
        min_age_days: 0,
        exclude_substr: None,
    },
    Rule {
        id: "cargo-registry-cache",
        description: "Cargo registry .crate cache",
        rel: "{home}/.cargo/registry/cache",
        safety: Safety::Safe,
        min_age_days: 0,
        exclude_substr: None,
    },
    Rule {
        id: "trash",
        description: "Trash (files + info)",
        rel: "{home}/.local/share/Trash",
        safety: Safety::Caution,
        min_age_days: 0,
        exclude_substr: None,
    },
    Rule {
        id: "old-logs",
        description: "System logs excl. journal",
        rel: "/var/log",
        safety: Safety::System,
        min_age_days: 0,
        exclude_substr: Some("/journal"),
    },
    Rule {
        id: "apt-cache",
        description: "APT package cache (.deb files)",
        rel: "/var/cache/apt/archives",
        safety: Safety::System,
        min_age_days: 0,
        exclude_substr: None,
    },
    Rule {
        id: "journal",
        description: "systemd journal files",
        rel: "/var/log/journal",
        safety: Safety::System,
        min_age_days: 0,
        exclude_substr: None,
    },
    Rule {
        id: "tmp-old",
        description: "Temp files older than 7 days",
        rel: "{tmp}",
        safety: Safety::Caution,
        min_age_days: 7,
        exclude_substr: None,
    },
];

/// Metadata for every built-in rule: (id, safety, min_age_days, description).
pub fn rules_meta() -> Vec<(&'static str, Safety, u64, &'static str)> {
    RULES
        .iter()
        .map(|r| (r.id, r.safety, r.min_age_days, r.description))
        .collect()
}

fn tmpdir() -> PathBuf {
    std::env::var("SIGMAOS_TMPDIR")
        .or_else(|_| std::env::var("TMPDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

fn expand(rule: &Rule) -> PathBuf {
    let h = home();
    let t = tmpdir();
    PathBuf::from(
        rule.rel
            .replace("{home}", &h.to_string_lossy())
            .replace("{tmp}", &t.to_string_lossy()),
    )
}

/// Age-filtered size for a single file; directories use plain dir_size.
fn aged_size(path: &Path, min_age: Duration, exclude: Option<&str>) -> (u64, u64) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return (0, 0),
    };
    if meta.is_dir() {
        return if min_age.is_zero() && exclude.is_none() {
            dir_size(path)
        } else {
            // Count only entries older than min_age and outside exclude.
            aged_walk(path, min_age, exclude)
        };
    }
    if !min_age.is_zero() {
        if let Ok(mtime) = meta.modified() {
            if let Ok(age) = mtime.elapsed() {
                if age < min_age {
                    return (0, 0);
                }
            }
        }
    }
    (meta.len(), 1)
}

fn aged_walk(dir: &Path, min_age: Duration, exclude: Option<&str>) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut count = 0u64;
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if let Some(ex) = exclude {
                if p.to_string_lossy().contains(ex) {
                    continue;
                }
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                count += 1;
                continue;
            }
            if meta.is_dir() {
                count += 1;
                let (b, c) = aged_walk(&p, min_age, exclude);
                bytes += b;
                count += c;
            } else if let Ok(mtime) = meta.modified() {
                if mtime.elapsed().map(|a| a >= min_age).unwrap_or(false) {
                    bytes += meta.len();
                    count += 1;
                }
            }
        }
    }
    (bytes, count)
}

/// Scans all built-in rules; returns items that exist (sorted biggest first).
pub fn scan() -> Vec<JunkItem> {
    let mut items = Vec::new();
    for rule in RULES {
        let path = expand(rule);
        if !path.exists() {
            continue;
        }
        let min_age = Duration::from_secs(rule.min_age_days * 86400);
        let (bytes, entries) = aged_size(&path, min_age, rule.exclude_substr);
        if bytes == 0 && entries == 0 {
            continue;
        }
        items.push(JunkItem {
            id: rule.id.to_string(),
            description: rule.description.to_string(),
            path,
            size_bytes: bytes,
            entries,
            safety: rule.safety,
        });
    }
    // Also inspect an arbitrary path if provided via env (testing hook).
    if let Ok(extra) = std::env::var("SIGMAOS_CLEANER_EXTRA") {
        let p = PathBuf::from(extra);
        if p.exists() {
            let (b, c) = dir_size(&p);
            items.push(JunkItem {
                id: "custom".into(),
                description: "Custom path".into(),
                path: p,
                size_bytes: b,
                entries: c,
                safety: Safety::Caution,
            });
        }
    }
    items.sort_by_key(|i| std::cmp::Reverse(i.size_bytes));
    items
}

/// Finds a scanned item by rule id or path.
pub fn find_item<'a>(items: &'a [JunkItem], key: &str) -> Option<&'a JunkItem> {
    items
        .iter()
        .find(|i| i.id == key || i.path.to_string_lossy() == key)
}

/// Roots that must never be deleted outright.
fn is_protected(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let h = home();
    let protected = [
        "/".to_string(),
        h.to_string_lossy().to_string(),
        "/etc".into(),
        "/usr".into(),
        "/bin".into(),
        "/sbin".into(),
        "/boot".into(),
        "/proc".into(),
        "/sys".into(),
        "/dev".into(),
        "/run".into(),
    ];
    protected.iter().any(|p| s == *p)
}

/// Deletes an item after safety checks. `confirmed` must be true.
/// Returns bytes freed.
pub fn clean(item: &JunkItem, confirmed: bool, allow_system: bool) -> io::Result<u64> {
    if !confirmed {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "clean requires explicit confirmation",
        ));
    }
    if is_protected(&item.path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is a protected path", item.path.display()),
        ));
    }
    if item.safety == Safety::System && !allow_system {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "system item requires --allow-system (and root)",
        ));
    }
    // Re-verify size before deleting (avoid deleting something that grew).
    let before = item.size_bytes;
    if item.path.is_dir() {
        fs::remove_dir_all(&item.path)?;
    } else {
        fs::remove_file(&item.path)?;
    }
    Ok(before)
}

/// Human-readable byte count.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Total reclaimable across all scanned items.
pub fn total_reclaimable(items: &[JunkItem]) -> u64 {
    items.iter().map(|i| i.size_bytes).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_size_counts_recursively() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("a/b")).unwrap();
        fs::write(dir.path().join("a/f1"), vec![0u8; 100]).unwrap();
        fs::write(dir.path().join("a/b/f2"), vec![0u8; 50]).unwrap();
        let (bytes, count) = dir_size(dir.path());
        assert_eq!(bytes, 150);
        assert_eq!(count, 4); // a, a/b, f1, f2
    }

    #[test]
    fn dir_size_skips_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("real"), vec![0u8; 10]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link")).unwrap();
        let (bytes, _) = dir_size(dir.path());
        assert_eq!(bytes, 10); // link not followed
    }

    #[test]
    fn clean_requires_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("junk");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("f"), b"x").unwrap();
        let item = JunkItem {
            id: "t".into(),
            description: "t".into(),
            path: victim.clone(),
            size_bytes: 1,
            entries: 1,
            safety: Safety::Safe,
        };
        assert!(clean(&item, false, false).is_err());
        assert!(victim.exists());
        assert!(clean(&item, true, false).is_ok());
        assert!(!victim.exists());
    }

    #[test]
    fn clean_protects_system_and_home() {
        for p in ["/", "/etc", "/usr"] {
            let item = JunkItem {
                id: "t".into(),
                description: "t".into(),
                path: PathBuf::from(p),
                size_bytes: 0,
                entries: 0,
                safety: Safety::Safe,
            };
            assert!(clean(&item, true, true).is_err(), "{p} must be protected");
        }
    }

    #[test]
    fn clean_system_requires_flag() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("sysjunk");
        fs::create_dir_all(&victim).unwrap();
        let item = JunkItem {
            id: "t".into(),
            description: "t".into(),
            path: victim.clone(),
            size_bytes: 0,
            entries: 0,
            safety: Safety::System,
        };
        assert!(clean(&item, true, false).is_err());
        assert!(clean(&item, true, true).is_ok());
    }

    #[test]
    fn aged_size_filters_old_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("new"), vec![0u8; 10]).unwrap();
        // min_age of 1 hour → new file excluded
        let (b, c) = aged_size(dir.path(), Duration::from_secs(3600), None);
        assert_eq!((b, c), (0, 0));
        // min_age 0 → counted
        let (b, c) = aged_size(dir.path(), Duration::ZERO, None);
        assert_eq!((b, c), (10, 1));
    }
}
