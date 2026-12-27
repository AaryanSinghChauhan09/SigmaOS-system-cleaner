# STATUS — SigmaOS-system-cleaner

## State

**Beta** — scanner + gated cleaner working; verified on the live system
(10 junk locations, ~18 GiB reclaimable found on the dev host).

## Implemented

- `scan [--json]` — 10 built-in rules, biggest-first, safety class +
  path + size + entry count, honest total (journal double-count excluded)
- `clean <id|path> --yes [--allow-system]` — confirmation-gated deletion
  with protected-root and safety-class enforcement
- `rules` — built-in rule table from `rules_meta()` (single source of truth)
- `status`/`doctor` — env diagnostics
- Recursive `dir_size`/`aged_walk`: symlink-safe, permission-tolerant,
  age-filtered, subtree-excludable

## Verification

- `cargo test`: 10 tests green (sizing recursion, symlink non-follow,
  age filter, confirm/protected/system gates, fixture scan via
  `SIGMAOS_HOME`/`SIGMAOS_TMPDIR`)
- `cargo clippy --all-targets --all-features -- -D warnings`: clean
- `cargo fmt --check`: clean
- Live scan on dev host: trash 12.2 GiB, npm cache 4.1 GiB, journal 1.1 GiB,
  cargo/pip/thumbs caches; `clean` correctly refuses without `--yes`

## Known limitations

- Deletes files directly; does not shell out to `apt clean` or
  `journalctl --vacuum-time` (documented in README)
- No config file for custom rules (env hook only)
- No dry-run diff or undo; deletion is immediate

## Next milestones

- Optional `--dry-run` per-item preview before clean
- Custom rule file (`~/.config/sigmaos-cleaner/rules.toml`)
- systemd user timer for periodic safe-cache cleaning
