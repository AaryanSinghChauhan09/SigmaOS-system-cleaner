# SigmaOS-system-cleaner

System cleaner — junk/cache scanner with size reporting and safe deletion

**Status:** Beta · stability `beta` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `junk-scan`, `safe-clean`, `cache-report`, `age-filter`
- **Depends on:** none declared
- **Test evidence:** `cargo test: 10 tests green; clippy -D warnings clean; live scan verified 10 locations ~18GiB`
- **Next milestone:** Custom rules file; dry-run preview; periodic timer

## Overview

System cleaner for SigmaOS — scans well-known junk/cache locations, reports
reclaimable space, and deletes items only after explicit confirmation.

## Features

- **10 built-in rules** covering user caches (thumbnails, Mesa shaders,
  pip/npm/Cargo caches), Trash, aged temp files (>7 days), and system
  locations (rotated logs, APT cache, systemd journal).
- **Safety classes**: `Safe` (regenerable caches), `Caution` (trash, old
  temp), `System` (needs root + `--allow-system`).
- **Protected roots**: `/`, `$HOME`, `/etc`, `/usr`, `/bin`, `/sbin`,
  `/boot`, `/proc`, `/sys`, `/dev`, `/run` can never be deletion targets.
- **Age filtering**: `tmp-old` only counts files older than 7 days.
- **Exclude filters**: rules can skip subtrees (e.g. `old-logs` excludes
  `/var/log/journal` so it isn't double-counted with the `journal` rule).
- **Symlink-safe sizing**: recursive walker never follows symlinks.
- **`--json` scan output** for scripting.

## Usage

```sh
sigmaos-system-cleaner scan              # biggest-first table + total
sigmaos-system-cleaner scan --json       # machine-readable
sigmaos-system-cleaner rules             # list built-in rules
sigmaos-system-cleaner clean npm-cache --yes          # delete one item
sigmaos-system-cleaner clean journal --yes --allow-system   # system item (root)
sigmaos-system-cleaner status / doctor   # diagnostics
```

`clean` refuses without `--yes`, refuses protected paths, and refuses
`System` items without `--allow-system`.

## Configuration

Environment overrides (mainly for tests/fixtures):

- `SIGMAOS_HOME` — home directory used to expand `{home}` rules
- `SIGMAOS_TMPDIR`/`TMPDIR` — temp dir for `{tmp}` rules
- `SIGMAOS_CLEANER_EXTRA` — extra path appended as a `custom` scan item

## Development

```sh
cargo build
cargo test          # 10 tests: sizing, symlink safety, age filter, clean gates
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

## Known limitations

- System items are size-reported only unless run as root with
  `--allow-system`; the tool does not invoke `apt clean`/`journalctl
  --vacuum` — it deletes files directly.
- `tmp-old` counts aged *files*; emptying directories is left to the OS.
- No scheduling/daemon mode; no whitelist/blacklist config file yet.
- Age check uses mtime only.

## See Also

- `SigmaOS-etcher` — block-device image writer (different safety domain)
- `SigmaOS-pkgutils`/package managers — cache cleanup often better done
  via the package manager itself

## Links

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-system-cleaner)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
