# Changelog

## Unreleased

### Upgrade notes (action needed)

- **Zones loaded from `bind_zones_vars_dir` no longer mutate `bind_zones`.** The in-directory zones are merged into `bind_effective_zones`, which all consumers now read. Re-running zone tasks within one play no longer duplicates or shifts the loaded set.

### Added

- `meta/argument_specs.yml` documents every role variable with types, choices and defaults, enabling `ansible-doc -r`.
- Package swaps (e.g. RHEL 8 `bind` 9.11 to the `bind9.16` packages) now notify `restart named`, so the new binaries are actually running after an install-task change.
- Validation: forward zones reject an empty `zone` string and blank `forwarders` entries; a `dnssec-policies` entry without `key_size` no longer renders a bare directive; boolean variables are consistently coerced with `| bool`.
- The `chroot` scenario exercises GeoIP: it enables GeoIP under a non-standard `bind_geoip_directory`, ships a checksummed test database in `prepare.yml`, and `verify.yml` asserts the bind mount and its single `named-chroot.files` entry.

### Fixed

- `--check` and reruns: `tasks/geoip.yml` no longer runs `geoipupdate` credential checks against a `type: raw` account id that may be an integer, and empty credentials are caught up front with a clear message instead of a `conf: account-id` failure.
- GeoIP.conf is written `no_log`, so the account id and license key no longer appear in verbose output.
- `geoip.yml` and `dnssec.yml` now run before `chroot.yml`, so directories they create under `bind_chroot_paths` get their bind mounts instead of leaving `named` unable to start. An empty GeoIP directory can stop named outright.
- Handler order fixed: `restart named` is declared before `reload named`, so a play that notifies both ends with a restart.
- `load_zones.yml` resets its accumulator before appending and sorts both fileglob loops, so zone ordering and content hashes are stable across reruns.
- Key-file globs and `zone.db.j2` normalise trailing dots in zone names, which previously produced empty labels (`host.zone..`) and missed `.key` files for zones written as `example.com.`.
- The SELinux `restorecon` task reports real changes only when output is produced, instead of `changed` on every run.
- Molecule scenarios pin the lab templates and disable `prerun`/galaxy dependency resolution, matching the labnet standard, and the README's continuation lines were reflowed.
- GeoIP database files are normalised to `root:named 0640` after `geoipupdate`, and the README documents the `fapolicyd` trust need for dnstap exporters, the GeoIP umask behaviour, and that firewalld port removal is the operator's job.
- String-valued booleans from CLI extra-vars (e.g. `-e bind_chroot_enabled=false`) no longer select the wrong package flavor or the `named-chroot` unit: the three remaining bare truthiness checks in `defaults/main.yml` (`bind_packages`, `bind_service_name`) and `tasks/install.yml` (dnssec-utils package) now cast with `| bool`.
- A zone declared with a trailing-dot name (`example.com.`) now fails the preflight assertions with a clear message instead of rendering `zone "example.com."` and double-dot filenames like `example.com..zone` / `example.com..ds`.
