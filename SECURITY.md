# Xray Admin security notes

Xray Admin runs as root on a single Linux gateway. Use a private console or an authenticated SSH session on a trusted machine. Anyone who controls that session can access the whole gateway. The manager has no web dashboard or background update service.

## Gateway checks

Run these read-only checks from a root shell. They display file metadata and service identity. Keep the results private.

```bash
namei -l /usr/local/etc/xray/config.json
namei -l /usr/local/sbin/xray-admin
namei -l "$(command -v xray)"
namei -l "$(command -v systemctl)"
systemctl show xray.service -p User -p Group -p DynamicUser
stat -c '%a %U:%G %n' /var/lib/xray-admin
xray-admin --check
```

- The config, Xray, systemctl and the manager should be regular root-owned files in root-owned directories. Protect all components against group and public writes. Use the real paths. Live checks reject symlinks in the checked system paths and reject hard links to the config.
- Restrict config reads to root and the service. Mode `0600` works when only root needs access. Mode `0640` can work if a dedicated service group needs read access. Confirm the actual service identity, group membership and any access controls before changing permissions. A root-run validation alone cannot establish service-user access.
- A world-readable config triggers a warning during `--check`. The manager preserves service access during edits. It never silently changes an existing config's permissions. It refuses unsafe writes or unexpected file ownership.
- Keep `/var/lib/xray-admin` and its subdirectories private to root with mode `0700`. Profiles, exports, snapshots and executable backups are created with mode `0600`. Delete unneeded exports with **E**. Keep recovery copies protected. Old config backups can restore revoked credentials.
- If a check fails, review the specific path from a separate administration session. Avoid recursive ownership or permission changes. Test service access before restarting. The manager does not need to restart Xray to inspect the file.

Permission errors include the affected path, file mode and numeric owner and group when available. Review the suggested command before running it. For links and ambiguous OS errors the manager suggests inspection instead of guessing access rights. After correcting the reported path, rerun `xray-admin --check` or repeat a failed first installation.

## Installing a release

The quick install command checks the SHA-256 of [install.sh](install.sh) before executing it. Keep a trusted copy of the command. A change to the bootstrap script requires a new checksum. Ordinary manager releases use the same command.

The installer reads `SHA256SUMS` from GitHub's latest release once, then requests the public key, detached signature and archive for that exact version. For 1.6.0 the bootstrap pins the checksum file directly. For later versions the release checksum file must match the copy committed at `releases/v<version>/SHA256SUMS` on this repository's `main` branch. This allows the signing key to change with each release. It also means future updates trust the GitHub repository. Anyone able to replace both the repository checksums and release assets could supply a different signing key. For independent verification, use the [manual procedure](VERIFY.md) with a separately obtained public key fingerprint.

The installer checks all three file hashes and verifies the ML-DSA-87 signature over the archive before asking for sudo. The privileged step checks the archive copy again before extracting the manager. An error stops the installation. The installer does not run the release's copy of `install.sh` or fall back to an unsigned download.

Use `--install` only with an already authenticated script. This command performs local compatibility checks and installation. It cannot authenticate the file that is already executing. If an existing executable has an unexpected owner, contents or access rights, verify the original source before making any changes.

## Review of version 1.6.0

| Area | Controls checked |
| --- | --- |
| Config display | Mask by default using recognized fields. The original file requires two confirmations and disappears after 60 seconds. No external pager, clipboard or scratch copy |
| Sensitive files | Open without following final symlinks, verify file identity and access mode, bound reads, reject hard links, use exclusive creation and private files. Check the lock before use |
| Changes | Validate staged config, preserve security attributes, check the original again before replacement, retain a backup and attempt recovery when restart fails |
| Program execution | Use a fixed search path and explicit argument lists. Run service and executable checks with a limited environment. Keep private seed material out of arguments |
| Profiles and transfers | Reject stale snapshots before saving or transmitting. Bind the optional SSH transfer listener to IPv4 loopback, require a random path and exact Host, reject malformed requests, expire after one retrieval or 120 seconds |
| Downloads | Check release URLs and redirects, sizes and checksums. Verify manager bundles with the supplied public-key fingerprint and detached ML-DSA-87 signature before reading the executable. Check the candidate in a disposable demo before replacing the manager |

## Remaining limits

The config viewer shows a file snapshot. It cannot establish which bytes the running process loaded. The masked view still shows operational information, including tags and ports. A revealed screen, direct QR code, link or client JSON grants access to sensitive material. Clearing the screen cannot erase terminal logs, scrollback, screenshots or recordings. The application cannot guarantee memory erasure.

Anyone with access to the one-use URL and the loopback listener could claim the profile. Use only a trusted SSH forward and device. Close the forward after use. Verify the imported profile on the phone.

The manager and Xray-core have different release verification procedures. Obtain the manager's release-specific public key fingerprint through a trusted separate channel. The core updater uses the official release and its published digests, which share a distribution source. Compare the archive checksum independently before approving a core install. If you cannot establish trust, cancel. See [updates and recovery](GUIDE.md#updates-and-recovery).

This is a code review with local tests, including synthetic configurations, simulated service operations, terminal sessions and a loopback SSH transfer. It does not certify a particular server, terminal, client, Xray binary, network route or anonymity setup. Keep the OS, Python, OpenSSL and Xray patched. Do not post real credentials, config files or sensitive screenshots in public issues.
