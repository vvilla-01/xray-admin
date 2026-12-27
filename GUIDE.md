# Xray Admin 1.6.0

Xray Admin is a keyboard-driven Linux terminal app for a VLESS + REALITY gateway. Issue a separate credential for each device, scan a profile into v2rayNG, manage device-specific onion routes and update Xray-core or the manager from the same terminal. Both release checks are manual.

## Try the demo

Download the archive from the project page and [verify it](VERIFY.md). From the extracted directory, run

```bash
python3 -I xray-admin.py --demo
```

The demo uses temporary data, synthetic devices and `gateway.example.org:443`. The example port has no effect on live listeners or saved endpoints. You can add a device, inspect its settings, export a QR, rotate its UUID and restore a snapshot. **Q** exits and deletes the demo files. No root access, live proxy, download or transfer listener is needed. Automatic key setup needs a compatible local OpenSSL.

## Check compatibility before installing

This release targets a specific gateway layout. It does not provision a new server.

| Component | Expected setup |
| --- | --- |
| Host | Linux with systemd, Python 3.9+ with curses, a UTF-8 color terminal and system CA certificates |
| Configuration | One root-owned regular file at `/usr/local/etc/xray/config.json` containing strict UTF-8 JSON without comments. No links, group writes or public writes |
| Service | `xray.service` and trusted root-owned Xray and systemctl executables. Designed for the 26.12.22 configuration format |
| Inbound | One `vless-in` inbound using RAW/TCP and REALITY, with a `users` or `clients` list |
| Device routing | A shared `.onion` fallback rule using the flat SOCKS outbound `onion` with just `address` and `port` in its settings. Adding devices depends on this layout |
| Core updater | Linux amd64, root-owned `/usr/local/bin/xray`, and a running service whose main process executes that file |
| Manager installation and rollback | Root-owned `/usr/local/sbin/xray-admin` on Linux. The file and its parent directories must be protected against writes by group and others. Verifying a new release requires `/usr/bin/openssl` with ML-DSA-87 support (OpenSSL 3.5+) |
| Public key setup | `/usr/bin/openssl`. ML-KEM and ML-DSA derivation generally need OpenSSL 3.5+ with the relevant algorithms enabled |

Keep a separate console or administration session available. Changes to devices, config restores and core installations restart Xray and interrupt active connections. Opening the app, viewing profiles, configuring shared client parameters and running checks do not restart the service.

## Install

Close the manager and paste the [one-line installer](https://github.com/vvilla-01/xray-admin#quick-install) into Bash. This installs the latest stable release on an existing gateway. It needs curl, GNU coreutils, tar, grep, Python 3.9+ with curses, system CA certificates and OpenSSL 3.5+ with ML-DSA-87. Run as root or use sudo when prompted. It does not install packages or provision Xray.

The command checks the bootstrap script's SHA-256 before running it. The script checks the release files and verifies the ML-DSA-87 signature before requesting elevated privileges. Read [how release keys are trusted](SECURITY.md#installing-a-release). To install a specific version, follow the [manual verification instructions](VERIFY.md) for that version instead.

The installer checks the live config, saved profile when present and service status before installing. It tests the candidate in demo mode. A recognized older manager is backed up under `/var/lib/xray-admin/managers/` and can be restored with **M → R**. Repeating the command with the same executable leaves it in place. The installer refuses a downgrade, an unknown file or a different copy of the same version. It does not restart Xray or change your config or profile.

If you have already verified and extracted the archive, run this as root from the verified directory for an offline installation.

```bash
/usr/bin/python3 -I -B ./xray-admin.py --install
```

If the check succeeds and your configuration matches the supported layout, launch `/usr/local/sbin/xray-admin`. The manager stores its state under `/var/lib/xray-admin/`. Installing over a prior version of the manager retains that directory. To remove only the manager, remove its executable and keep the data directory until you have reviewed the backups.

### Resolve a permission error

Read the **Path**, **Mode** and **Recommended fix** in the terminal. Startup errors and `--check` print the diagnostic directly. During an interactive session the **File access** screen shows the same details. The manager never runs a suggested repair.

For example, if the only error is group write access on the root-owned directory `/usr/local/etc/xray` with mode `0775`, review that directory, then run the following as root.

```bash
chmod g-w -- /usr/local/etc/xray
xray-admin --check
```

This changes that directory to `0755` and preserves the group and mode of `config.json`. For an interrupted first installation, repeat the install command after review. For a link, a wrong owner or an access denial, inspect the reported path and its provenance first. Avoid recursive changes.

## Upgrade the manager from an earlier version

From 1.3.0, 1.4.0 or 1.5.0, use the [manual updater](#manual-manager-updates) with **M → C → I**. If you have 1.2.0 or earlier, or prefer to install from the signed bundle, follow the shell procedure below.

Check the [file and directory requirements](SECURITY.md#gateway-checks) before upgrading. Version 1.6 names the affected path and gives repair instructions if a check fails. Run `xray-admin --check` after installing to test the live gateway. The updater's isolated demo check cannot verify the live service or its file permissions.

Close the running manager. Verify the signed archive as an ordinary user, then run the following in a root shell from the extracted directory. It verifies the staged copy and checks the configuration before replacing the manager. It keeps your profiles, backups and device records. The upgrade itself does not restart Xray.

```bash
(
  set -eu
  umask 077
  src="$PWD/xray-admin.py"
  cd /usr/local/sbin
  stage=$(mktemp -d ./.admin.XXXXXXXX)
  trap 'rm -f "$stage/xray-admin" && rmdir "$stage"' EXIT
  install -o root -g root -m 0755 "$src" "$stage/xray-admin"
  echo "1bd396f7a8294d873369fe82018cfbd03609e0603a48a6410e7177c3fd1dd056  $stage/xray-admin" | sha256sum -c -
  "$stage/xray-admin" --check
  old=$(mktemp /root/xray-admin.previous.XXXXXXXX)
  cp -p ./xray-admin "$old"
  printf 'Previous manager saved at %s\n' "$old"
  printf 'To restore, run install -o root -g root -m 0755 %s /usr/local/sbin/xray-admin\n' "$old"
  mv -fT "$stage/xray-admin" ./xray-admin
  ./xray-admin --version
)
```

## First device

1. Press **B → B** to take an extra snapshot. Every configuration edit also saves a backup automatically.
2. Press **P → A**. Enter the host or IP and external TCP port your phone uses. If a `dokodemo-in` listener forwards to `vless-in`, the manager suggests its listening port. Otherwise the suggested fallback is `8443`. Check port forwarding before accepting it. The REALITY target and the phone's gateway address can differ.
3. After the port, choose the REALITY fingerprint. Press **F** for Firefox, or use **↑ / ↓** and **Enter**. Review the SNI, fingerprint, encryption and ML-DSA status. **Y** saves the shared client settings. Xray tests an equivalent client outbound with a disposable UUID. This checks the configuration syntax. Test the actual connection on your device.
4. Press **A**, enter a unique alias and choose **Enter** for a dedicated onion route or **S** for the existing shared route. Confirm with **Y**. When Xray restarts successfully the profile screen opens.
5. In v2rayNG, select **+ → Scan QR code**. Use the [large profile instructions](#large-profiles) if necessary.

Automatic setup starts the picker on your saved fingerprint, or Chrome for a new profile. It uses the first configured REALITY server name and short ID, the `/` spider path and the account flow. For supported custom VLESS encryption, it derives the matching client public values locally and selects `1rtt`. **P → I** accepts a working VLESS share link in a masked field, including one using `0rtt`. The manager discards the original device UUID and label. **P → M** accepts individual public client values. If OpenSSL cannot derive a value, an imported public key may receive only a format check.

Keep the server's private key, ML-DSA seed and VLESS decryption string on the server. If you expect ML-DSA verification and the imported template omits it, cancel the confirmation and check the working client profile.

## Change the REALITY fingerprint

Once a shared profile is saved, press **P → F** from the device list. Choose a fingerprint with the arrow keys and **Enter**, or press the shortcut shown next to a preset. **F** selects Firefox, **C** selects Chrome and **X** lets you type another name supported by your client. Press **Y** to confirm the change or **Esc** to cancel.

For example, **P → F → F → Y** switches the shared profile to Firefox. Xray Admin validates the new client settings locally, then updates only `params.fp` in `/var/lib/xray-admin/profile.json`. This preserves an imported profile's encryption mode, ML-DSA verification, SNI, short ID, spider path, keys and endpoint. The server keeps running. Choosing the current value leaves the file untouched.

The device list shows `fp=firefox` after the change. Press **V** to inspect the shared settings. Future QR codes, links and client JSON exports for all devices use the new value. Previously exported files and profiles already on phones keep their original values. Edit the fingerprint on the phone or import a fresh profile to update it.

## Device names and QR access

Select a device and press **N**. Enter a unique label, review how many routing rules will change, then press **Y**. The manager updates the VLESS email and exact routing user references. It tests the candidate configuration, keeps a backup and restarts the service. UUIDs, outbound tags and SOCKS credentials stay intact. Accounts on phones keep working and retain their old display name until edited locally or imported again. The manager refuses ambiguous shared identities and regular-expression user routes.

**Enter** opens the selected device's import screen. If no valid endpoint is available, it explains the missing or incompatible setting. Press **P** to configure the shared endpoint or **F** to reload a profile saved separately. An existing valid profile is reused, including compatible profiles saved by v1.1.0. Run `xray-admin --check` to see the profile status. Reordering the server settings does not by itself require new credentials.

## View the server configuration

Press **C** on the device list to inspect the on-disk `/usr/local/etc/xray/config.json` without making changes. This is the server file. Use **V** for a device or **V → C** for its generated client JSON.

The default view formats JSON for reading and masks credentials, addresses and unrecognized settings. It still shows routing tags, protocols, ports and other selected values. Treat even a masked screenshot as private. Use arrows to move horizontally or vertically, **PgUp / PgDn** to scroll, and **Home / End** to jump. **/** searches visible text, **N** moves to the next result and **F** reads a fresh snapshot from disk. Search only for nonsecret text.

On a trusted terminal, **R → Y** followed by typing `YES` and pressing **Enter** displays the original file for up to 60 seconds. This exposes server private keys and every device's credentials. **Esc** hides it immediately. The full view preserves physical lines and escapes non-ASCII text for display. Its line numbers can differ from those in the formatted view. Neither view opens an external editor, invokes a pager or creates a copy on disk.

The viewer cannot determine whether the running service has reloaded an external edit. Use **F** on the device list to refresh the manager's working copy. **T** tests the configuration and checks the service.

## Keyboard reference

| Key | Action |
| --- | --- |
| **↑ / ↓**, **J / K**, **/** | Select or filter a device. **Esc** clears a filter or cancels an action |
| **A** | Add a device with a fresh UUID |
| **C** | Read the masked server configuration. **R** starts a separate confirmation to reveal it |
| **N** | Rename the device and its matching routing entries without rotating the UUID |
| **Enter** | Open the profile. **P** saves a PNG when the QR fits, **L** saves the full link, **S** opens one-use transfer setup |
| **V** | Inspect the selected device's flow, masked ID, onion route, SOCKS destination and shared parameters |
| **V → J** | View selected server fields with secrets masked |
| **V → C → Y** | Reveal the effective client outbound and UUID for 60 seconds. Use the arrows or page keys to scroll |
| **V → X → Y** | Export the client's Xray outbound JSON. For v2rayNG use the QR or full link |
| **R**, **D** | Rotate the selected device's UUID or revoke access. Confirm with **Y**, then type `YES` |
| **P**, **E** | Configure shared client parameters or delete all locally generated exports |
| **P → F** | Change only the shared REALITY fingerprint of a saved profile |
| **P → A** | Set the gateway address and port, choose a fingerprint and derive client keys |
| **B** | Open backup and restore. **B** creates another snapshot and **Enter** restores a selected whole config |
| **T**, **F** | Test the active config or reload the file after external edits |
| **U** | Check releases, upgrade Xray-core or restore a saved core |
| **M** | Manage Xray Admin itself. **C** checks for a newer version and **R** restores a local manager backup |
| **?**, **Q** | Help or exit |

The device view shows the server record and generated client settings. It cannot see overrides saved on the phone. A dedicated onion route uses distinct SOCKS credentials and a rule ahead of the shared fallback. Stream isolation depends on the receiving Tor SocksPort configuration. Removing a device prunes a recognized exclusive route and retains a referenced outbound. Ambiguous routing requires manual review.

## Terminal size

Use a UTF-8 color terminal with a monospaced font and solid half-block characters. The sizes below are columns × rows in the TUI's actual window or pane.

| Use | Suggested size | Minimum |
| --- | --- | --- |
| Device list and config viewer | 100 × 35 | 62 × 17 |
| One-use SSH tunnel QR | 80 × 30 | 62 × 23 including the device list |
| Any direct QR that fits one code | 200 × 100 | 186 × 95 for the largest code |

Use `stty size` to check the current size. It reports rows first. For a 200-column, 100-row terminal the result is `100 200`. If the text becomes too small, use a larger font with the tunnel QR or a private PNG export for a direct QR.

## Large profiles

The QR encoder accepts at most 2,953 bytes. A profile with custom VLESS encryption and ML-DSA-65 Verify can exceed this limit. The manager keeps both configured fields. Near the limit it may omit a display label or the default TCP and spider path parameters from the direct QR. The link file keeps those fields.

**Local file.** Select a device and press **Enter → L**. Transfer the private text file to the phone and import it as a local file in v2rayNG, or copy its entire line and import from the clipboard. Clear the clipboard and delete transfer copies. **E** clears local exports on the gateway.

**One-use subscription QR.** This option uses an SSH tunnel. It does not require opening a public port. Use it only on trusted devices. Importing a subscription can trigger refreshes of other subscriptions in v2rayNG.

1. Stop the importing phone's v2rayNG proxy for the transfer. Confirm that the phone can reach your SSH service. In an SSH client on the **phone**, substitute your usual account and SSH host in the command below. Verify the host key and keep the session open.
2. On the gateway, select the intended device and press **Enter → S → Y**. Scan the QR directly with v2rayNG within two minutes. A preview service or browser could consume the one-use link.
3. Verify that the correct profile and both expected security fields arrived, then close the SSH forward with **Ctrl+C**. The app reports when it sends the profile. Only the client can confirm that the import and connection succeeded.

```bash
ssh -NT -o ExitOnForwardFailure=yes -L 127.0.0.1:18761:127.0.0.1:18761 admin@gateway.example.org
```

The QR holds a random URL on the phone's loopback interface. SSH carries the request to the gateway's loopback listener. It closes after one successful fetch, cancellation or 120 seconds. Start another transfer for a fresh link. To retain a standalone profile, copy the imported profile's share link in v2rayNG, select the default group and import it from the clipboard. Test the standalone copy before deleting the temporary subscription. Removing a subscription may also remove its profiles.

For a phone that already trusts a workstation for USB debugging, run the same SSH command on that workstation instead. With one phone connected, run `adb reverse tcp:18761 tcp:18761` in another workstation terminal. Scan the QR and finish with `adb reverse --remove tcp:18761`, then close SSH.

## Updates and recovery

### Manual manager updates

Opening the app, refreshing the service status and opening **M** are all local. There is no startup check, background poll, scheduled job or automatic install. Demo mode disables release checks.

1. Press **M → C** to request the latest stable release from [Xray Admin on GitHub](https://github.com/vvilla-01/xray-admin/releases). The result compares the installed and published versions. **Enter** or **Esc** returns without downloading any release files. For the same check from a shell, run `xray-admin --check-admin-update` without root. This command only reads release metadata.
2. If a newer release is available, review the release notes. Obtain the **SHA-256 of that version's public PEM file** from a trusted separate source. Each release uses a separate signing key. Someone who can replace the bundle on GitHub could also replace a key or checksum downloaded with it. If you have no independent fingerprint, stop here.
3. Press **I** and paste the 64 hexadecimal digits of the fingerprint. The manager checks the key against your value, checks available GitHub SHA-256 digests and verifies the detached ML-DSA-87 archive signature. It reads just the manager script from the verified bundle. No gateway secrets are needed.
4. Review the target version and script checksum. Press **Y**, then type `YES` to proceed. The manager checks the staged version, runs an isolated demo test, saves a private copy of the previous executable and replaces it atomically. It checks the installed version and attempts to restore the old copy if that check fails. The session closes on success. Start `xray-admin` again. Xray keeps running and its configuration, device credentials and profiles stay in place.

Use **M → R** to restore a numbered backup offline. The manager checks the backup hash and tests the selected version before switching. Restoring a version older than 1.3.0 removes the **M** menu. Backups made by the shell upgrade above are separate and use the printed restore command.

### Xray-core updates

- `xray-admin --check-update` compares the installed core with the latest stable GitHub release.
- **U → L** checks the latest stable release. **U → T** selects a specific newer published stable version. Installation requires confirmation. Review the [release notes](https://github.com/XTLS/Xray-core/releases) first.
- **U → R** restores a locally saved binary offline if it passes the current config test. **B** restores a whole config separately. A config restore can revoke recent changes or reactivate previous credentials.

The built-in updater fetches the official XTLS Linux amd64 archive over HTTPS and checks SHA-256 against the published `.dgst` file and GitHub asset digest when available. It validates the executable, version and current config, saves backups, replaces the executable atomically, restarts the unit and checks the running process. It attempts automatic rollback on failure. These checks use the same release source and do not independently authenticate the publisher. The updater leaves geodata, unit files and configuration in place. It never schedules checks.

If a jail runs a wrapper or a different executable, the updater stops before replacing the binary. If recovery fails, inspect `systemctl status xray.service --no-pager` locally from the VM console. Keep the recovery path printed by the manager.

| Private state under `/var/lib/xray-admin/` | Contents |
| --- | --- |
| `profile.json` | Shared client settings tied to the server parameters |
| `backups/` | Whole configuration backups with server secrets and old credentials |
| `cores/` | Local executable backups used for rollback |
| `managers/` | Private Xray Admin backups for **M → R** |
| `exports/` | Explicitly exported PNG, link and JSON files |

Backups persist until you remove them. Protect screenshots, exported links, QR codes, clipboard contents and diagnostic output as credentials. Never attach a real config or share link to a public issue.

## Development

Run `python3 -m unittest discover -s tests -v` for the included offline checks. They use synthetic fixtures and temporary files. They do not contact GitHub, modify a running service or require a real gateway.

