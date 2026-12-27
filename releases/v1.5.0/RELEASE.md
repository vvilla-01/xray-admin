[Download the signed bundle](https://github.com/vvilla-01/xray-admin/releases/download/v1.5.0/xray-admin-1.5.0-signed.tar.gz) · [Setup and upgrade](https://github.com/vvilla-01/xray-admin/blob/v1.5.0/GUIDE.md) · [The Unlicense](https://github.com/vvilla-01/xray-admin/blob/v1.5.0/LICENSE)

### Read-only config viewer

Press **C** from the device list to inspect the server file on disk. The viewer masks secrets and unrecognized fields by default. Use **/** to search, **N** for the next match and **F** to reload. **R → Y** followed by typing `YES` shows the original file for up to 60 seconds. Only reveal it on a private terminal.

### Security changes

The manager checks ownership and permissions, protects private reads and writes, rechecks snapshots before export or delivery, limits child process environments and checks release redirects. Manual update checks and offline rollback remain available. See [security and permissions](https://github.com/vvilla-01/xray-admin/blob/v1.5.0/SECURITY.md) before upgrading.

### Terminal size

Choose **200 columns × 100 rows** for the largest direct QR or **80 × 30** for a one-use tunnel QR. Profiles beyond the 2,953-byte single-code limit need a tunnel QR or link file.

### Upgrade

From v1.3.0 or v1.4.0 use **M → C → I** with a trusted copy of the new release's public key SHA-256. Confirm with **Y**, type `YES` and press **Enter**. After the session closes, run `xray-admin --check` and reopen the manager. For earlier versions, use the [signed bundle guide](https://github.com/vvilla-01/xray-admin/blob/v1.5.0/GUIDE.md#upgrade-the-manager-from-an-earlier-version).

### Verify

First [verify the archive signature](https://github.com/vvilla-01/xray-admin/blob/v1.5.0/VERIFY.md) with OpenSSL 3.5+ and an independent copy of the public key fingerprint. Extract as an ordinary user, then check the signed manifest inside the extracted folder.

```bash
echo 'c6032b7ea761dc53141b8486865a6c569d79d55a1f1219df6ec0293b4a5c6e32  verify.sh' | sha256sum --check - &&
/usr/bin/bash -p ./verify.sh
```

Wait for **VERIFIED** before installing. This version has a release-specific ML-DSA-87 key.

Public key SHA-256 · `f83d4b66696859818089d4158ff908401dae8f688f8e0cab9125167713127f0c`
