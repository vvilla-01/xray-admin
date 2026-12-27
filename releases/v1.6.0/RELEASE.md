[Download the signed bundle](https://github.com/vvilla-01/xray-admin/releases/download/v1.6.0/xray-admin-1.6.0-signed.tar.gz) · [Setup and upgrade](https://github.com/vvilla-01/xray-admin/blob/v1.6.0/GUIDE.md) · [The Unlicense](https://github.com/vvilla-01/xray-admin/blob/v1.6.0/LICENSE)

### Install or upgrade

Close the manager and paste the [quick install block](https://github.com/vvilla-01/xray-admin/tree/v1.6.0#quick-install) into Bash on your existing gateway. It checks the installer, verifies the ML-DSA-87 signature, checks the local gateway and saves a recovery copy when upgrading an older manager. It leaves Xray running.

If you already use versions 1.3.0 through 1.5.0, you can also use **M → C → I**. Paste a trusted copy of the new public key SHA-256, confirm with **Y**, type `YES` and press **Enter**. Run `xray-admin --check` and reopen the manager. Use **M → R** for offline rollback.

### Permission errors

The terminal and `--check` now identify the affected file or directory. They show the mode and owner when available and suggest a targeted fix or inspection command. Review the command before running it. For example, a root-owned `/usr/local/etc/xray` with mode `0775` prompts for `chmod g-w -- /usr/local/etc/xray`. The manager leaves permissions unchanged.

### Demo

The sample gateway, demo QR codes and all four GitHub previews use port **443**. Live port detection and existing profiles are unchanged.

Installer SHA-256 · `a7557f30b8a91716a8b9f99ea06cb985f06201b87f8f554ffdc616ad812cc902`

### Verify

First [verify the archive signature](https://github.com/vvilla-01/xray-admin/blob/v1.6.0/VERIFY.md) with OpenSSL 3.5+ and an independent copy of the public key fingerprint. Extract as an ordinary user, then check the signed manifest inside the extracted folder.

```bash
echo 'cff4c107cd3342dec120d5a9bb2a2496476227bb7c65e9aea433a913ecd6a7f5  verify.sh' | sha256sum --check - &&
/usr/bin/bash -p ./verify.sh
```

Wait for **VERIFIED** before installing. This version has a release-specific ML-DSA-87 key.

Public key SHA-256 · `a2d19de525ce4cf695c7a8eb94737e56b6a3bcea140b2ada40bd0fb861e489ca`
