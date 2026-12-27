[Download the signed bundle](https://github.com/vvilla-01/xray-admin/releases/download/v1.2.0/xray-admin-1.2.0-signed.tar.gz) · [Setup and upgrade](https://github.com/vvilla-01/xray-admin/blob/v1.2.0/GUIDE.md) · [The Unlicense](https://github.com/vvilla-01/xray-admin/blob/v1.2.0/LICENSE)

**Enter** opens device import. If the shared client profile is missing or incompatible, the manager explains why and waits for **P** before opening setup. Valid settings saved by v1.1.0 are supported. Oversized profiles keep their encryption settings and can use a one-time tunnel QR or a link file.

Press **N** to rename a device and its exact routing references. Existing UUIDs, SOCKS credentials and outbound tags stay in place. Renaming restarts Xray after a configuration check and backup.

### Verify

Extract the signed bundle as an ordinary user. Check the verifier hash against the copy you received separately, then run these commands inside the extracted folder with OpenSSL 3.5+.

```bash
echo 'ca7dd7bb0f455ad6740f1dce6ef74c0da8e0300a5a8c438541295e87bd150b27  verify.sh' | sha256sum --check - &&
/usr/bin/bash -p ./verify.sh
```

Wait for **VERIFIED** before installing. [Verify the archive before extraction](https://github.com/vvilla-01/xray-admin/blob/v1.2.0/VERIFY.md) with the detached ML-DSA-87 signature and release-specific public key.

Public key SHA-256 · `8ad100c0184ce14276ef09ed64291b86d1e74d27b3bc17ac1c51befe4e2570a7`
