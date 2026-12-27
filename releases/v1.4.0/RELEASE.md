[Download the signed bundle](https://github.com/vvilla-01/xray-admin/releases/download/v1.4.0/xray-admin-1.4.0-signed.tar.gz) · [Setup and upgrade](https://github.com/vvilla-01/xray-admin/blob/v1.4.0/GUIDE.md) · [The Unlicense](https://github.com/vvilla-01/xray-admin/blob/v1.4.0/LICENSE)

### Pick the REALITY fingerprint

**P → F** changes the fingerprint on an existing shared profile. Press **F** for Firefox, then **Y** to save. The manager keeps the endpoint, SNI, short ID, spider path, public keys and VLESS encryption exactly as saved. Xray keeps running.

**P → A** now opens the same picker after the port. Use the arrow keys and **Enter**, a shortcut, or **X** for a custom name. The picker starts on your saved value, or Chrome for a new profile.

The device list displays the selected fingerprint. New QR codes, links and JSON exports use it for every device. Changing the shared setting leaves existing phone profiles and previously exported files untouched.

### Upgrade

From v1.3.0, use **M → C → I** with a trusted copy of this release's public key SHA-256. Confirm with **Y** and type `YES`. Start `xray-admin` again after installation. **M → R** restores a backup offline. Checks remain manual.

For earlier versions, use the [signed bundle upgrade guide](https://github.com/vvilla-01/xray-admin/blob/v1.4.0/GUIDE.md#upgrade-the-manager-from-an-earlier-version).

### Verify

First [verify the archive signature](https://github.com/vvilla-01/xray-admin/blob/v1.4.0/VERIFY.md) with OpenSSL 3.5+ and an independent copy of the public key fingerprint. Extract as an ordinary user, then check the signed manifest inside the extracted folder.

```bash
echo '1fd986c07fbb9bc13701ca90da90c3a1206e5afc3a36d6865e60d0f9a33a2877  verify.sh' | sha256sum --check - &&
/usr/bin/bash -p ./verify.sh
```

Wait for **VERIFIED** before installing. This version has a release-specific ML-DSA-87 key.

Public key SHA-256 · `e8af26a7cd1c64c57fac91112c6520f6767c1d156f260aee508c3963aea176b2`
