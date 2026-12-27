[Download the signed bundle](https://github.com/vvilla-01/xray-admin/releases/download/v1.3.0/xray-admin-1.3.0-signed.tar.gz) · [Setup and upgrade](https://github.com/vvilla-01/xray-admin/blob/v1.3.0/GUIDE.md) · [The Unlicense](https://github.com/vvilla-01/xray-admin/blob/v1.3.0/LICENSE)

**Xray Admin can now update itself on request.** Press **M → C** for the latest stable version or run `xray-admin --check-admin-update`. Opening Xray Admin and its update menu stays offline. There are no automatic checks or installs.

- **Enter** dismisses the result. **I** verifies a new release using a trusted copy of that release's public key SHA-256. Installation requires a second confirmation.
- The manager tests the candidate, backs up the current executable and replaces it without restarting Xray or changing devices, profiles or routing. **M → R** restores a manager backup offline.
- **U** still manages Xray-core. The existing `--check-update` command still checks the core.

Coming from v1.2.0 or earlier? [Install this signed version once](https://github.com/vvilla-01/xray-admin/blob/v1.3.0/GUIDE.md#upgrade-the-manager-from-an-earlier-version) to get the new menu.

### Verify

First [verify the archive signature](https://github.com/vvilla-01/xray-admin/blob/v1.3.0/VERIFY.md) with OpenSSL 3.5+ and an independent copy of the public key fingerprint. Extract as an ordinary user, then check the signed manifest inside the extracted folder.

```bash
echo 'e79cecc39d357cc890766213b09d0fe8aac092ebf5beb897fa42e312df345852  verify.sh' | sha256sum --check - &&
/usr/bin/bash -p ./verify.sh
```

Wait for **VERIFIED** before installing. This version has a release-specific ML-DSA-87 key.

Public key SHA-256 · `472abc523d9b22606d8eff9e9301bde1008cec9981b5c0cdb241da91a79cd423`
