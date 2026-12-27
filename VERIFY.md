# Verify Xray Admin 1.6.0

This release uses ML-DSA-87 with a new release-specific key. The private key was used only to sign this version. It is separate from any Xray server key. Verification requires OpenSSL 3.5 or newer with ML-DSA-87 support, Bash and GNU coreutils. Verify as an ordinary user. The demo and verification scripts do not need root.

## Before extracting

Obtain the signed archive, the matching `.mldsa87` signature and the public `.pem` key from the same release. Compare the public key's SHA-256 with a trusted copy received separately. An attacker who could replace both the key and signature could also replace instructions from the same source.

```bash
echo 'a2d19de525ce4cf695c7a8eb94737e56b6a3bcea140b2ada40bd0fb861e489ca  Xray-Admin-1.6.0-ML-DSA-87.pem' | sha256sum --check - &&
openssl pkeyutl -verify -rawin -pubin -inkey Xray-Admin-1.6.0-ML-DSA-87.pem \
  -in xray-admin-1.6.0-signed.tar.gz -sigfile xray-admin-1.6.0-signed.tar.gz.mldsa87
```

Continue only if both commands succeed. Extract the archive into a fresh directory as an ordinary user.

```bash
tar -xzf xray-admin-1.6.0-signed.tar.gz && cd xray-admin-1.6.0
```

## Verify the extracted files

Check the following SHA-256 against the verifier hash supplied independently for this release before running the script.

```bash
echo 'cff4c107cd3342dec120d5a9bb2a2496476227bb7c65e9aea433a913ecd6a7f5  verify.sh' | sha256sum --check - &&
/usr/bin/bash -p ./verify.sh
```

The verifier checks the public key, verifies the signed manifest and validates the listed files. Wait for **VERIFIED**. Stop if any check fails. The package contains a detached signature for the manifest as well as a separate signature on the downloadable archive.

Run `python3 -I xray-admin.py --demo` before reviewing the [installation and upgrade guide](GUIDE.md). To check the executable alone, run `sha256sum -c SHA256SUMS` in the bundle. This last check alone does not authenticate the release.
