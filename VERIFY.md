# Verify Xray Admin 1.4.0

This release uses ML-DSA-87 with a new release-specific key. The private key was used only to sign this version. It is separate from any Xray server key. Verification requires OpenSSL 3.5 or newer with ML-DSA-87 support, Bash and GNU coreutils. Verify as an ordinary user. The demo and verification scripts do not need root.

## Before extracting

Obtain the signed archive, the matching `.mldsa87` signature and the public `.pem` key from the same release. Compare the public key's SHA-256 with a trusted copy received separately. An attacker who could replace both the key and signature could also replace instructions from the same source.

```bash
echo 'e8af26a7cd1c64c57fac91112c6520f6767c1d156f260aee508c3963aea176b2  Xray-Admin-1.4.0-ML-DSA-87.pem' | sha256sum --check - &&
openssl pkeyutl -verify -rawin -pubin -inkey Xray-Admin-1.4.0-ML-DSA-87.pem \
  -in xray-admin-1.4.0-signed.tar.gz -sigfile xray-admin-1.4.0-signed.tar.gz.mldsa87
```

Continue only if both commands succeed. Extract the archive into a fresh directory as an ordinary user.

```bash
tar -xzf xray-admin-1.4.0-signed.tar.gz && cd xray-admin-1.4.0
```

## Verify the extracted files

Check the following SHA-256 against the verifier hash supplied independently for this release before running the script.

```bash
echo '1fd986c07fbb9bc13701ca90da90c3a1206e5afc3a36d6865e60d0f9a33a2877  verify.sh' | sha256sum --check - &&
/usr/bin/bash -p ./verify.sh
```

The verifier checks the public key, verifies the signed manifest and validates the listed files. Wait for **VERIFIED**. Stop if any check fails. The package contains a detached signature for the manifest as well as a separate signature on the downloadable archive.

Run `python3 -I xray-admin.py --demo` before reviewing the [installation and upgrade guide](GUIDE.md). To check the executable alone, run `sha256sum -c SHA256SUMS` in the bundle. This last check alone does not authenticate the release.
