# Verify Xray Admin 1.1.0

From your downloads directory, check the archive against the published [release checksum](releases/SHA256SUMS) before extracting it. These commands assume Linux with GNU coreutils.

```bash
curl --fail --location --proto '=https' --proto-redir '=https' \
  https://raw.githubusercontent.com/vvilla-01/xray-admin/main/releases/SHA256SUMS \
  -o xray-admin-1.1.0.sha256 &&
sha256sum -c xray-admin-1.1.0.sha256
```

You should see `xray-admin-1.1.0.tar.gz: OK`. If verification fails, stop and discard the file. Once it passes, unpack it and check the executable.

```bash
tar -xzf xray-admin-1.1.0.tar.gz &&
cd xray-admin-1.1.0 &&
sha256sum -c SHA256SUMS
```

The SHA-256 of `xray-admin.py` for this version is

```text
967bcbd92c5df57ef3db347b1b2ac1d6bc7e74c249c2e80a895d40bfbf871728
```

These checks detect changes to the downloaded files. Checksums from the same repository do not provide independent proof of authorship. The archive has no developer signature.

Run the demo as an ordinary user before considering installation.

```bash
python3 -I xray-admin.py --demo
```

See the [compatibility checklist and setup guide](GUIDE.md) before using the manager with a live gateway.

