<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset=".github/preview-443-mobile-dark.webp">
    <source media="(max-width: 600px)" srcset=".github/preview-443-mobile-light.webp">
    <source media="(prefers-color-scheme: dark)" srcset=".github/preview-443-dark.webp">
    <img alt="Xray Admin for Linux. The demo shows gateway.example.org:443 and four sample devices with individual onion routes." src=".github/preview-443-light.webp" width="780">
  </picture>
  <br><br>
  <a href="https://github.com/vvilla-01/xray-admin/releases/download/v1.6.0/xray-admin-1.6.0-signed.tar.gz"><img alt="Download signed Xray Admin 1.6.0 for Linux" src=".github/download.png" width="146"></a>
  <a href="https://github.com/vvilla-01/xray-admin/releases/tag/v1.6.0"><picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/verify-dark.png">
    <img alt="Verify the ML-DSA-87 signature" src=".github/verify-light.png" width="102">
  </picture></a>
</p>

<p align="center">
  <a href="GUIDE.md">Setup guide</a> &nbsp; · &nbsp; <a href="GUIDE.md#large-profiles">Large QR profiles</a> &nbsp; · &nbsp; <a href="GUIDE.md#change-the-reality-fingerprint">Fingerprints</a> &nbsp; · &nbsp; <a href="GUIDE.md#keyboard-reference">Shortcuts</a> &nbsp; · &nbsp; <a href="THIRD_PARTY.md">Licenses</a>
</p>

## Quick install

Close Xray Admin and paste this line into **Bash** on your [Xray gateway](GUIDE.md#check-compatibility-before-installing). It installs the latest stable release. Run as root or use sudo when prompted.

```bash
(s=$(curl -qfsS --max-filesize 16384 https://raw.githubusercontent.com/vvilla-01/xray-admin/main/install.sh) && sha256sum -c <(echo '848d29e7a471a04dc4a10c66c079b9f4a3394f998d9e2b026954ec7a3789e742  -') <<<"$s" && bash -p <<<"$s")
```

Open with **`xray-admin`** as root or **`sudo /usr/local/sbin/xray-admin`**.

Requires curl, GNU coreutils, tar, grep, Python 3.9+ with curses and OpenSSL 3.5+ with ML-DSA-87. The [installer](install.sh) verifies the release signature, backs up older versions and leaves Xray running. [How verification works](SECURITY.md#installing-a-release) · [Manual verification](VERIFY.md) · [Rollback](GUIDE.md#manual-manager-updates)
