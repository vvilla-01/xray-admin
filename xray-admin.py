#!/usr/bin/python3 -I
"""Local administrator for an Xray VLESS + REALITY gateway. See --help."""
from __future__ import annotations

import argparse
import base64
import copy
import curses as cu
import datetime
import errno
import fcntl
import gzip
import hashlib
import ipaddress
import json
import locale
import math
import os
from pathlib import Path
import re
import resource
import secrets
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
import urllib.parse as url
import uuid
import zlib

import contextlib
import http.client
import io
import platform
import socket
import ssl
import urllib.error
import urllib.request
import zipfile

VERSION = "1.6.0"
DEFAULT = Path("/usr/local/etc/xray/config.json")
STATE = Path("/var/lib/xray-admin")
VISION = "xtls-rprx-vision"
ONION = r"regexp:\.onion$"
PORT = 8443
DEMO_PORT = 443
UNIT = "xray.service"
LIMIT = 8 * 1024 * 1024
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
REVEAL_SECONDS = 60
DEFAULT_FP = "chrome"
# Presets shared by Xray-core and v2rayNG, plus free entry for other supported names.
FINGERPRINTS = (
    ("c", "Chrome", "chrome"), ("f", "Firefox", "firefox"),
    ("s", "Safari", "safari"), ("i", "iOS", "ios"),
    ("a", "Android", "android"), ("e", "Edge", "edge"),
    ("3", "360", "360"), ("t", "Tencent QQ", "qq"),
    ("r", "Random", "random"), ("z", "Randomized", "randomized"),
    ("x", "Custom...", None),
)


class Problem(Exception):
    """A diagnostic safe for terminal display."""


class PathProblem(Problem):
    """Show the same actionable, non-mutating diagnostic in the TUI and the CLI."""
    def __init__(self, path, reason, fix, st=None):
        raw = os.fsdecode(path)
        safe = raw.isascii() and raw.isprintable()
        display = raw if safe else ascii(raw)
        self.lines = ["Path  " + display]
        if st is not None:
            self.lines.append("Mode  %04o (%s)   UID %d   GID %d" %
                              (stat.S_IMODE(st.st_mode), stat.filemode(st.st_mode), st.st_uid, st.st_gid))
        self.lines += [reason, "", "Recommended fix"]
        if safe:
            self.lines.extend(line.replace("{path}", shlex.quote(raw)) for line in fix.splitlines())
        else:
            self.lines.append("Inspect this path locally. Use a trusted path with a printable name.")
        self.lines += ["", "After review, retry the installer or run xray-admin --check."]
        super().__init__(" ".join(self.lines))


def file_error(exc, fallback=None):
    """Never guess an owner, grant broad access, or echo a program's stderr."""
    path = exc.filename or fallback
    if path is None:
        return Problem("File operation failed. Check access and available disk space.")
    if exc.errno == errno.ELOOP:
        return PathProblem(path, "Refusing a symbolic link.",
                           "Use a real, trusted file or directory here. Inspect the link first.\nnamei -l -- {path}")
    if exc.errno == errno.EROFS:
        return PathProblem(path, "The filesystem is read-only.",
                           "Use a writable installation or state directory. Check the mount.\nfindmnt -T {path}")
    if exc.errno in (errno.EPERM, errno.EACCES):
        hint = ("Run the live manager as root. " if os.geteuid() != 0 else "")
        return PathProblem(path, "Operating system denied access.",
                           hint + "Check parent traversal, file access, ACLs and mount restrictions.\nnamei -l -- {path}")
    if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EISDIR, errno.EEXIST):
        return PathProblem(path, "Missing or unexpected filesystem entry.",
                           "Restore the expected file or directory from a trusted source.\nnamei -l -- {path}")
    if exc.errno in (errno.ENOSPC, errno.EDQUOT):
        return PathProblem(path, "Insufficient storage.", "Check free space and quotas on the target filesystem.")
    return PathProblem(path, "File operation failed.", "Check the path and filesystem status.\nnamei -l -- {path}")


class Cancel(Exception):
    pass


def require(ok, message):
    if not ok:
        raise Problem(message)


def strict_json(data):
    def obj(pairs):
        out = dict(pairs)
        require(len(out) == len(pairs), "Duplicate JSON key. Resolve it before editing.")
        return out
    def finite(value):
        number = float(value)
        require(math.isfinite(number), "Non-finite numbers are not supported.")
        return number
    try:
        if isinstance(data, (bytes, bytearray)):
            data = data.decode("utf-8")
        return json.loads(data, object_pairs_hook=obj, parse_float=finite, parse_constant=finite)
    except (ValueError, UnicodeError, RecursionError):
        raise Problem("Expected strict UTF-8 JSON without comments. No edit made.") from None


def packed(obj):
    return (json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()


def clean(value):
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in str(value))


def one(items, why):
    items = list(items)
    require(len(items) == 1, why)
    return items[0]


def client_uuid(value):
    require(isinstance(value, str) and value and value.upper() not in ("CENSORED", "REDACTED"),
            "Missing or redacted device ID. Use the live gateway config.")
    if len(value.encode()) <= 30:
        return str(uuid.uuid5(uuid.UUID(int=0), value))
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise Problem("Invalid VLESS client ID.") from None


def inspect_config(c):
    """Return references into the supplied tree. Refuse ambiguous inbound layouts."""
    try:
        ib = one((i for i in c["inbounds"] if i.get("tag") == "vless-in"),
                 "Expected one inbound tagged vless-in.")
        s = ib["settings"]
        st = ib["streamSettings"]
        require(ib["protocol"] == "vless" and st.get("security") == "reality" and
                st.get("method", st.get("network", "raw")) in ("raw", "tcp") and
                not st.get("rawSettings") and not st.get("tcpSettings"),
                "This manager supports the gateway's RAW/TCP VLESS + REALITY inbound.")
        name = one((k for k in ("users", "clients") if k in s), "Expected users or clients, not both.")
        users = s[name]
        reality = st["realitySettings"]
        require(isinstance(users, list) and isinstance(reality, dict) and
                isinstance(reality.get("privateKey"), str) and reality.get("privateKey") and
                all(isinstance(reality.get(k), list) and reality[k] and
                    all(isinstance(a, str) for a in reality[k]) for k in ("serverNames","shortIds")) and
                isinstance(s["decryption"], str) and isinstance(c["outbounds"], list) and
                isinstance(c["routing"]["rules"], list), "Unexpected Xray layout.")
        require(not c["routing"].get("script"), "Scripted routing requires a manual review.")
        ids = [client_uuid(u["id"]) for u in users]
        emails = [u.get("email", "").casefold() for u in users if u.get("email")]
        require(len(ids) == len(set(ids)) and len(emails) == len(set(emails)),
                "Duplicate VLESS identity. Resolve manually to avoid changing the wrong device.")
        tags = [o["tag"] for o in c["outbounds"] if o.get("tag")]
        require(len(tags) == len(set(tags)), "Duplicate outbound tags. Check your config.")
        require(not any(str(reality.get(k, "")).upper() in ("CENSORED", "REDACTED")
                        for k in ("privateKey", "mldsa65Seed"))
                and s["decryption"].upper() not in ("CENSORED", "REDACTED"),
                "Use the original config on the gateway, not a redacted copy.")
        return ib, users, reality
    except (KeyError, TypeError, AttributeError, IndexError):
        raise Problem("Unexpected layout. Check vless-in, REALITY, routing rules and outbounds.") from None


def gateway_port(c):
    ib = inspect_config(c)[0]
    for i in c["inbounds"]:
        if i.get("tag") == "dokodemo-in":
            target = i.get("settings", {})
            if target.get("rewritePort", target.get("port")) == ib.get("port"):
                if type(i.get("port")) is int:
                    return i["port"]
    return PORT


def user_flow(c, u):
    return u.get("flow") or inspect_config(c)[0]["settings"].get("flow", "")


def is_onion(r):
    return r.get("domain") in ([ONION], ["domain:onion"])


def onion_template(c):
    why = "Expected your single .onion fallback rule and flat SOCKS outbound tagged onion."
    rule = one((r for r in c["routing"]["rules"] if is_onion(r) and
                r.get("outboundTag") == "onion" and "user" not in r), why)
    ob = one((o for o in c["outbounds"] if o.get("tag") == "onion"), why)
    s = ob.get("settings", {})
    require(ob["protocol"] == "socks" and set(s) == {"address", "port"} and
            ob is not c["outbounds"][0] and
            set(rule) <= {"type", "domain", "outboundTag", "inboundTag"} and
            isinstance(s["port"], int) and s["address"], why)
    return rule, ob


def rule_users(rule):
    """Xray StringList accepts an array or a comma-separated string."""
    field = rule.get("user", [])
    if isinstance(field, str):
        return field.split(",")
    require(isinstance(field, list) and all(isinstance(v, str) for v in field),
            "Unsupported routing user selector. Review it manually.")
    return field


def named_rules(c, email):
    if not email:
        return []
    return [r for r in c["routing"]["rules"] if email in rule_users(r)]


def route_label(c, user):
    rules = [r for r in named_rules(c, user.get("email")) if is_onion(r)]
    if len(rules) == 1:
        return rules[0].get("outboundTag", "custom")
    if rules:
        return "multiple"
    try:
        onion_template(c)
        return "shared"
    except Problem:
        return "unmapped"


def available_label(c, label, current=None):
    label = label.strip()
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@+-]{0,62}", label),
            "Use a unique label of 1-63 letters, digits, dots, underscores, +, @ or hyphens.")
    old = current.get("email") if current else None
    names = [str(u.get("email", "")).casefold() for inbound in c["inbounds"]
             for key in ("users", "clients", "accounts")
             for u in (inbound.get("settings", {}).get(key) or [])
             if isinstance(u, dict) and u is not current]
    require(not old or old.casefold() not in names,
            "Another inbound shares this routing identity. Review the accounts manually.")
    for r in c["routing"]["rules"]:
        for name in rule_users(r):
            if current is not None:
                require(not name.startswith("regexp:"),
                        "A user routing expression could change the route. Review it before renaming.")
                if old and name == old:
                    continue
            names.append(name.casefold())
    require(label.casefold() not in names,
            "That label already belongs to a device or routing rule.")
    return label


def rename_device(c, index, label):
    """Update only the VLESS identity label and its exact routing references."""
    u = inspect_config(c)[1][index]
    require(not u.get("reverse"), "Review reverse services manually before renaming.")
    old = u.get("email")
    label = available_label(c, label, current=u)
    require(label != old, "That is already the device label.")
    rules = named_rules(c,old)
    for rule in rules:
        changed = [label if name == old else name for name in rule_users(rule)]
        rule["user"] = ",".join(changed) if isinstance(rule["user"], str) else changed
    u["email"] = label
    inspect_config(c)
    return len(rules)


def provision(c, label, dedicated=True):
    ib, users, _ = inspect_config(c)
    label = available_label(c,label)
    fallback, base = onion_template(c)
    flows = {user_flow(c, u) for u in users}
    require(len(flows) <= 1 and flows <= {"", VISION}, "Mixed or unsupported VLESS flows.")
    flow = next(iter(flows), ib["settings"].get("flow") or VISION)
    user = {"id": str(uuid.uuid4()), "email": label, "flow": flow}
    if dedicated:
        # The fallback points at Tor. Distinct opaque credentials act as isolation labels.
        ob = copy.deepcopy(base)
        tag = "onion-" + secrets.token_hex(5)
        ob["tag"] = tag
        ob["settings"].update(user=secrets.token_urlsafe(15), **{"pass": secrets.token_urlsafe(21)})
        rule = copy.deepcopy(fallback)
        rule.update(user=[label], outboundTag=tag)
        rules = c["routing"]["rules"]
        rules.insert(rules.index(fallback), rule)
        outs = c["outbounds"]
        outs.insert(outs.index(base), ob)
    users.append(user)
    inspect_config(c)
    return user


def referenced(x, tag):
    if isinstance(x, list):
        return any(referenced(v, tag) for v in x)
    if isinstance(x, dict):
        return any(referenced(v, tag) for v in x.values())
    return x == tag


def revoke(c, index):
    """Remove an account. Prune only its exclusive, recognized .onion mapping."""
    _, users, _ = inspect_config(c)
    u = users[index]
    require(not u.get("reverse"), "This user also configures reverse service. Review it manually.")
    label = u.get("email", "")
    pieces = named_rules(c, label)
    result = "No other routing changes."
    if pieces:
        r = one(pieces, "Multiple user-specific rules. Review them manually before removal.")
        tag = r.get("outboundTag", "")
        require(r["user"] == [label] and is_onion(r) and tag.startswith("onion-") and
                set(r) <= {"type", "domain", "user", "outboundTag", "inboundTag"},
                "Custom or shared routing rule. Refusing to delete other users' routes.")
        ob = one((o for o in c["outbounds"] if o.get("tag") == tag and o["protocol"] == "socks"),
                 "The paired SOCKS outbound could not be identified.")
        require(all(other is u or other.get("email") != label for i in c["inbounds"]
                    for k in ("users", "clients") for other in i.get("settings", {}).get(k, [])
                    if isinstance(other, dict)), "Another inbound uses this routing identity.")
        c["routing"]["rules"].remove(r)
        remaining = dict(c, outbounds=[o for o in c["outbounds"] if o is not ob])
        if referenced(remaining, tag) or c["routing"].get("balancers") or ob is c["outbounds"][0]:
            result = "Retained referenced SOCKS outbound " + clean(tag) + "."
        else:
            c["outbounds"].remove(ob)
            result = "Also remove exclusive Tor route " + clean(tag) + "."
    users.pop(index)
    inspect_config(c)
    return result


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(s):
    try:
        require(isinstance(s, str) and re.fullmatch(r"[a-zA-Z0-9_-]+", s),
                "Invalid base64url key material. Use an original Xray value.")
        return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)
    except (ValueError, TypeError):
        raise Problem("Invalid key encoding.") from None


# Standard PKCS#8 seed encodings for OpenSSL pkey. Key data goes only to stdin.
KEY_FORMATS = {
    "X25519":     ("302e020100300506032b656e04220420", 32, 32),
    "ML-KEM-768": ("3054020100300b060960864801650304040204428040", 64, 1184),
    "ML-DSA-65":  ("3034020100300b060960864801650304031204228020", 32, 1952),
}


def public_value(kind, value):
    prefix, size, n = KEY_FORMATS[kind]
    seed = unb64(value)
    require(len(seed) == size, "Unexpected " + kind + " private key length.")
    try:
        p = subprocess.run(["/usr/bin/openssl", "pkey", "-inform", "DER", "-pubout",
                            "-outform", "DER"], input=bytes.fromhex(prefix) + seed,
                           capture_output=True, timeout=8, env={"LC_ALL": "C"})
    except PermissionError as exc:
        raise file_error(exc, "/usr/bin/openssl") from None
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode or len(p.stdout) != n + (12 if kind == "X25519" else 22):
        return None
    return b64(p.stdout[-n:])


def client_encryption(raw, suggested="", require_derivation=False):
    """Use only the public client form. Never reuse a server key in a share URI."""
    if raw == "none":
        require(suggested in ("", "none"), "Client encryption conflicts with this server.")
        return "none"
    parts = raw.split(".")
    require(len(parts) >= 4 and parts[0] == "mlkem768x25519plus" and
            parts[1] in ("native", "xorpub", "random"), "Unrecognized VLESS decryption format.")
    priv = [v for v in parts[3:] if len(v) >= 20]
    require(priv, "Missing VLESS encryption key.")
    if suggested:
        arr = suggested.split(".")
        require(len(arr) >= 4 and arr[:2] == parts[:2] and arr[2] in ("0rtt", "1rtt")
                and re.fullmatch(r"[A-Za-z0-9_.-]+", suggested),
                "Supply the client's matching VLESS encryption value, never server decryption.")
        values = [v for v in arr[3:] if len(v) >= 20]
        require(len(values) == len(priv), "VLESS key counts differ.")
    else:
        require(len(priv) == len(parts) - 3,
                "Custom padding detected. Use a working v2rayNG link as a template.")
        values = [""] * len(priv)
    output = []
    for s, supplied in zip(priv, values):
        size = len(unb64(s))
        require(size in (32, 64), "Unsupported VLESS key size.")
        kind = "X25519" if size == 32 else "ML-KEM-768"
        computed = public_value(kind, s)
        require(not require_derivation or computed,
                "Cannot recheck changed VLESS keys locally. Verify the client settings.")
        if supplied:
            require(len(unb64(supplied)) == KEY_FORMATS[kind][2] and supplied not in priv
                    and (computed is None or computed == supplied),
                    "The client encryption key does not match the server.")
        require(computed or supplied, "OpenSSL cannot derive " + kind +
                ". Use a working client link or provide the public encryption value.")
        output.append(computed or supplied)
    return suggested or ".".join(parts[:2] + ["1rtt"] + output)


def hostname(name):
    v = name.strip()
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1]
    require(v and "%" not in v, "Set a reachable host without a URL, path or port.")
    try:
        ip = ipaddress.ip_address(v)
        require(not (ip.is_unspecified or ip.is_loopback or ip.is_multicast),
                "Use the address your phone reaches, not a loopback or wildcard address.")
        return str(ip)
    except ValueError:
        try:
            v = v.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise Problem("Invalid DNS name.") from None
        require(len(v) <= 253 and v != "localhost" and not v.endswith(".localhost") and
                not re.fullmatch(r"[0-9.]+", v) and all(re.fullmatch(
                r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", p) for p in v.split(".")),
                "Enter a valid hostname or IP address without the port.")
        return v


def profile_binding(ib, reality):
    # SNI and short ID are checked independently. Order and unrelated settings
    # such as server logging should not invalidate a working client.
    identity = [reality["privateKey"], reality.get("mldsa65Seed") or "",
                ib["settings"]["decryption"]]
    return hashlib.sha256(packed(identity)).hexdigest()


def checked_fingerprint(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,40}", value)
            and value.lower() not in ("unsafe", "hellogolang"), "Invalid REALITY fingerprint.")
    return value


def client_profile(c, host, port, args=None, *, template=False, recheck=False):
    ib, _, r = inspect_config(c)
    q = dict(args or {})
    require(re.fullmatch(r"[0-9]{1,5}", str(port)) and 1 <= int(port) <= 65535,
            "The client port must be between 1 and 65535.")
    require(q.get("security", "reality") == "reality" and q.get("type", "tcp") in ("tcp", "raw")
            and q.get("headerType", "none") in ("none", ""), "Only RAW/TCP REALITY is supported.")
    require(all(str(value).lower() in ("", "0", "false") for field, value in q.items()
                if field.lower() in ("allowinsecure", "insecure", "allow_insecure")),
            "Refusing an insecure profile.")
    require(not any(q.get(f) for f in ("fm", "ech", "pcs", "vcn", "alpn", "host", "path")),
            "Extra client transport options detected. Review this custom profile manually.")
    names, ids = r.get("serverNames", []), r.get("shortIds", [])
    require(names and ids, "Missing REALITY serverNames or shortIds.")
    sni = q.get("sni", names[0])
    sid = q.get("sid", "" if template else ids[0])
    require(sni in names and sni and re.fullmatch(r"[a-zA-Z0-9.-]+", sni),
            "Client SNI must match a REALITY server name.")
    require(re.fullmatch(r"(?:[a-fA-F0-9]{2}){0,8}", sid) and sid.lower() in
            [s.lower() for s in ids], "Short ID does not match the selected server.")
    fp = checked_fingerprint(q.get("fp") or DEFAULT_FP)
    spx = q.get("spx") or "/"
    require(spx.startswith("/") and len(spx) <= 2048 and spx.isprintable(),
            "Invalid REALITY spider path.")
    pbk = public_value("X25519", r["privateKey"])
    require(not recheck or pbk, "Cannot recheck the changed REALITY key locally.")
    supplied = q.get("pbk", "")
    require(not (supplied and pbk and supplied != pbk), "REALITY public key mismatch.")
    public = pbk or supplied
    require(public and len(unb64(public)) == 32 and public != r["privateKey"],
            "Provide the client's public REALITY key or install OpenSSL.")
    enc = client_encryption(ib["settings"]["decryption"], q.get("encryption", ""), recheck)
    params = {"type": "tcp", "security": "reality", "encryption": enc, "pbk": public,
              "fp": fp, "sni": sni, "sid": sid, "spx": spx}
    verify = q.get("pqv", "")
    seed = r.get("mldsa65Seed")
    require(not (recheck and seed and not verify),
            "Saved profile lacks ML-DSA verification. Check the changed server settings.")
    if seed and (not template or verify):
        auto = public_value("ML-DSA-65", seed)
        require(not recheck or auto, "Cannot recheck changed ML-DSA keys locally.")
        require(verify or auto, "OpenSSL 3.5+ is needed for ML-DSA. Import a working link or supply Verify.")
        require(not (verify and auto and verify != auto), "ML-DSA Verify mismatch.")
        params["pqv"] = auto or verify
        require(len(unb64(params["pqv"])) == 1952, "Invalid ML-DSA-65 verification key.")
    elif verify:
        raise Problem("This server is missing the corresponding ML-DSA seed.")
    binding = profile_binding(ib,r)
    result = {"host": hostname(host), "port": int(port), "params": params, "binding": binding}
    visible = url.unquote(json.dumps(result))
    keys = [r["privateKey"], seed] + [v for v in ib["settings"]["decryption"].split(".")[3:] if len(v) >= 20]
    require(all(k not in visible for k in keys if k), "Refusing to export server secrets.")
    return result


def import_template(c, text):
    try:
        u = url.urlsplit(text.strip())
        pairs = url.parse_qsl(u.query, keep_blank_values=True, max_num_fields=40)
        q = dict(pairs)
        require(u.scheme == "vless" and u.hostname and u.port and u.username and not u.password
                and not u.path and q.get("security") == "reality" and q.get("pbk") and
                q.get("sni") and len(q) == len(pairs), "Use one complete VLESS REALITY share link.")
        require("encryption" in q or inspect_config(c)[0]["settings"]["decryption"] == "none",
                "Client link lacks the custom encryption field.")
        result = client_profile(c, u.hostname, u.port, q, template=True)
        require(url.unquote(u.username) not in json.dumps(result),
                "Template includes the old device ID in another field.")
        return result
    except (ValueError, TypeError, UnicodeError):
        raise Problem("Malformed VLESS link. Check the original on your phone.") from None


def share_uri(c, user, profile):
    ib, users, r = inspect_config(c)
    require(user in users, "Device no longer exists.")
    require(not user.get("reverse"), "Reverse users are not supported for QR export.")
    require(profile and profile["binding"] == profile_binding(ib,r),
            "Server settings changed. Configure the client profile again with P.")
    params = dict(profile["params"])
    flow = user_flow(c, user)
    require(flow in (VISION, ""), "Unsupported client flow.")
    if flow:
        params["flow"] = flow
    name = user.get("email") or "Xray"
    host = profile["host"]
    if ":" in host:
        host = "[" + host + "]"
    qs = url.urlencode(params, quote_via=url.quote)
    return f'vless://{client_uuid(user["id"])}@{host}:{profile["port"]}?{qs}#{url.quote(name, safe="")}'


def qr_payload(uri):
    """For near-limit links, shorten only the name and omit v2rayNG defaults."""
    if len(uri) <= 2953:
        return uri
    base, _, label = uri.partition("#")
    # v2rayNG defaults to TCP. REALITY defaults to "/" for an empty spider path.
    if base.endswith("&spx=%2F"):
        base = base[:-8]
    base = base.replace("&spx=%2F&", "&")
    if len(base) + len(label) + 1 > 2953:
        base = base.replace("?type=tcp&", "?")
    if len(base) + len(label) + 1 <= 2953:
        return base + "#" + label
    if len(base) <= 2953:
        return base
    return uri


# Storage and service control ---------------------------------------------------

def write_private(path, data):
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)


def check_permissions(path, st, *, private=False, directory=False, executable=False, owner=0):
    """Produce narrow repair suggestions. A diagnostic must never change the path."""
    if stat.S_ISLNK(st.st_mode):
        raise PathProblem(path, "Symbolic link in a protected path.",
                          "Inspect the link. Use a real, trusted directory or file here.\nnamei -l -- {path}", st)
    if not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)):
        kind = "directory" if directory else "regular file"
        raise PathProblem(path, "Expected a " + kind + ".",
                          "Check the path and restore the correct " + kind + ".\nnamei -l -- {path}", st)
    if not directory and st.st_nlink != 1:
        raise PathProblem(path, "Hard-linked file in a protected path.",
                          "Inspect the links. Restore a separate, trusted copy with only one link.", st)
    owner = os.geteuid() if private else owner
    issues, fixes = [], []
    if st.st_uid != owner:
        who = "root" if owner == 0 else str(owner)
        issues.append("Expected owner " + who + ".")
        fixes += ["Verify the source and contents before changing ownership.",
                  "chown --no-dereference " + who + " -- {path}"]
    if private:
        mode = 0o700 if directory else 0o600
        if (st.st_mode & 0o077 if directory else st.st_mode & 0o7177):
            issues.append("Private state requires mode %04o." % mode)
            fixes.append("chmod %04o -- {path}" % mode)
    else:
        changes = []
        if not directory and st.st_mode & 0o6000:
            issues.append("Unexpected setuid or setgid bit.")
            changes.append("ug-s")
        writable = ("g" if st.st_mode & 0o020 else "") + ("o" if st.st_mode & 0o002 else "")
        if writable:
            issues.append({"g": "Group write access is enabled.",
                           "o": "Public write access is enabled.",
                           "go": "Group and public write access are enabled."}[writable])
            changes.append(writable + "-w")
        if executable and not st.st_mode & 0o100:
            issues.append("The owner cannot execute this file.")
            changes.append("u+x")
        if changes:
            fixes.append("chmod " + ",".join(changes) + " -- {path}")
    if issues:
        raise PathProblem(path, " ".join(issues), "\n".join(fixes), st)


def trusted_parents(path):
    require(path.is_absolute(), "Expected an absolute system path.")
    for parent in reversed(path.parents):
        check_permissions(parent, parent.lstat(), directory=True)


def trusted_command(name):
    command = shutil.which(name, path=SAFE_PATH)
    if not command:
        # which() silently skips non-executable files. Diagnose those explicitly.
        for directory in SAFE_PATH.split(os.pathsep):
            candidate = Path(directory) / name
            try:
                st = candidate.lstat()
            except FileNotFoundError:
                continue
            trusted_parents(candidate)
            check_permissions(candidate, st, executable=True)
            raise PathProblem(candidate, "Program is not executable.",
                              "Inspect mount and execution restrictions.\nfindmnt -T {path}", st)
        raise Problem("Missing required system program " + name + ". Install it in the system path.")
    path = Path(command)
    trusted_parents(path)
    check_permissions(path, path.lstat(), executable=True)
    return str(path)


def check_file(path, st, *, private=False, limit=LIMIT):
    check_permissions(path, st, private=private, owner=os.geteuid())
    if st.st_size > limit:
        raise PathProblem(path, "File exceeds the %d byte limit." % limit,
                          "Review its contents and restore an appropriately sized copy.", st)


def read_bytes(path, *, private=False, limit=LIMIT):
    # Check the file we actually opened. Never follow a link or block on a pipe.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise file_error(exc, path) from None
        raise
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        check_file(path, st, private=private, limit=limit)
        data = f.read(st.st_size + 1)
        end = os.fstat(fd)
        require(len(data) == st.st_size == end.st_size and st.st_ctime_ns == end.st_ctime_ns
                and os.path.samestat(st, path.lstat()), "File changed while reading. Reload and retry.")
        return data


def instance_lock(path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        check_file(path, os.fstat(fd), private=True)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return os.fdopen(fd, "r+b")
    except BaseException as exc:
        os.close(fd)
        if isinstance(exc, BlockingIOError):
            raise Problem("Another administrator is running.") from None
        raise


def mkdir_safe(d):
    try:
        d.mkdir(mode=0o700, exist_ok=True)
    except FileExistsError:
        pass  # Explain the wrong entry type or link below, without following it.
    check_permissions(d, d.lstat(), directory=True, private=True)


def cmd(args, seconds=15):
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=seconds, check=False, cwd="/",
                              env={"PATH": SAFE_PATH, "LC_ALL": "C", "SYSTEMD_PAGER": "cat"})
    except PermissionError as exc:
        raise file_error(exc, args[0]) from None
    except (OSError, subprocess.TimeoutExpired):
        return None


class Gateway:
    def __init__(self, file, root, demo=False):
        self.file, self.root, self.demo = Path(file), Path(root), demo
        self.bin = self.systemctl = None
        if not demo:
            require(os.geteuid() == 0, "Run the live manager as root.")
            trusted_parents(self.file)
            trusted_parents(self.root)
            self.bin = trusted_command("xray")
            self.systemctl = trusted_command("systemctl")
        self.backups = self.root / "backups"
        self.exports = self.root / "exports"
        self.clientfile = self.root / "profile.json"
        for d in (self.root, self.backups, self.exports):
            mkdir_safe(d)
        self.lock = instance_lock(self.root / "instance.lock")
        try:
            self.release = self.version()
        except BaseException:
            self.lock.close()
            raise

    def version(self):
        if self.demo:
            return "demo"
        res = cmd([self.bin, "version"])
        m = res and re.search(rb"Xray ([0-9.]+)", res.stdout)
        require(m, "Could not get the installed Xray version.")
        return m[1].decode("ascii")

    def active(self):
        if self.demo:
            return True
        r = cmd([self.systemctl, "is-active", "--quiet", UNIT], 6)
        return bool(r and not r.returncode)

    def restart(self):
        if self.demo:
            return True
        r = cmd([self.systemctl, "restart", UNIT], 60)
        if not r or r.returncode:
            return False
        time.sleep(1.3)
        return self.active()

    def validate(self, path):
        if self.demo:
            inspect_config(strict_json(read_bytes(path)))
            return
        r = cmd([self.bin, "run", "-test", "-config", str(path)], 35)
        # Xray can include sensitive settings in errors. Never echo its raw output.
        require(r and r.returncode == 0,
                "Xray validation failed or timed out. Inspect the live config locally. No edit applied.")

    def load(self):
        raw = read_bytes(self.file)
        cfg = strict_json(raw)
        inspect_config(cfg)
        return raw, cfg

    def check_snapshot(self, original):
        require(read_bytes(self.file) == original,
                "The config changed outside this session. Refresh and try again.")

    def saved_profile(self, c):
        self.profile_issue = ""
        if not self.clientfile.exists():
            self.profile_issue = "No gateway address is saved. The public endpoint cannot be inferred from the server."
            return None
        raw = read_bytes(self.clientfile, private=True)
        ib, _, reality = inspect_config(c)
        try:
            p = strict_json(raw)
            require(isinstance(p, dict) and isinstance(p.get("params"), dict)
                    and isinstance(p.get("host"), str) and type(p.get("port")) is int
                    and isinstance(p.get("binding"), str) and re.fullmatch("[0-9a-f]{64}",p["binding"]),
                    "Saved client settings are incomplete.")
            # Accept the legacy binding without writing files during --check.
            legacy = hashlib.sha256(packed([reality, ib["settings"]["decryption"]])).hexdigest()
            changed = p["binding"] not in (profile_binding(ib,reality), legacy)
            verified = client_profile(c, p["host"], p["port"], p["params"],
                                      template=True, recheck=changed)
            require(verified == dict(p, binding=verified["binding"]),
                    "The saved client parameters no longer match the gateway.")
            return verified
        except PathProblem:
            raise
        except Problem as exc:
            self.profile_issue = str(exc)
        except (ValueError, TypeError, AttributeError, KeyError):
            self.profile_issue = "The saved client profile is malformed."
        return None

    def save_profile(self, p):
        mkdir_safe(self.root)
        temp = self.root / ("profile." + stamp())
        write_private(temp, packed(p))
        try:
            os.replace(temp, self.clientfile)
            sync_dir(self.root)
        finally:
            temp.unlink(missing_ok=True)

    def profile_snapshot(self):
        mkdir_safe(self.root)
        try:
            return read_bytes(self.clientfile, private=True)
        except FileNotFoundError:
            return None

    def check_client(self, raw, snapshot):
        self.check_snapshot(raw)
        require(self.profile_snapshot() == snapshot, "Client settings changed. Press F to reload.")

    def update_fingerprint(self, raw, current, fp):
        """Validate a single-field edit without rebuilding the saved template from defaults."""
        checked_fingerprint(fp)
        self.check_snapshot(raw)
        changed = "Client settings changed. Press F on the device list to reload."
        require(current and self.clientfile.exists(), changed)
        original = read_bytes(self.clientfile, private=True)
        require(self.saved_profile(strict_json(raw)) == current, changed)
        candidate = copy.deepcopy(current)
        candidate["params"]["fp"] = fp
        check_profile(self, candidate)
        self.check_snapshot(raw)
        require(read_bytes(self.clientfile, private=True) == original, changed)
        # Keep even a validated legacy binding unchanged in the saved file.
        stored = strict_json(original)
        stored["params"]["fp"] = fp
        self.save_profile(stored)
        return candidate

    def backup(self, raw):
        self.check_snapshot(raw)
        mkdir_safe(self.backups)
        path = self.backups / (stamp() + ".bak")
        write_private(path, raw)
        sync_dir(self.backups)
        return path

    def backup_list(self):
        mkdir_safe(self.backups)
        return sorted((p for p in self.backups.glob("*.bak") if
                      re.fullmatch(r"\d{8}-\d{6}-[0-9a-f]{6}\.bak", p.name)), reverse=True)

    def stage(self, path, raw):
        # Stage on the same filesystem and preserve service access, ACLs and labels.
        write_private(path, raw)
        st = self.file.lstat()
        if not self.demo:
            os.chown(path, st.st_uid, st.st_gid)
        shutil.copystat(self.file, path)
        os.utime(path, None)
        if stat.S_IMODE(path.stat().st_mode) != stat.S_IMODE(st.st_mode):
            raise PathProblem(self.file, "Could not preserve config permissions.",
                              "Check the directory permissions and filesystem ACL support.\nnamei -l -- {path}", st)
        for attr in os.listxattr(self.file):
            if attr.startswith(("security.", "system.posix_acl_")):
                if os.getxattr(path, attr) != os.getxattr(self.file, attr):
                    raise PathProblem(self.file, "Config security attributes could not be preserved.",
                                      "Review the filesystem ACL and security policy before retrying.", st)
        with path.open("rb") as f:
            os.fsync(f.fileno())

    def commit(self, before, after):
        require(len(after) <= LIMIT, "Updated configuration exceeds the 8 MiB file limit.")
        inspect_config(strict_json(after))
        self.check_snapshot(before)
        original_id = binary_id(self.file)
        require(before != after, "This configuration is already installed.")
        require(self.active(), "Xray is inactive. Check the service before editing.")
        with tempfile.TemporaryDirectory(prefix=".xray-admin-", dir=self.file.parent) as td:
            candidate = Path(td) / "config.json"
            undo = Path(td) / "previous.bak"
            self.stage(candidate, after)
            self.stage(undo, before)
            self.validate(candidate)
            require(read_bytes(candidate) == after, "Unexpected change to staged file.")
            bak = self.backup(before)
            # Avoid leaving a half-committed change if the SSH session drops on restart.
            prior = signal.pthread_sigmask(signal.SIG_BLOCK,
                                            {signal.SIGINT, signal.SIGTERM, signal.SIGHUP})
            try:
                self.check_snapshot(before)
                require(binary_id(self.file) == original_id, "Config metadata changed. Reload and try again.")
                os.replace(candidate, self.file)
                try:
                    sync_dir(self.file.parent)
                    require(self.restart(), "Restart failed.")
                    self.check_snapshot(after)
                except BaseException:
                    try:
                        self.check_snapshot(after)
                        os.replace(undo, self.file)
                        sync_dir(self.file.parent)
                        ok = self.restart()
                    except BaseException:
                        ok = False
                    if ok:
                        raise Problem("Restart failed. Previous config restored and service active.") from None
                    raise Problem("Recovery needs attention. Check systemctl and backup " + str(bak)) from None
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, prior)
        return bak

    def export(self, suffix, blob):
        require(suffix in (".png", ".txt", ".json"), "Unexpected private export type.")
        mkdir_safe(self.exports)
        path = self.exports / ("device-" + stamp() + suffix)
        write_private(path, blob)
        sync_dir(self.exports)
        return path


# Byte-mode QR, with a four-module quiet zone and no network services.
def matrix(uri):
    data = uri.encode("ascii")
    if len(data) > 2953:
        return None
    q = QrCode.encode_binary(data, QrCode.Ecc.LOW)
    span = range(-4, q.get_size()+4)
    return [[q.get_module(x, y) for x in span] for y in span]


def qr_png(rows):
    """Lossless, non-antialiased, eight-bit grayscale QR."""
    factor = max(7, 960 // len(rows))
    size = len(rows) * factor

    def chunk(key, payload):
        return struct.pack(">I", len(payload)) + key + payload + struct.pack(
            ">I", zlib.crc32(key + payload) & 0xffffffff)
    head = struct.pack(">IIBBBBB", size, size, 8, 0, 0, 0, 0)
    pixels = b"".join((b"\0" + b"".join((b"\0" if v else b"\xff") * factor
                                           for v in row)) * factor for row in rows)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head) + chunk(
        b"IDAT", zlib.compress(pixels, 8)) + chunk(b"IEND", b"")


def halfblocks(rows):
    out = []
    for y in range(0, len(rows), 2):
        top = rows[y]
        bottom = rows[y+1] if y+1 < len(rows) else [False]*len(top)
        out.append("".join(" ▀▄█"[int(a)+2*int(b)] for a,b in zip(top,bottom)))
    return out


def demo_config():
    """Synthetic devices and RFC-reserved addresses only."""
    c = {
        "inbounds": [
            {"tag": "dokodemo-in", "protocol": "tunnel", "port": DEMO_PORT,
             "settings": {"rewritePort": 4431, "rewriteAddress": "127.0.0.1"}},
            {"tag": "vless-in", "protocol": "vless", "listen": "127.0.0.1", "port": 4431,
             "settings": {"users": [], "decryption": "mlkem768x25519plus.native.600s." +
                          b64(secrets.token_bytes(32))},
             "streamSettings": {"security": "reality", "method": "raw",
                                "realitySettings": {"privateKey": b64(secrets.token_bytes(32)),
                                                    "serverNames": ["www.example.org"],
                                                    "shortIds": ["abcdef1234567890"]}}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"},
                      {"tag": "onion", "protocol": "socks",
                       "settings": {"address": "192.0.2.21", "port": 9050}}],
        "routing": {"rules": [{"domain": [ONION], "outboundTag": "onion"}]}}
    for label in ("laptop", "phone", "tablet", "travel"):
        provision(c, label)
    return c



# Release downloads are manual and restricted to GitHub.

CORE_PATH = Path("/usr/local/bin/xray")
RELEASES = "https://github.com/XTLS/Xray-core/releases"
API = "https://api.github.com/repos/XTLS/Xray-core/releases"
GH_HOSTS = frozenset(("github.com","api.github.com","objects.githubusercontent.com",
                      "release-assets.githubusercontent.com","github-releases.githubusercontent.com"))
ASSET = "Xray-linux-64.zip"
MAX_ZIP = 128 * 1024 * 1024
MAX_BIN = 160 * 1024 * 1024
VER = r"[1-9][0-9]{0,3}\.[0-9]{1,3}\.[0-9]{1,3}"
BACKUP_NAME = re.compile(r"(\d{8}-\d{6}-[0-9a-f]{6})-xray-(" + VER + r")-([0-9a-f]{64})\.bin")


def vernum(s):
    require(isinstance(s,str) and re.fullmatch(VER,s), "Enter three version numbers, e.g. 26.12.22.")
    return tuple(map(int,s.split(".")))


def trusted_url(address):
    try:
        require(isinstance(address, str) and address.isascii() and not re.search(r"[\x00-\x20\x7f\\]", address),
                "Invalid GitHub URL.")
        u = url.urlsplit(address)
        require(u.scheme=="https" and u.hostname in GH_HOSTS and u.port in (None,443)
                and u.username is None and u.password is None and not u.fragment,
                "Download refused. Unexpected GitHub URL or redirect.")
    except ValueError:
        raise Problem("Invalid GitHub URL.") from None


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        trusted_url(newurl)
        old, new = url.urlsplit(req.full_url), url.urlsplit(newurl)
        if old.hostname == "api.github.com":
            require(new.hostname == old.hostname and new.path == old.path,
                    "Unexpected GitHub release metadata redirect.")
        elif new.hostname in ("api.github.com", "github.com"):
            require(new.hostname == old.hostname and new.path == old.path,
                    "Unexpected GitHub release asset redirect.")
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def github_bytes(address, limit, progress=None):
    trusted_url(address)
    req = urllib.request.Request(address, headers={"User-Agent":"xray-admin",
                                                 "Accept-Encoding":"identity"})
    client = urllib.request.build_opener(ReleaseRedirect(),
                    urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    result = bytearray()
    end = time.monotonic() + 240
    try:
        with client.open(req, timeout=35) as response:
            trusted_url(response.geturl())
            require(response.status == 200, "Unexpected GitHub response.")
            n = response.headers.get("Content-Length")
            require(n is None or (n.isdigit() and int(n)<=limit), "GitHub response is too large.")
            while True:
                require(time.monotonic()<end, "Download time limit reached. No changes made.")
                piece = response.read(min(limit+1-len(result), 256*1024))
                if not piece:
                    break
                result.extend(piece)
                require(len(result)<=limit,"Download size limit exceeded.")
                if progress:
                    progress(len(result), int(n) if n else 0)
            require(result and (not n or int(n)==len(result)), "Download was empty or incomplete.")
    except urllib.error.HTTPError as err:
        if err.code in (403,429):
            raise Problem("GitHub denied or rate-limited the request. Retry later.") from None
        raise Problem("GitHub returned HTTP %d. Check the release and try later." % err.code) from None
    except (OSError, ValueError, http.client.HTTPException, urllib.error.URLError):
        raise Problem("GitHub download failed. Check connectivity, clock and system CA certificates.") from None
    return bytes(result)


def release_info(version=""):
    """Official release metadata. Never accept a download host or shell text from metadata."""
    if version:
        vernum(version)
    address = API + ("/tags/v"+version if version else "/latest")
    meta = strict_json(github_bytes(address, LIMIT))
    require(isinstance(meta,dict) and meta.get("prerelease") is False and meta.get("draft") is False,
            "Only published, non-prerelease Xray-core builds are supported.")
    tag = meta.get("tag_name")
    require(isinstance(tag,str) and re.fullmatch("v"+VER,tag) and
            (not version or tag=="v"+version), "Unexpected release tag.")
    assets = meta.get("assets")
    require(isinstance(assets,list), "Release asset metadata is unavailable.")
    base = RELEASES + "/download/" + tag + "/"
    def asset(name):
        a = one((i for i in assets if isinstance(i,dict) and i.get("name")==name),
                "This release lacks the expected Linux amd64 archive or checksum file.")
        require(a.get("browser_download_url")==base+name and a.get("state")=="uploaded",
                "Release asset location or status does not match.")
        return a
    entry = asset(ASSET)
    asset(ASSET+".dgst")
    digest = entry.get("digest")
    if digest is not None:
        require(isinstance(digest,str) and re.fullmatch(r"sha256:[0-9a-fA-F]{64}",digest),
                "Unsupported release digest.")
        digest = digest[7:].lower()
    require(type(entry.get("size")) is int and 0 < entry["size"] <= MAX_ZIP,
            "Release archive size outside allowed range.")
    return {"version":tag[1:],"url":base+ASSET,"size":entry["size"],"digest":digest}


def archive_hash(info):
    raw = github_bytes(info["url"]+".dgst",65536)
    hashes = re.findall(rb"(?im)^[ \t]*SHA(?:2-)?256(?:\([^\r\n]*\))?[ \t]*=[ \t]*([0-9a-f]{64})[ \t]*\r?$",raw)
    checksum = one(hashes, "The release is missing a unique SHA-256 checksum.").decode().lower()
    require(not info["digest"] or info["digest"] == checksum, "GitHub and .dgst checksums disagree.")
    return checksum


def verified_binary(info, expected, progress=None):
    data = github_bytes(info["url"], info["size"], progress)
    require(len(data)==info["size"] and hashlib.sha256(data).hexdigest()==expected,
            "Archive size or SHA-256 mismatch. Refusing this update.")
    # Read a single exact member into memory. Never extract paths supplied by a ZIP.
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = [i for i in archive.infolist() if i.filename in ("xray","./xray")]
            item = one(entries, "Expected exactly one Xray executable in the archive.")
            mode = item.external_attr >> 16
            require(stat.S_IFMT(mode) in (0,stat.S_IFREG) and 0 < item.file_size <= MAX_BIN and
                    not (item.flag_bits & 1), "Invalid Xray archive entry.")
            with archive.open(item) as file:
                binary = file.read(MAX_BIN+1)
            require(len(binary) == item.file_size, "Incomplete Xray executable.")
    except (zipfile.BadZipFile, OSError, EOFError, ValueError, RuntimeError, zlib.error, struct.error):
        raise Problem("Cannot unpack the verified Xray archive.") from None
    verify_elf(binary)
    return binary


def verify_elf(data):
    require(len(data)>=64 and data[:6]==b"\x7fELF\x02\x01" and data[18:20]==b"\x3e\x00",
            "Expected a 64-bit Linux x86-64 ELF executable.")


def binary_version(path):
    p = cmd([str(path), "version"])
    match = p and p.returncode==0 and re.search(rb"(?m)^Xray ([0-9.]+)(?:\s|$)",p.stdout)
    require(match, "Could not verify the Xray version banner.")
    version = match[1].decode("ascii")
    vernum(version)
    return version


def binary_data(path, *, private=False):
    require(os.geteuid() == 0, "Core replacement requires root.")
    data = read_bytes(path, private=private, limit=MAX_BIN)
    verify_elf(data)
    return data


def binary_id(path):
    st = path.lstat()
    return st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size, st.st_mode


def process_matches(gw, path):
    r = cmd([gw.systemctl,"show","--property=MainPID","--value",UNIT],8)
    if not r or r.returncode or not re.fullmatch(rb"[1-9][0-9]*", r.stdout.strip()):
        return False
    try:
        return os.path.samefile(Path("/proc")/r.stdout.strip().decode()/"exe",path)
    except OSError:
        return False


def current_core(gw, raw):
    require(not gw.demo and sys.platform=="linux" and platform.machine().lower() in ("amd64","x86_64"),
            "This installer supports the Linux amd64 gateway only.")
    path = Path(gw.bin)
    require(path==CORE_PATH, "Expected /usr/local/bin/xray. Other installations need manual review.")
    trusted_parents(path)
    check_file(path, path.lstat(), limit=MAX_BIN)
    gw.check_snapshot(raw)
    require(gw.active() and process_matches(gw,path),
            "Cannot verify that the active xray.service runs this binary. Check MainPID and the jail.")
    require(gw.release==binary_version(path), "Installed Xray changed. Reopen the manager.")
    return path


def core_list(gw):
    folder = gw.root / "cores"
    if not folder.exists():
        return []
    mkdir_safe(folder)
    return sorted((p for p in folder.iterdir() if BACKUP_NAME.fullmatch(p.name)),
                  key=lambda p:p.lstat().st_mtime_ns,reverse=True)


def previous_core(gw, path):
    match = BACKUP_NAME.fullmatch(path.name)
    require(path.parent==gw.root/"cores" and match, "Unexpected backup name.")
    mkdir_safe(path.parent)
    data = binary_data(path, private=True)
    require(hashlib.sha256(data).hexdigest()==match[3], "Core backup hash mismatch.")
    return match[2],data


@contextlib.contextmanager
def staged_binary(path, data):
    """Stage alongside the executable to preserve asset discovery and atomic replacement."""
    temp = path.parent / (".xray-admin-"+secrets.token_hex(16))
    st = path.lstat()
    try:
        write_private(temp, data)
        os.chown(temp,st.st_uid,st.st_gid)
        shutil.copystat(path, temp)
        os.utime(temp,None)
        if stat.S_IMODE(temp.stat().st_mode) != stat.S_IMODE(st.st_mode):
            raise PathProblem(path, "Could not preserve executable permissions.",
                              "Review the parent directory and mounted filesystem.\nnamei -l -- {path}", st)
        for attr in os.listxattr(path):
            if attr.startswith(("security.","system.posix_acl_")):
                if os.getxattr(temp,attr) != os.getxattr(path,attr):
                    raise PathProblem(path, "Could not preserve executable security attributes.",
                                      "Check the filesystem ACL and security policy.", st)
        with temp.open("rb") as f:
            os.fsync(f.fileno())
        yield temp
    finally:
        temp.unlink(missing_ok=True)


def switch_core(gw, raw, version, binary, original, action=None):
    """Test the candidate, retain the current working files and verify the running executable."""
    vernum(version)
    verify_elf(binary)
    path = current_core(gw,raw)
    require(binary_id(path)==original, "The binary changed. Reopen Xray Admin.")
    old = binary_data(path)
    old_version = gw.release
    require(version!=old_version, "That version is already installed.")
    if action:
        action("Testing the new executable against your existing configuration...")
    with staged_binary(path,binary) as staged:
        require(binary_version(staged)==version,"Candidate version does not match the requested version.")
        test = cmd([str(staged),"run","-test","-config",str(gw.file)],45)
        require(test and test.returncode==0,
                "Candidate rejected your config or failed to start its test. Current core kept.")
        folder = gw.root/"cores"
        mkdir_safe(folder)
        name = stamp() + "-xray-" + old_version + "-" + hashlib.sha256(old).hexdigest()+".bin"
        recovery = folder/name
        write_private(recovery,old)
        sync_dir(folder)
        config_backup = gw.backup(raw)
        if action:
            action("Backups saved. Restarting Xray and checking the running executable...")
        with staged_binary(path,old) as undo:
            require(binary_id(path)==original and process_matches(gw,path),
                    "Xray changed since preflight. Update cancelled.")
            gw.check_snapshot(raw)
            new_id = binary_id(staged)[:2]
            mask = signal.pthread_sigmask(signal.SIG_BLOCK,
                                         {signal.SIGINT,signal.SIGTERM,signal.SIGHUP})
            try:
                os.replace(staged,path)
                try:
                    sync_dir(path.parent)
                    require(gw.restart() and process_matches(gw,path) and
                            binary_version(path)==version, "Restart or active executable check failed.")
                    gw.check_snapshot(raw)
                except BaseException:
                    try:
                        require(binary_id(path)[:2]==new_id, "Binary was replaced externally.")
                        os.replace(undo,path)
                        sync_dir(path.parent)
                        ok = gw.restart() and process_matches(gw,path) and binary_version(path)==old_version
                    except BaseException:
                        ok=False
                    if ok:
                        raise Problem("Upgrade did not pass service checks. Restored Xray "+old_version+
                                      " and verified that it is running.") from None
                    raise Problem("Automatic recovery needs attention. Check xray.service from the console. "
                                  "Previous binary backup: "+str(recovery)) from None
                gw.release = version
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK,mask)
    return recovery, config_backup



# Manager releases. A check reads only metadata, and only on an explicit request.
ADMIN_PATH = Path("/usr/local/sbin/xray-admin")
ADMIN_REPO = "vvilla-01/xray-admin"
ADMIN_RELEASES = "https://github.com/" + ADMIN_REPO + "/releases"
ADMIN_API = "https://api.github.com/repos/" + ADMIN_REPO + "/releases/latest"
ADMIN_VER = r"[1-9][0-9]{0,3}(?:\.(?:0|[1-9][0-9]{0,2})){2}"
ADMIN_BACKUP = re.compile(r"([0-9]{8}-[0-9]{6}-[0-9a-f]{6})-xray-admin-(" +
                          ADMIN_VER + r")-([0-9a-f]{64})\.py")
MAX_SCRIPT = 2 * 1024 * 1024


def admin_release():
    meta = strict_json(github_bytes(ADMIN_API, 1024 * 1024))
    require(isinstance(meta, dict) and meta.get("prerelease") is False and meta.get("draft") is False,
            "Expected a published stable Xray Admin release.")
    tag = meta.get("tag_name")
    require(isinstance(tag, str) and re.fullmatch("v" + ADMIN_VER, tag),
            "Unexpected Xray Admin release tag.")
    return tag[1:], meta.get("assets")


def admin_bundle(version, assets):
    require(re.fullmatch(ADMIN_VER, version) and vernum(version) > vernum(VERSION),
            "Only a newer stable manager can be installed. Use R for a local rollback.")
    require(isinstance(assets, list), "Missing manager release assets.")
    base = ADMIN_RELEASES + "/download/v" + version + "/"
    archive = "xray-admin-" + version + "-signed.tar.gz"
    result = []
    for name, limit in (("Xray-Admin-" + version + "-ML-DSA-87.pem", 16384),
                        (archive + ".mldsa87", 4627), (archive, LIMIT)):
        item = one((a for a in assets if isinstance(a, dict) and a.get("name") == name),
                   "Missing or duplicate signed release asset. Check the release page.")
        size, digest = item.get("size"), item.get("digest")
        require(item.get("state") == "uploaded" and item.get("browser_download_url") == base + name
                and type(size) is int and 0 < size <= limit,
                "Invalid manager release asset location, status or size.")
        require(digest is None or (isinstance(digest, str)
                and re.fullmatch(r"sha256:[0-9a-f]{64}", digest)), "Invalid GitHub asset digest.")
        result.append((base + name, size, digest))
    return result


def admin_asset(asset):
    address, size, digest = asset
    data = github_bytes(address, size)
    require(len(data) == size and (digest is None or "sha256:" + hashlib.sha256(data).hexdigest() == digest),
            "Manager release asset size or SHA-256 mismatch.")
    return data


def admin_script(archive, version):
    """Read one regular member in memory. Never extract an archive into the filesystem."""
    prefix = "xray-admin-" + version + "/"
    target = prefix + "xray-admin.py"
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(archive)) as zipped:
            contents = zipped.read(LIMIT + 1)
        require(len(contents) <= LIMIT, "Uncompressed manager bundle is too large.")
        with tarfile.open(fileobj=io.BytesIO(contents), mode="r:") as bundle:
            seen = set()
            script = None
            for member in bundle:
                name = member.name
                require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and member.sparse is None
                        and name.startswith(prefix) and name not in seen and len(seen) < 128
                        and not any(p in ("", ".", "..") for p in name.split("/"))
                        and 0 <= member.size <= LIMIT, "Unexpected manager archive entry.")
                seen.add(name)
                if name == target:
                    require(0 < member.size <= MAX_SCRIPT, "Unexpected manager script size.")
                    with bundle.extractfile(member) as stream:
                        script = stream.read(MAX_SCRIPT + 1)
                    require(len(script) == member.size, "Truncated manager script.")
            require(script is not None, "Manager script missing from bundle.")
            return script
    except (OSError, EOFError, ValueError, tarfile.TarError, zlib.error, OverflowError, RecursionError):
        raise Problem("Invalid manager archive.") from None


def verified_admin(version, assets, fingerprint):
    require(re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint),
            "Enter the complete 64-character SHA-256 of the trusted public key file.")
    key_info, sig_info, archive_info = admin_bundle(version, assets)
    public = admin_asset(key_info)
    require(hashlib.sha256(public).hexdigest() == fingerprint.lower(),
            "Public key fingerprint mismatch. No script downloaded.")
    signature = admin_asset(sig_info)
    require(len(signature) == 4627, "Invalid ML-DSA-87 signature size.")
    archive = admin_asset(archive_info)
    with tempfile.TemporaryDirectory(prefix="xray-admin-verify-") as td:
        folder = Path(td)
        for name, data in (("key.pem", public), ("archive.sig", signature), ("archive", archive)):
            write_private(folder / name, data)
        try:
            check = subprocess.run(
                ["/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                 "-inkey", "key.pem", "-in", "archive", "-sigfile", "archive.sig"],
                cwd=td, env={"PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null"},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=20, check=False)
        except PermissionError as exc:
            raise file_error(exc, "/usr/bin/openssl") from None
        except (OSError, subprocess.TimeoutExpired):
            raise Problem("OpenSSL could not verify the manager. Check /usr/bin/openssl.") from None
        require(check.returncode == 0, "Manager signature verification failed. "
                "Check the release files and ML-DSA-87 support in OpenSSL 3.5+.")
    return admin_script(archive, version)


def admin_backups(gw):
    folder = gw.root / "managers"
    if not folder.exists():
        return []
    mkdir_safe(folder)
    return sorted((p for p in folder.iterdir() if ADMIN_BACKUP.fullmatch(p.name)),
                  key=lambda p: p.lstat().st_mtime_ns, reverse=True)


def previous_admin(gw, path):
    match = ADMIN_BACKUP.fullmatch(path.name)
    require(path.parent == gw.root / "managers" and match, "Unexpected manager backup path.")
    mkdir_safe(path.parent)
    data = read_bytes(path, private=True)
    require(hashlib.sha256(data).hexdigest() == match[3], "Manager backup hash mismatch.")
    return match[2], data


def admin_identity(gw):
    require(not gw.demo and os.geteuid() == 0 and Path(__file__).absolute() == ADMIN_PATH,
            "Run the installed /usr/local/sbin/xray-admin as root to replace it.")
    return installed_admin_id()


def installed_admin_id():
    trusted_parents(ADMIN_PATH)
    st = ADMIN_PATH.lstat()
    check_permissions(ADMIN_PATH, st, executable=True)
    require(0 < st.st_size <= MAX_SCRIPT, "Unexpected manager size at " + str(ADMIN_PATH))
    return binary_id(ADMIN_PATH)


def admin_version_ok(path, version):
    result = cmd([str(path), "--version"])
    return result and result.returncode == 0 and result.stdout.strip() == ("xray-admin " + version).encode()


def test_admin_script(staged, version):
    require(admin_version_ok(staged, version), "Manager candidate version check failed.")
    trial = cmd([str(staged), "--demo", "--check"], 35)
    require(trial and trial.returncode == 0, "Manager candidate failed its isolated test.")


def install_manager(gw):
    """Install an already verified script. The release installer authenticates it first."""
    require(os.geteuid() == 0 and not gw.demo, "Run the signed installer as root.")
    dst = ADMIN_PATH
    trusted_parents(dst.parent)
    try:
        dst.parent.mkdir(mode=0o755)
    except FileExistsError:
        pass
    else:
        dst.parent.chmod(0o755)
    trusted_parents(dst)
    script = read_bytes(Path(__file__).absolute(), limit=MAX_SCRIPT)
    try:
        dst.lstat()
    except FileNotFoundError:
        # Test beside the destination. A hard link publishes the complete file
        # atomically without overwriting a file created by another process.
        with tempfile.TemporaryDirectory(prefix=".xray-admin-", dir=dst.parent) as td:
            staged = Path(td) / dst.name
            write_private(staged, script)
            os.chown(staged, 0, 0)
            staged.chmod(0o755)
            test_admin_script(staged, VERSION)
            with staged.open("rb") as f:
                os.fsync(f.fileno())
            identity = binary_id(staged)[:2]
            os.link(staged, dst)
            try:
                staged.unlink()
                sync_dir(dst.parent)
                require(admin_version_ok(dst, VERSION), "Installed manager check failed.")
            except BaseException:
                if binary_id(dst)[:2] == identity:
                    dst.unlink()
                    sync_dir(dst.parent)
                raise
    else:
        original = installed_admin_id()
        old = read_bytes(dst, limit=MAX_SCRIPT)
        if old == script:
            require(admin_version_ok(dst, VERSION), "Installed manager cannot execute. Check /usr/local/sbin.")
            print("Xray Admin " + VERSION + " is already installed.")
            return
        match = re.search(rb'(?m)^VERSION = "([0-9.]+)"$', old[:8192])
        require(old.startswith(b'#!/usr/bin/python3 -I\n"""Local administrator for an Xray ') and match,
                "Unrecognized file at " + str(dst) + ". Review it manually. Nothing was replaced.")
        previous = match[1].decode("ascii")
        require(re.fullmatch(ADMIN_VER, previous) and vernum(previous) < vernum(VERSION),
                "Existing manager is newer or differs at the same version. No changes made.")
        backup = replace_manager(gw, original, previous, VERSION, script, installed_admin_id)
        print("Previous manager saved at " + str(backup))
        print("Use M then R for offline rollback.")
    print("Installed Xray Admin " + VERSION + " at " + str(dst))


def switch_admin(gw, original, version, script):
    """Replace only the manager. The running manager owns the gateway lock throughout."""
    return replace_manager(gw, original, VERSION, version, script, lambda: admin_identity(gw))


def replace_manager(gw, original, old_version, version, script, identity):
    path = ADMIN_PATH
    require(re.fullmatch(ADMIN_VER, version) and version != old_version and 0 < len(script) <= MAX_SCRIPT,
            "Select a different valid manager version.")
    require(identity() == original and admin_version_ok(path, old_version),
            "Installed manager changed. Reopen it and try again.")
    old = read_bytes(path)
    with staged_binary(path, script) as staged:
        test_admin_script(staged, version)
        folder = gw.root / "managers"
        mkdir_safe(folder)
        sync_dir(gw.root)
        backup = folder / (stamp() + "-xray-admin-" + old_version + "-" + hashlib.sha256(old).hexdigest() + ".py")
        write_private(backup, old)
        sync_dir(folder)
        require(previous_admin(gw, backup) == (old_version, old), "Could not verify the manager backup.")
        with staged_binary(path, old) as undo:
            require(identity() == original, "Manager changed during update. Replacement cancelled.")
            new_id = binary_id(staged)[:2]
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM, signal.SIGHUP})
            try:
                os.replace(staged, path)
                try:
                    sync_dir(path.parent)
                    require(admin_version_ok(path, version), "Installed manager check failed.")
                except BaseException:
                    try:
                        require(binary_id(path)[:2] == new_id, "Manager was replaced externally.")
                        os.replace(undo, path)
                        sync_dir(path.parent)
                        require(admin_version_ok(path, old_version), "Recovery check failed.")
                    except BaseException:
                        raise Problem("Check the manager manually. Recovery copy: " + str(backup)) from None
                    raise Problem("Installation failed. Restored Xray Admin " + old_version + ".") from None
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    return backup


# Profiles and optional local, single-fetch subscription ----------------------
# No public binding, no profile on disk, no default network activity.

LOCAL_IP = "127.0.0.1"
LOCAL_PORT = 18761


def client_json(profile, ident, flow):
    """Build one flat Xray client outbound from the same parameters as its URI."""
    v = profile["params"]
    reality = {"serverName": v["sni"], "password": v["pbk"], "shortId": v["sid"],
               "fingerprint": v["fp"], "spiderX": v["spx"]}
    if v.get("pqv"):
        reality["mldsa65Verify"] = v["pqv"]
    settings = {"address": profile["host"], "port": profile["port"],
                "id": ident, "encryption": v["encryption"]}
    if flow:
        settings["flow"] = flow
    return {"outbounds": [{"protocol": "vless", "tag": "proxy", "settings": settings,
            "streamSettings": {"method": "raw", "security": "reality", "realitySettings": reality}}]}


def device_client(c, u, profile):
    # Apply the same identity, profile binding and transport checks as export.
    share_uri(c, u, profile)
    return client_json(profile, client_uuid(u["id"]), user_flow(c,u))


def device_server(c, u):
    """Selected server-side fields only. This is a masked preview, never an import file."""
    ib, users, _ = inspect_config(c)
    require(u in users,"Unknown device.")
    label = u.get("email")
    account = {"id":"[hidden]"}
    for k in ("email","flow","level"):
        if k in u and isinstance(u[k],(str,int)):
            account[k]=u[k]
    result = {"inboundTag":ib["tag"], "user":account}
    rules = [r for r in named_rules(c,label) if is_onion(r)]
    if not rules and route_label(c,u)=="shared":
        rules = [onion_template(c)[0]]
    visible, socks = [], []
    for r in rules:
        t = r.get("outboundTag")
        view = {"domain":r["domain"],"outboundTag":t}
        if "user" in r:
            view["user"] = [label]
            if isinstance(r["user"],list) and len(r["user"])>1:
                view["user"].append("[other accounts hidden]")
        visible.append(view)
        for ob in c["outbounds"]:
            if t and ob.get("tag")==t and ob.get("protocol")=="socks":
                settings = ob.get("settings",{})
                public = {k:settings[k] for k in ("address","port") if k in settings}
                public.update({k:"[hidden]" for k in ("user","pass") if k in settings})
                socks.append({"protocol":"socks","tag":t,"settings":public})
    result.update(onionRules=visible, socksOutbounds=socks)
    return result


def device_summary(c, u, profile):
    """Use an allowlist. Never render server keys, SOCKS credentials or raw routing data."""
    ib, users, real = inspect_config(c)
    require(u in users, "Unknown device.")
    flow = user_flow(c,u) or "Default"
    tag = route_label(c,u)
    base = "onion" if tag == "shared" else tag
    target = next((o for o in c["outbounds"] if o.get("tag") == base), None)
    name = u.get("email") or "(unnamed)"
    ident = client_uuid(u["id"])
    lines = [("DEVICE   /   " + name,1),
             "ID           ********-****-****-****-********" + ident[-4:],
             "Flow         " + flow,
             "Level        " + str(u.get("level",0)),
             "Inbound      " + ib["tag"] + "    /    TCP " + str(ib.get("port", "?")),
             "Onion route  " + tag]
    if target and target.get("protocol") == "socks":
        s = target["settings"]
        lines += ["SOCKS        %s  /  port %s" % (s.get("address","?"), s.get("port","?")),
                  "SOCKS auth   " + ("Configured" if s.get("user") else "None")]
    lines += ["", ("SHARED CONNECTION SETTINGS",1)]
    if not profile:
        lines += ["Client profile is unset or outdated. Use P on the device list.",
                  "VLESS        " + ib["settings"]["decryption"].split(".")[0],
                  "ML-DSA seed  " + ("Present" if real.get("mldsa65Seed") else "Absent")]
        return lines
    q = profile["params"]
    enc = q["encryption"].split(".")
    lines += ["Gateway      %s  /  TCP %d" % (profile["host"],profile["port"]),
              "Security     REALITY on RAW/TCP",
              "SNI          " + q["sni"], "Fingerprint  " + q["fp"],
              "Short ID     " + ("Set" if q.get("sid") else "Empty"),
              "VLESS        " + ".".join(enc[:3]),
              "ML-DSA-65    " + ("Verify included" if q.get("pqv") else "Verify absent")]
    if not u.get("reverse"):
        uri = share_uri(c,u,profile)
        fit = len(qr_payload(uri)) <= 2953
        lines += ["Link         %d bytes" % len(uri),
                  ("Import       " + ("Direct QR available" if fit else "Use tunnel QR or link file"),
                   2 if fit else 3)]
    lines += ["", "Only the selected account and its effective client settings are shown.",
              "A phone can have local overrides that the server cannot read."]
    return lines


class LocalTransfer:
    """One short-lived, high entropy URL served only over IPv4 loopback."""
    def __init__(self, uri, port=LOCAL_PORT):
        self.payload = base64.b64encode(uri.encode("ascii"))
        self.path = "/" + secrets.token_urlsafe(24)
        self.used = False
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.listener.bind((LOCAL_IP,port))
            self.listener.listen(4)
            self.listener.setblocking(False)
            self.addr = "%s:%d" % self.listener.getsockname()
        except OSError:
            self.listener.close()
            raise Problem("Could not open the local transfer port. Check for another listener.") from None
        self.url = "http://" + self.addr + self.path
        self.deadline = time.monotonic()+120

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.listener.close()
        self.payload = b""

    def valid(self, raw):
        # Deliberately minimal HTTP. No redirects, logs, proxy requests or file paths.
        head, sep, tail = raw.partition(b"\r\n\r\n")
        if not sep or tail or len(raw) > 8192 or len(head.split(b"\r\n", 65)) > 65:
            return False
        first, *headers = head.split(b"\r\n")
        request = first.split(b" ")
        if len(request) != 3 or request[0] != b"GET" or request[2] not in (b"HTTP/1.1",b"HTTP/1.0"):
            return False
        if not secrets.compare_digest(request[1], self.path.encode("ascii")):
            return False
        host = []
        for line in headers:
            key, sep, val = line.partition(b":")
            if not sep or not re.fullmatch(rb"[A-Za-z0-9!#$%&'*+.^_|~-]+", key):
                return False
            key = key.lower()
            if any(v < 32 and v != 9 or v == 127 for v in val):
                return False
            if key in (b"origin", b"referer", b"transfer-encoding", b"content-length",
                       b"upgrade", b"expect", b"proxy-authorization", b"forwarded") or key.startswith(
                       (b"sec-fetch-", b"x-forwarded-")):
                return False
            if key == b"host":
                host.append(val.strip())
        return host == [self.addr.encode("ascii")]

    def poll(self, validate):
        if self.used or time.monotonic() >= self.deadline:
            return False
        try:
            conn, peer = self.listener.accept()
        except BlockingIOError:
            return False
        with conn:
            try:
                until = min(self.deadline, time.monotonic()+1.0)
                data = bytearray()
                while len(data) < 8192 and b"\r\n\r\n" not in data:
                    left = until - time.monotonic()
                    if left <= 0:
                        return False
                    conn.settimeout(left)
                    block = conn.recv(8192-len(data))
                    if not block:
                        return False
                    data.extend(block)
                if peer[0] != LOCAL_IP or not self.valid(bytes(data)):
                    conn.sendall(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    return False
            except OSError:
                return False
            # Recheck both the account and shared client settings before sending any bytes.
            validate()
            if time.monotonic() >= self.deadline:
                return False
            self.used = True
            self.listener.close()
            response = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
                        b"Cache-Control: no-store, private\r\nConnection: close\r\n"
                        b"X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"
                        b"Content-Security-Policy: default-src 'none'\r\nContent-Length: " +
                        str(len(self.payload)).encode() + b"\r\n\r\n" + self.payload)
            try:
                conn.settimeout(1)
                conn.sendall(response)
            except OSError:
                raise Problem("Transfer interrupted. Generate a fresh one-use QR and try again.") from None
            return True


# The default viewer displays only recognized fields. Unknown keys can themselves
# be credentials (for example, dictionary keys in a custom extension).
VIEW_BRANCHES = frozenset("""
    log dns routing rules balancers inbounds outbounds settings streamSettings
    sockopt realitySettings tlsSettings sniffing users clients servers accounts
    firewall finalRules policy system mux proxySettings transport stats api
    observatory reverse bridges portals fallback fallbacks limits
""".split())
VIEW_FIELDS = frozenset("""
    tag protocol inboundTag outboundTag balancerTag network method security type
    flow action domainStrategy domainMatcher targetStrategy queryStrategy
    loglevel logLevel redirectStrategy fingerprint strategy mode destOverride
    delay level port rewritePort sourcePort localPort timeout maxTimeDiff xver
    handshake connIdle uplinkOnly downlinkOnly bufferSize tcpKeepAliveInterval
    tcpKeepAliveIdle tcpUserTimeout mark concurrency udpConcurrency rCode
    enabled show accessLog dnsLog disableCache disableFallback metadataOnly
    routeOnly allowTransparent tcpFastOpen tcpNoDelay tcpMptcp tcpKeepAlive
    udp domainSocket abstractOnly allowInsecure
""".split())
VIEW_PRIVATE = frozenset("""
    id uuid user email username password pass token secret authorization headers
    privateKey publicKey mldsa65Seed mldsa65Verify shortId shortIds encryption
    decryption key keys certificates certificate keyFile certificateFile seeds
    address listen ip source domain domains serverNames serverName sni dest
    target sendThrough rewriteAddress hosts path spiderX access error
""".split())


def masked_config(config):
    """Show useful structure, routing tags and flags. Hide all other values by default."""
    hidden = "[hidden]"
    def scalar(value):
        if type(value) in (int, bool) or value is None:
            return value
        if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:,+-]{1,80}", value):
            return value
        return hidden

    def section(value):
        if isinstance(value, list):
            return [section(item) for item in value]
        if not isinstance(value, dict):
            return hidden
        result = {}
        for i, (key, item) in enumerate(value.items(), 1):
            if key in VIEW_BRANCHES:
                result[key] = section(item)
            elif key in VIEW_FIELDS:
                result[key] = [scalar(v) for v in item] if isinstance(item, list) else scalar(item)
            elif key in VIEW_PRIVATE:
                result[key] = hidden
            else:
                result["[other field %d]" % i] = hidden
        return result
    return section(config)


def config_lines(raw, reveal=False):
    """Keep the whole viewer in memory. Never pass config content to a shell or pager."""
    if reveal:
        # Preserve physical lines and make terminal controls and non-ASCII text explicit.
        text = raw.decode("utf-8").expandtabs(4).encode("ascii", "backslashreplace").decode()
        return text.rstrip("\n").split("\n") or [""]
    obj = strict_json(raw)
    # Bound pretty-print expansion for large or pathological input.
    pending = [(obj, 0)]
    count = 0
    while pending:
        node, level = pending.pop()
        count += 1
        require(level <= 48 and count <= 100000, "Config is too complex for the viewer.")
        if isinstance(node, (list, dict)):
            require(len(node) + len(pending) + count <= 100000, "Config is too large for the viewer.")
            children = node.values() if isinstance(node, dict) else node
            pending.extend((child, level + 1) for child in children)
    return json.dumps(masked_config(obj), indent=2, ensure_ascii=True, allow_nan=False).splitlines()


# Interactive screens ----------------------------------------------------------

def check_profile(gw, profile):
    """Check the equivalent client outbound locally, with a throwaway device ID."""
    if gw.demo:
        return
    cfg = gw.load()[1]
    users = inspect_config(cfg)[1]
    flow = VISION if any(user_flow(cfg,u)==VISION for u in users) else ""
    client = client_json(profile, str(uuid.uuid4()), flow)
    with tempfile.TemporaryDirectory(dir=gw.root) as d:
        file = Path(d) / "client.json"
        write_private(file, packed(client))
        try:
            gw.validate(file)
        except PathProblem:
            raise
        except Problem:
            raise Problem("Xray rejected the local client profile. Check the connection values.") from None


def keyname(k):
    if isinstance(k, str) and len(k) == 1:
        return k.lower()
    return k


ENTER = ("\n", "\r", cu.KEY_ENTER)
ESC = "\x1b"


class Screen:
    def __init__(self, win, gw):
        self.w, self.g = win, gw
        self.index, self.offset = 0, 0
        self.search = ""
        self.note = ""
        self.color = False
        self.utf = "utf" in locale.getpreferredencoding(False).lower()
        self.last_status = 0
        self.running = False
        self.refresh()
        self.w.keypad(True)
        self.w.timeout(-1)
        self.cursor(False)
        if hasattr(cu, "set_escdelay"):
            cu.set_escdelay(40)
        if cu.has_colors():
            try:
                cu.start_color()
                cu.use_default_colors()
                for i, (fg, bg) in enumerate(((6,-1), (2,-1), (3,-1), (1,-1),
                                              (0,6), (0,7), (7,4), (4,-1)), 1):
                    cu.init_pair(i, fg, bg)
                self.color = True
            except cu.error:
                pass
        self.update_status()

    def refresh(self):
        self.raw, self.c = self.g.load()
        self.ib, self.users, self.real = inspect_config(self.c)
        self.profile = self.g.saved_profile(self.c)
        self.index = min(self.index, max(len(self.users)-1, 0))

    def update_status(self):
        self.running = self.g.active()
        self.last_status = time.monotonic()

    def cursor(self, show):
        try:
            cu.curs_set(1 if show else 0)
        except cu.error:
            pass

    def style(self, color=0, bold=False):
        a = cu.color_pair(color) if self.color and color else (
            cu.A_REVERSE if color in (5, 6, 7) else cu.A_NORMAL)
        return a | (cu.A_BOLD if bold else 0)

    def put(self, y, x, text, color=0, bold=False, width=None):
        h, w = self.w.getmaxyx()
        if 0 <= y < h and 0 <= x < w-1:
            try:
                self.w.addstr(y, x, clean(text)[:min(w-1-x, width if width else w)],
                              self.style(color, bold))
            except cu.error:
                pass

    def key(self, ms=-1):
        self.w.timeout(ms)
        try:
            return self.w.get_wch()
        except cu.error:
            return None

    def frame(self, title):
        self.w.erase()
        h, w = self.w.getmaxyx()
        self.left = max(1, (w-104)//2)
        self.width = min(w-2*self.left, 104)
        x, n = self.left, self.width
        self.put(0, x, " "*n, 7)
        self.put(0, x, " XRAY ", 5, True)
        self.put(0, x+7, " " + title, 7, True)
        right = " DEMO  /  isolated " if self.g.demo else " " + self.g.release + " "
        self.put(0, x+n-len(right), right, 7, True)
        return h, w, x, n

    def resize_needed(self):
        h, w = self.w.getmaxyx()
        if w >= 62 and h >= 17:
            return False
        self.w.erase()
        self.put(0, 0, "Resize to at least 62 x 17. Q exits.", 3)
        self.w.refresh()
        return True

    def page(self, title, lines, foot="Enter  Back", choices=None, expires=0):
        deadline = time.monotonic() + expires
        offset = 0
        while True:
            if expires and time.monotonic() >= deadline:
                return
            h, w, x, n = self.frame(title)
            rows = []
            for line in lines:
                msg, color = line if isinstance(line, tuple) else (line, 0)
                rows.extend((part, color) for part in textwrap.wrap(clean(msg), max(n-4, 1)) or [""])
            limit = max(h-5, 1)
            offset = max(0, min(len(rows)-limit, offset))
            for j, (msg, color) in enumerate(rows[offset:offset+limit]):
                self.put(2+j, x+1, msg, color, color in (1,2,4))
            if len(rows) > limit:
                self.put(h-3, x+1, "Up / Down  Scroll  |  %d of %d" % (
                    offset + len(rows[offset:offset+limit]), len(rows)), 3)
            self.put(h-2, x, foot.ljust(n), 7, True)
            self.w.refresh()
            if expires and time.monotonic()>=deadline:
                return
            k = keyname(self.key(500 if expires else -1))
            if expires and k is None:
                continue
            if k in (cu.KEY_DOWN, cu.KEY_NPAGE):
                offset += 1 if k == cu.KEY_DOWN else limit
            elif k in (cu.KEY_UP, cu.KEY_PPAGE):
                offset -= 1 if k == cu.KEY_UP else limit
            elif k == cu.KEY_RESIZE:
                continue
            elif k == ESC or k == "q":
                raise Cancel()
            elif choices is None or k in choices:
                return k

    def prompt(self, title, question, default="", desc=(), hidden=False, length=120):
        value = ""
        self.cursor(True)
        try:
            while True:
                h, w, x, n = self.frame(title)
                y = 2
                for line in desc:
                    for part in textwrap.wrap(clean(line), max(n-3, 1)) or [""]:
                        self.put(y, x+1, part, 0)
                        y += 1
                y = min(h-7, y+1)
                self.put(y, x+1, question, 1, True)
                if default:
                    self.put(y+1, x+1, "Enter keeps " + clean(default), 3)
                field = max(4, n-4)
                shown = ("*" * min(len(value), 18) + ("  (%d chars)" % len(value) if value else "")) if hidden else value
                shown = shown[-(field-1):]
                self.put(y+3, x+1, " " + shown.ljust(field), 7)
                self.put(h-2, x+1, "Enter  Continue      Esc  Cancel      Ctrl-U  Clear", 1)
                try:
                    self.w.move(y+3, min(x+2+len(shown), w-2))
                except cu.error:
                    pass
                self.w.refresh()
                k = self.key()
                if k in ENTER:
                    return value.strip() or str(default)
                if k == ESC:
                    raise Cancel()
                if k in (cu.KEY_BACKSPACE, "\x7f", "\b", cu.KEY_DC):
                    value = value[:-1]
                elif k == "\x15":
                    value = ""
                elif isinstance(k, str) and len(k) == 1 and 32 <= ord(k) < 127 and len(value) < length:
                    value += k
        finally:
            self.cursor(False)
            if hidden:
                with contextlib.suppress(cu.error):
                    cu.flushinp()
            self.w.erase()
            self.w.refresh()

    def confirm(self, title, lines, risky=False):
        # Do not let leftover input from a paste approve the next action.
        with contextlib.suppress(cu.error):
            cu.flushinp()
        self.page(title, lines, "Y  Confirm      Esc  Cancel", ("y",))
        if risky:
            with contextlib.suppress(cu.error):
                cu.flushinp()
            desc = [x[0] if isinstance(x, tuple) else x for x in lines[:2]]
            response = self.prompt(title, "Type YES in capitals to continue", desc=desc)
            if response != "YES":
                raise Cancel()

    def busy(self, text):
        self.frame("Working")
        self.put(3, self.left+1, text, 1, True)
        self.w.refresh()

    def pick_fingerprint(self):
        current = self.profile["params"]["fp"] if self.profile else DEFAULT_FP
        shortcuts = {key: i for i, (key, _, _) in enumerate(FINGERPRINTS)}
        selected = next((i for i, (_, _, fp) in enumerate(FINGERPRINTS) if fp == current),
                        shortcuts["x"])
        while True:
            if self.resize_needed():
                if keyname(self.key()) in ("q", ESC):
                    raise Cancel()
                continue
            h, _, x, n = self.frame("REALITY fingerprint")
            label = "Saved" if self.profile else "Default"
            self.put(1, x+1, label + "    " + current, 2, True)
            for i, (shortcut, title, fp) in enumerate(FINGERPRINTS):
                value = "fp=" + fp if fp else "Enter another name"
                row = " %s   %-16s %s" % (shortcut.upper(), title, value)
                self.put(3+i, x, row.ljust(n), 5 if i == selected else 0, i == selected)
            self.put(h-2, x, " Up/Down  Move   Enter or shortcut  Select   Esc  Back".ljust(n), 7, True)
            self.w.refresh()
            k = keyname(self.key())
            if k in (ESC, "q"):
                raise Cancel()
            if k in (cu.KEY_UP, "k", cu.KEY_DOWN, "j"):
                step = -1 if k in (cu.KEY_UP, "k") else 1
                selected = (selected + step) % len(FINGERPRINTS)
                continue
            if k in shortcuts:
                selected = shortcuts[k]
            elif k not in ENTER:
                continue
            choice = FINGERPRINTS[selected][2]
            if choice is not None:
                return choice
            try:
                value = self.prompt("REALITY fingerprint", "Custom fingerprint name", current,
                                    ["Enter a name supported by both Xray and your client."])
                return checked_fingerprint(value)
            except Cancel:
                continue

    def edit_fingerprint(self):
        require(self.profile, "Set up or import a shared client profile first with P.")
        old = self.profile["params"]["fp"]
        new = self.pick_fingerprint()
        if new == old:
            self.note = "Fingerprint unchanged."
            return
        self.confirm("Change fingerprint", [
            ("Current    " + old, 3), ("New        " + new, 1), "",
            "This changes the shared fingerprint for future QR codes, links and JSON exports.",
            "Existing phone profiles and saved exports stay as they are.",
            "All other client settings stay the same. Xray keeps running."])
        self.busy("Testing the new fingerprint locally...")
        self.profile = self.g.update_fingerprint(self.raw, self.profile, new)
        self.note = "Saved fingerprint " + new + " for future exports."

    def configure(self):
        previous = self.g.profile_snapshot()
        while True:
            info = []
            keys = ("a", "i", "m")
            footer = " A Automatic   I Import   M Manual   Esc Back"
            if self.profile:
                info = [("Current  %s  /  port %s" % (self.profile["host"], self.profile["port"]), 2),
                        ("F   Fingerprint    " + self.profile["params"]["fp"], 1),
                        "Change just the shared REALITY fingerprint.", ""]
                keys += ("f",)
                footer = " F Fingerprint  A Automatic  I Import  M Manual  Esc Back"
            choice = self.page("Client setup", info + [
                ("A   Automatic", 1),
                "Set the address, port and fingerprint. Derive keys locally with OpenSSL.",
                "", ("I   Import a working v2rayNG link", 1),
                "Paste locally in a masked field. The old UUID and display name are discarded.",
                "", ("M   Manual client values", 1),
                "For custom encryption or older OpenSSL installations."],
                footer, keys)
            if choice == "f":
                return self.edit_fingerprint()
            if choice == "i":
                link = self.prompt("Import client settings", "Paste a working vless:// share link",
                                   desc=["Only use this terminal on a trusted device.",
                                         "The existing device UUID will not be stored."],
                                   hidden=True, length=20000)
                self.busy("Checking client parameters...")
                p = import_template(self.c, link)
                del link
            else:
                old = self.profile or {}
                host = self.prompt("Client setup", "Gateway DNS name or IP", old.get("host", ""),
                                   ["Use the address reachable from your phone.",
                                    "The REALITY target and the gateway can be different."])
                port = self.prompt("Client setup", "External TCP port", old.get("port", gateway_port(self.c)),
                                   ["The default comes from dokodemo-in. Override it for port forwarding."])
                params = {}
                if choice == "a":
                    params["fp"] = self.pick_fingerprint()
                else:
                    params["sni"] = self.prompt("Client setup", "REALITY SNI", self.real["serverNames"][0])
                    sid = self.prompt("Client setup", "Short ID  (blank uses the first)", hidden=True)
                    if sid:
                        params["sid"] = sid
                    params["fp"] = self.prompt("Client setup", "Client fingerprint",
                                               old.get("params", {}).get("fp", DEFAULT_FP))
                    params["spx"] = self.prompt("Client setup", "Spider path", "/")
                    for key, prompt, should in (
                        ("pbk", "REALITY public key or Password", True),
                        ("encryption", "VLESS client encryption", self.ib["settings"]["decryption"] != "none"),
                        ("pqv", "ML-DSA-65 Verify", self.real.get("mldsa65Seed"))):
                        if should:
                            value = self.prompt("Public client values", prompt,
                                  desc=["Leave blank to derive locally if supported.",
                                        "Never paste a server private key, seed or decryption string."],
                                  hidden=True, length=16000)
                            if value:
                                params[key] = value
                self.busy("Preparing public client settings locally...")
                p = client_profile(self.c, host, port, params)
            v = p["params"]
            pq = bool(v.get("pqv"))
            missing = self.real.get("mldsa65Seed") and not pq
            lines = [("Review client settings", 1), "",
                     "Endpoint      %s  /  TCP %d" % (p["host"], p["port"]),
                     "SNI           " + v["sni"], "Fingerprint   " + v["fp"],
                     "Encryption    " + v["encryption"].split(".")[0],
                     "ML-DSA        " + ("Verify included" if pq else "Off"), "",
                     "Saves only the shared client parameters to this host. No service restart."]
            if missing:
                lines += [("This imported link omits ML-DSA verification although the server has a seed. "
                           "Only confirm if the omission is intentional.", 4)]
            if self.users and not any(u.get("reverse") for u in self.users):
                lengths = [len(qr_payload(share_uri(self.c, u, p))) for u in self.users]
                count = sum(size <= 2953 for size in lengths)
                lines += ["", ("QR fit    %d of %d current devices" % (count, len(lengths)), 1)]
                if count < len(lengths):
                    lines.append("Use a tunnel QR or link file for larger profiles.")
            self.confirm("Save client settings", lines, bool(missing))
            self.busy("Testing an equivalent client configuration with Xray...")
            self.g.check_client(self.raw, previous)
            check_profile(self.g, p)
            self.g.check_client(self.raw, previous)
            self.g.save_profile(p)
            self.profile = p
            self.note = "Client settings saved locally."
            return

    def mutate(self, cfg):
        self.busy("Validating, backing up and restarting Xray...")
        self.g.commit(self.raw, packed(cfg))
        self.refresh()
        self.update_status()

    def add(self):
        label = self.prompt("Add a device", "Device label",
                           desc=["Use a short alias such as travel-phone or alex-tablet.",
                                 "Each device gets a unique UUID. This label is the routing email."], length=63)
        if not label:
            raise Cancel()
        choice = self.page("Tor routing", [
            ("D   Dedicated  /  recommended", 1),
            "Creates a private SOCKS identity and a per-device .onion rule ahead of the shared route.",
            "Use with Tor SocksPort isolation. It does not change ordinary web traffic.",
            "", ("S   Shared", 1),
            "Use the current onion fallback. No new SOCKS outbound or rule.",
            "", "The rest of the routing table is preserved."],
            "D or Enter  Dedicated    S  Shared    Esc  Cancel", ("d","s") + ENTER)
        new = copy.deepcopy(self.c)
        user = provision(new, label, choice != "s")
        self.confirm("Add device", [
            ("Add " + label + "?", 1),
            "Onion route  " + route_label(new, user),
            "One new VLESS credential will be issued.", "",
            "Xray will be tested and restarted. Existing connections will briefly drop."])
        self.mutate(new)
        self.search = ""
        self.index = len(self.users)-1
        self.note = "Added " + label + ". Enter opens its QR code."
        self.show_qr(self.users[self.index])

    def rename(self, idx):
        self.g.check_snapshot(self.raw)
        old = self.users[idx].get("email") or "device #%d" % (idx+1)
        name = self.prompt("Rename device", "New device label", desc=[
            "Current label: " + clean(old),
            "This updates the VLESS email and matching routing rules together."], length=63)
        if not name:
            raise Cancel()
        new = copy.deepcopy(self.c)
        count = rename_device(new, idx, name)
        self.confirm("Rename device", [
            ("Rename " + clean(old) + " to " + name + "?",1),
            "Matching rules to update: %d" % count,
            "UUID, outbound tags and SOCKS credentials stay the same.",
            "Existing profiles keep working with their current display name.",
            "", "The change will be tested and backed up before Xray restarts."])
        self.mutate(new)
        self.search = ""
        self.index = idx
        self.note = "Renamed to " + name + ". Existing profiles still work."

    def remove_or_rotate(self, idx, remove):
        new = copy.deepcopy(self.c)
        user = inspect_config(new)[1][idx]
        name = clean(user.get("email") or "device #%d" % (idx+1))
        if remove:
            detail = revoke(new, idx)
            title = "Remove device"
            msg = "Revoke access for " + name + "?"
        else:
            user["id"] = str(uuid.uuid4())
            title, msg, detail = "Rotate UUID", "Replace the UUID for " + name + "?", "Import a fresh QR after rotation."
        lines = [(msg, 4), detail, "", "Old QR codes for this device will stop working.",
                 "Backups can restore old credentials. Xray will briefly restart."]
        if remove and len(self.users) == 1:
            lines.insert(1, ("This is the LAST device. Use a separate management session.", 4))
        self.confirm(title, lines, True)
        self.mutate(new)
        if remove:
            self.note = "Removed " + name + "."
        else:
            self.note = "Rotated " + name + "."
            self.show_qr(self.users[idx])

    def config_view(self):
        """Read-only disk snapshot. Never reuse the unmasked view after leaving it."""
        raw, _ = self.g.load()
        lines = config_lines(raw)
        top = left = 0
        term, match = "", -1
        while True:
            action, top, left, term, match = self.config_pager(lines, top, left, term, match)
            if action == "reload":
                raw, _ = self.g.load()
                lines = config_lines(raw)
                top = left = 0
                term, match = "", -1
                continue
            if action != "reveal":
                return
            try:
                self.confirm("Reveal server secrets", [
                    ("Show the original file for up to %d seconds?" % REVEAL_SECONDS, 4),
                    "This includes private keys, device IDs and proxy passwords.",
                    "Use a private terminal. Logs, scrollback and screen recordings can retain the text.",
                    "Esc hides the file. No changes will be made."], True)
                self.g.check_snapshot(raw)
                self.config_pager(config_lines(raw, reveal=True), seconds=REVEAL_SECONDS)
            except Cancel:
                pass
            finally:
                self.w.erase()
                self.w.refresh()

    def config_pager(self, lines, top=0, left=0, term="", match=-1, seconds=0):
        deadline = time.monotonic() + seconds
        width = max(map(len, lines))
        while True:
            remaining = deadline - time.monotonic() if seconds else 0
            if seconds and remaining <= 0:
                return
            h, w = self.w.getmaxyx()
            if h < 12 or w < 50:
                if seconds:
                    return
                self.resize_needed()
                if keyname(self.key()) in (ESC, "q"):
                    return "back", top, left, term, match
                continue
            self.w.erase()
            room, cols = h-6, w-10
            top = max(0, min(top, len(lines)-room))
            left = max(0, min(left, width-cols))
            if seconds:
                title = " PRIVATE   /   original file   /   %ds" % math.ceil(remaining)
                footer = " Arrows Scroll   PgUp/PgDn   Esc Hide"
            else:
                title = " Config   /   masked   /   read only"
                footer = " / Find  N Next  F Reload  R Reveal  Esc Back"
            self.put(0, 0, title.ljust(w-1), 4 if seconds else 7, True)
            self.put(1, 1, str(self.g.file) if not self.g.demo else "Demo config.json", 1, False, w-2)
            for i, line in enumerate(lines[top:top+room], top):
                selected = i == match
                self.put(3+i-top, 0, "%7d  " % (i+1) + line[left:left+cols],
                         5 if selected else 0, selected, w-1)
            status = " Lines %d-%d/%d   Col %d" % (top+1, min(len(lines), top+room), len(lines), left+1)
            if term:
                status += "   " + ("No match" if match < 0 else "Match on line %d" % (match+1))
            else:
                status += "   Arrows / PgUp / PgDn"
            self.put(h-3, 0, status, 3, False, w-1)
            self.put(h-2, 0, footer.ljust(w-1), 7, True)
            self.w.refresh()
            k = keyname(self.key(250 if seconds else -1))
            if k in (ESC, "q") + ENTER:
                return "back", top, left, term, match
            if k in (cu.KEY_UP, "k"):
                top -= 1
            elif k in (cu.KEY_DOWN, "j"):
                top += 1
            elif k in (cu.KEY_LEFT, "h"):
                left -= max(1, cols//2)
            elif k in (cu.KEY_RIGHT, "l"):
                left += max(1, cols//2)
            elif k == cu.KEY_HOME:
                top = left = 0
            elif k == cu.KEY_END:
                top, left = len(lines), 0
            elif k == cu.KEY_NPAGE:
                top += room
            elif k == cu.KEY_PPAGE:
                top -= room
            elif seconds:
                continue
            elif k in ("f", "r"):
                return ("reload" if k == "f" else "reveal"), top, left, term, match
            elif k == "/" or (k == "n" and term):
                if k == "/":
                    try:
                        term = self.prompt("Find masked setting", "Field name or visible text",
                                           desc=["Searches the masked view only. Do not enter a secret."],
                                           length=80).lower()
                    except Cancel:
                        continue
                    match = -1
                if term:
                    start = match + 1 if match >= 0 else top
                    match = next((i for i in ((start+j) % len(lines) for j in range(len(lines)))
                                  if term in lines[i].lower()), -1)
                    if match >= 0:
                        top, left = max(0, match-2), max(0, lines[match].lower().find(term)-8)

    def backup_menu(self):
        ix = 0
        while True:
            backups = self.g.backup_list()
            h, w, x, n = self.frame("Recovery")
            self.put(2, x+1, "CONFIG BACKUPS   /   UTC", 1, True)
            self.put(3, x+1, "Restoring can re-enable old UUIDs and replace newer changes.", 3)
            room = max(1, h-9)
            start = max(0, ix-room+1)
            for i, p in enumerate(backups[start:start+room], start):
                self.put(5+i-start, x+1, ("  "+p.name).ljust(n-2), 5 if i==ix else 0)
            if not backups:
                self.put(5, x+1, "No snapshots yet. Every change creates one.")
            self.put(h-3, x+1, str(self.g.backups), 1)
            self.put(h-2, x, " B  Back up now   Enter  Restore selected   Esc  Back".ljust(n), 7, True)
            self.w.refresh()
            k = keyname(self.key())
            if k in ("q",ESC):
                return
            if k == "b":
                self.g.backup(self.raw)
                self.note = "Backup saved."
                return
            if k in ("j",cu.KEY_DOWN):
                ix = min(ix+1,max(0,len(backups)-1))
            if k in ("k",cu.KEY_UP):
                ix = max(ix-1,0)
            if k in ENTER and backups:
                mkdir_safe(self.g.backups)
                raw = read_bytes(backups[ix], private=True)
                nusers = len(inspect_config(strict_json(raw))[1])
                self.confirm("Restore entire config", [("Restore "+backups[ix].name+"?",4),
                    f"The restored config includes {nusers} devices and can reactivate old accounts.",
                    "A fresh backup will be made first. Xray will restart."], True)
                self.busy("Testing and restoring the selected backup...")
                self.g.commit(self.raw, raw)
                self.refresh()
                self.update_status()
                self.search, self.index = "", 0
                self.note = "Restored " + backups[ix].name
                return

    def details(self, user):
        while True:
            self.g.check_snapshot(self.raw)
            lines = device_summary(self.c,user,self.profile)
            key = self.page("Device details", lines,
                    " J Server   C Client   X Save client   Enter QR   Esc Back", ("c","x","j")+ENTER)
            if key=="j":
                try:
                    self.page("Masked server settings",
                         [("Selected fields only. Not an import file.",3),""]+
                         packed(device_server(self.c,user)).decode().splitlines(),
                         " Up / Down Scroll    Enter Back", ENTER)
                except Cancel:
                    pass
                continue
            if key in ENTER:
                self.show_qr(user)
                return
            snapshot = self.require_profile(user)
            client = device_client(self.c,user,self.profile)
            if key=="c":
                self.confirm("Private client configuration", [
                    ("Reveal the UUID and complete client connection settings?",3),
                    "Anyone who copies them can use this account. This screen closes in 60 seconds.",
                    "Server private keys and Tor credentials are excluded."])
                self.g.check_client(self.raw, snapshot)
                try:
                    self.page("Private client JSON", packed(client).decode().splitlines(),
                              " Up / Down Scroll    Enter Hide    60s timeout", ENTER, 60)
                except Cancel:
                    pass
                finally:
                    self.w.erase()
                    self.w.refresh()
            elif key=="x":
                self.confirm("Export client JSON", [
                    ("Save a private Xray outbound for this device?",3),
                    "The export contains the UUID and grants access.",
                    "This is an outbound fragment. For v2rayNG, use the QR or link file."])
                self.g.check_client(self.raw, snapshot)
                path = self.g.export(".json",packed(client))
                self.page("Private export", [("Saved client outbound with mode 0600",2),
                          str(path),"","Press E on the device list to clear local exports."])

    def tunnel(self, user, snapshot):
        if self.g.demo:
            self.page("Tunnel QR", [("Demo mode does not open network listeners.",3),
                "In live mode, forward the phone's 127.0.0.1:18761 over SSH to the same address "
                "on the gateway and scan the one-use QR in v2rayNG."])
            return
        self.g.check_client(self.raw, snapshot)
        uri = share_uri(self.c,user,self.profile)
        self.confirm("One-use subscription QR", [
            ("First, stop the v2rayNG proxy on the importing phone.",3),
            "Forward the phone's local TCP port 18761 over SSH to 127.0.0.1:18761 on this gateway.",
            "Use your existing trusted SSH account. See the guide for the command.",
            "", "Y opens a listener on 127.0.0.1 only for one GET or two minutes. "
            "Scan directly with v2rayNG. It may refresh other subscriptions too.",
            ("Do not share the QR. Anyone with the token and tunnel could claim it.",3)])
        delivered = False
        self.g.check_client(self.raw, snapshot)
        try:
            with LocalTransfer(uri) as session:
                grid = matrix(session.url)
                rows = halfblocks(grid)
                painted = None
                while True:
                    left = session.deadline-time.monotonic()
                    if left<=0:
                        break
                    h,w = self.w.getmaxyx()
                    secs = int(left+0.999)
                    if painted != (h,w,secs):
                        self.w.erase()
                        painted = h,w,secs
                        if self.utf and self.color and w>=len(grid)+1 and h>=len(rows)+2:
                            x,y = (w-len(grid))//2,(h-len(rows))//2
                            self.put(0,x, " v2rayNG    /   One use    %3ds" % secs,1,True)
                            try:
                                for i,line in enumerate(rows):
                                    self.w.addstr(y+i,x,line,self.style(6))
                            except cu.error:
                                pass
                            self.put(h-1,x," Esc  Stop    /    SSH tunnel only",3,True)
                        else:
                            self.put(0,0,"Use a UTF-8 color terminal, %d x %d or larger." % (
                                len(grid)+1,len(rows)+2),3)
                            self.put(1,0,"Esc stops the transfer. %ds left." % secs,3)
                        self.w.refresh()
                    k = keyname(self.key(100))
                    if k in (ESC,"q") + ENTER:
                        self.note = "Transfer cancelled. Local listener closed."
                        return
                    if session.poll(lambda: self.g.check_client(self.raw, snapshot)):
                        delivered = True
                        break
        finally:
            self.w.erase()
            self.w.refresh()
        if delivered:
            self.page("Profile sent", [
                ("One request served. The local listener has closed.",2),
                "Verify that v2rayNG imported the correct device and both encryption settings.",
                "Close the SSH forward. The subscription URL is now expired.",
                "For a standalone profile, copy its share link in v2rayNG, import into the "
                "default group, and test before removing the temporary subscription."])
        else:
            self.note = "QR expired. Listener closed. Use S for another transfer."

    def admin_menu(self):
        backups = admin_backups(self.g)
        choice = self.page("Xray Admin updates", [
            ("Installed     " + VERSION, 1), "Local copies  " + str(len(backups)), "",
            ("C   Check for a newer stable Xray Admin release", 1),
            ("R   Restore a local manager backup offline", 1), "",
            "Only C contacts GitHub. Nothing is checked in the background.",
            "Installing changes only the manager. Xray stays running.",
            "Demo mode is offline. Checks and installs are disabled." if self.g.demo else
            "To update Xray-core instead, go back and press U."],
            " C Check   R Rollback   Esc Back", ("c", "r"))
        if self.g.demo:
            self.page("Xray Admin updates", [("Demo mode", 3), "No network access or installation."])
            return
        if choice == "c":
            self.busy("Checking Xray Admin releases on GitHub...")
            target, assets = admin_release()
            lines = ["Installed  " + VERSION, "GitHub     " + target]
            if vernum(target) <= vernum(VERSION):
                self.page("Xray Admin updates", [("No newer stable release found.", 2), *lines,
                          "", "No release files downloaded."])
                return
            admin_bundle(target, assets)
            choice = self.page("Xray Admin updates", [("Update available", 1), *lines, "",
                     ADMIN_RELEASES + "/tag/v" + target, "",
                     "Review the release and get its public key SHA-256 from a trusted separate source.",
                     "Press I to start verification and installation, or Enter to leave it for later."],
                     " I Install   Enter Back   Esc Cancel", ("i", *ENTER))
            if choice != "i":
                return
            original = admin_identity(self.g)
            pin = self.prompt("Verify Xray Admin " + target, "Public key SHA-256 (64 hex digits)",
                    desc=["Paste the trusted fingerprint of Xray-Admin-" + target + "-ML-DSA-87.pem.",
                          "Use an independent copy. Never paste a private key or any Xray setting."],
                    length=128)
            if not pin:
                raise Cancel()
            self.busy("Downloading and verifying the signed manager...")
            script = verified_admin(target, assets, pin)
            source = "ML-DSA-87 signature verified using the trusted key."
        else:
            require(backups, "No manager backups saved yet.")
            rows = []
            for i, path in enumerate(backups, 1):
                match = ADMIN_BACKUP.fullmatch(path.name)
                rows.append("%3d   %s UTC    /    Xray Admin %s" % (i, match[1][:15], match[2]))
            self.page("Manager backups", rows, " Enter Choose by number   Esc Back", ENTER)
            value = self.prompt("Restore Xray Admin", "Backup number", length=6)
            require(value.isdigit() and 1 <= int(value) <= len(backups), "Invalid backup selection.")
            original = admin_identity(self.g)
            target, script = previous_admin(self.g, backups[int(value)-1])
            require(target != VERSION, "That manager version is already installed.")
            source = "Local backup hash verified. Older releases may lack security fixes."
        self.confirm("Replace Xray Admin", [
            ("Xray Admin " + VERSION + "  ->  " + target, 1), source, "",
            "Script SHA-256", hashlib.sha256(script).hexdigest(), "",
            "Test the candidate and save a private copy of the current manager.",
            "This session will close. Run xray-admin again to open the installed version.",
            "Xray and its configuration stay in place."], True)
        self.busy("Testing and backing up Xray Admin...")
        backup = switch_admin(self.g, original, target, script)
        return ("Installed Xray Admin " + target + ". Run xray-admin again to open it.\n"
                "Previous manager saved at " + str(backup))

    def core_menu(self):
        installed = self.g.release
        backups = core_list(self.g)
        choice = self.page("Xray-core",[
            ("Installed     " + installed,1), "Service       " + ("Active" if self.g.active() else "Inactive"),
            "Local copies  " + str(len(backups)), "",
            ("L   Check latest stable release",1),
            ("T   Choose a newer release by version",1),
            ("R   Restore a saved core without internet access",1),"",
            "L and T contact the official XTLS repository on GitHub. "
            "Installation requires a separate confirmation and restarts Xray.",
            "Demo mode never downloads or replaces a binary." if self.g.demo else
            "Only the Linux amd64 core is replaced. Config and data files stay in place."],
            " L Latest   T Version   R Rollback   Esc Back", ("l","t","r"))
        if self.g.demo:
            self.page("Xray-core", [("Demo mode",3),"No release checks, downloads or changes were made."])
            return
        self.g.check_snapshot(self.raw)
        if choice=="r":
            require(backups, "No core backups made by this manager yet.")
            menu = []
            for i,path in enumerate(backups,1):
                m = BACKUP_NAME.fullmatch(path.name)
                menu.append("%3d   %s UTC    /    Xray %s" % (i,m[1][:15],m[2]))
            self.page("Select a core backup", menu, " Enter  Choose by number    Esc  Back", ENTER)
            value = self.prompt("Select a core backup", "Backup number",length=6)
            require(value.isdigit() and 1<=int(value)<=len(backups),"Invalid backup selection.")
            item = backups[int(value)-1]
            target = BACKUP_NAME.fullmatch(item.name)[2]
            require(target!=installed,"That version is already installed.")
            path = current_core(self.g,self.raw)
            original = binary_id(path)
            self.confirm("Restore Xray-core", [
                ("Restore Xray "+target+" in place of "+installed+"?",4),
                "Only the binary changes. The selected core must pass your current config test.",
                "Old versions may lack security fixes. Xray will restart."],True)
            self.busy("Verifying the local binary backup...")
            target, binary = previous_core(self.g,item)
        else:
            version = ""
            if choice=="t":
                version = self.prompt("Release version","New version, e.g. 26.12.22",length=16)
                if not version:
                    raise Cancel()
                if version.startswith("v"):
                    version=version[1:]
                require(vernum(version)>vernum(installed),"Select a newer version or use R for rollback.")
            self.busy("Checking the official XTLS/Xray-core release on GitHub...")
            info = release_info(version)
            target = info["version"]
            if vernum(target)<=vernum(installed):
                self.page("Release check", [("No newer stable release found.",2),
                            "Installed  "+installed, "GitHub     "+target, "",
                            "No binary downloaded. No restart."])
                return
            path = current_core(self.g,self.raw)
            original = binary_id(path)
            self.busy("Reading the published SHA-256 checksum...")
            expected = archive_hash(info)
            self.confirm("Install Xray-core", [
                ("Xray "+installed+"  ->  "+target,1), ASSET+"  /  %.1f MiB" % (info["size"]/1048576),
                "Published archive SHA-256",expected,
                ("The archive and checksum come from the same release. Compare a trusted copy first.",3),
                "Review the release notes at "+RELEASES+"/tag/v"+target, "",
                "The archive and candidate config are checked before replacement. "
                "A local binary copy and config snapshot will be kept.",
                ("Xray will restart. Use an independent admin connection.",3)],True)
            def progress(done,total):
                self.busy("Downloading Xray %s    %.1f / %.1f MiB" % (
                           target,done/1048576,(total or info["size"])/1048576))
            self.busy("Downloading and checking the release archive...")
            binary = verified_binary(info,expected,progress)
        recovery, config = switch_core(self.g,self.raw,target,binary,original,self.busy)
        self.update_status()
        self.note = "Xray " + self.g.release + " is running."
        self.page("Xray-core", [(self.note,2),"Config test and running executable checks passed.","",
                  "Binary backup",str(recovery),"","Config snapshot",str(config),
                  "Use U then R to roll back the binary."])

    def require_profile(self, user):
        """Never jump from a device action into the setup wizard without consent."""
        self.g.check_snapshot(self.raw)
        snapshot = self.g.profile_snapshot()
        self.profile = self.g.saved_profile(self.c)
        if self.profile:
            self.g.check_client(self.raw, snapshot)
            return snapshot
        name = clean(user.get("email") or "Selected device")
        choice = self.page("Device import", [
            (name,1), "", ("Client profile unavailable",3), self.g.profile_issue, "",
            "A complete QR or link needs the endpoint used by your phone.",
            "Press P to set up the shared client profile, or Esc to go back.",
            "Configuring the client profile does not restart Xray."],
            " P Client setup    F Reload profile    Esc Back", ("p","f"))
        if choice=="p":
            self.configure()
        snapshot = self.g.profile_snapshot()
        self.profile = self.g.saved_profile(self.c)
        require(self.profile, self.g.profile_issue)
        self.g.check_client(self.raw, snapshot)
        return snapshot

    def show_qr(self, user):
        snapshot = self.require_profile(user)
        uri = share_uri(self.c, user, self.profile)
        self.busy("Encoding the complete profile locally...")
        payload = qr_payload(uri)
        grid = matrix(payload)
        compact = halfblocks(grid) if grid else []
        deadline = time.monotonic() + 90
        name = clean(user.get("email") or "Device")
        if "#" not in payload:
            name = "Set name after import  /  " + name
        try:
            while True:
                h, w = self.w.getmaxyx()
                remaining = int(deadline-time.monotonic()+0.99)
                if remaining <= 0:
                    self.note = "QR view closed after 90 seconds."
                    return
                self.w.erase()
                can_display = (grid and self.utf and self.color and
                               h >= len(compact)+2 and w >= len(grid)+1)
                if can_display:
                    x, y = (w-len(grid))//2, (h-len(compact))//2
                    self.put(0, x, " v2rayNG   /   " + name, 1, True, len(grid)-11)
                    self.put(0, x+len(grid)-9, "%4ds" % remaining, 3, True)
                    try:
                        for i, line in enumerate(compact):
                            self.w.addstr(y+i, x, line, self.style(6))
                    except cu.error:
                        pass
                    self.put(h-1, x, " P PNG   L Link   S Tunnel QR   Esc Hide", 1, True)
                else:
                    h, w, x, n = self.frame("Device import")
                    self.put(2, x+1, name, 1, True, max(n-11, 1))
                    self.put(2, x+n-8, "%4ds" % remaining, 3, True)
                    self.put(3, x+1, "VLESS + REALITY   /   %d bytes" % len(uri))
                    if not grid:
                        lines = ["This profile exceeds the 2,953-byte QR limit.",
                                 "S opens a one-use subscription QR through an SSH tunnel. "
                                 "L saves the full link for private file or clipboard import. "
                                 "Both keep all configured encryption settings."]
                    else:
                        lines = ["This QR needs a UTF-8 color terminal at least %d columns by %d rows. "
                                 "Zoom out or enlarge the window." % (len(grid)+1, len(compact)+2),
                                 "Press P for a scannable PNG, or L for the complete v2rayNG link."]
                    j = 5
                    for msg in lines:
                        for part in textwrap.wrap(msg, max(n-3, 1)):
                            self.put(j, x+1, part, 3 if j==5 else 0)
                            j += 1
                        j += 1
                    self.put(h-4, x+1, "Treat this profile as a password.", 3, True)
                    foot = ((" P PNG    " if grid else " ") + "L Link file    S Tunnel QR    Esc Back")
                    self.put(h-2, x, foot.ljust(n), 7, True)
                self.w.refresh()
                k = keyname(self.key(1000))
                if time.monotonic() >= deadline:
                    self.note = "QR view closed after 90 seconds."
                    return
                if k in (ESC,"q") + ENTER:
                    return
                if k == "s":
                    self.tunnel(user, snapshot)
                    return
                if k == "l" or (k == "p" and grid):
                    self.g.check_client(self.raw, snapshot)
                    if k == "p":
                        path = self.g.export(".png", qr_png(grid))
                        how = "View this image on a trusted screen. Use the v2rayNG QR scanner."
                    else:
                        path = self.g.export(".txt", (uri+"\n").encode())
                        how = "Copy the entire line on the phone. In v2rayNG, import from clipboard."
                    self.page("Private export", [("Saved locally with mode 0600",2), "",
                        str(path), "", how, "",
                        ("This grants access to the device account. Use a private transfer.",3),
                        "E on the device list clears all generated export files on the gateway.",
                        "Demo files disappear when you exit." if self.g.demo else ""])
                    return
        finally:
            self.w.erase()
            self.w.refresh()

    def clear_exports(self):
        mkdir_safe(self.g.exports)
        paths = [p for p in self.g.exports.iterdir() if
                 re.fullmatch(r"device-\d{8}-\d{6}-[0-9a-f]{6}\.(?:png|txt|json)", p.name)]
        if not paths:
            self.note = "No exports to clear."
            return
        self.confirm("Clear exports", [
            ("Delete all %d generated QR, link and JSON files?" % len(paths), 4),
            str(self.g.exports), "", "Copies on other machines will remain. Devices stay active.",
            "You can generate a new copy at any time."])
        for p in paths:
            p.unlink()
        self.note = "Cleared local exports."

    def help(self):
        self.page("Keyboard guide", [
            ("DEVICES", 1),
            "Up / Down or J / K to move. Home / End jump to the first or last device.",
            "/ filters the list by label. Esc clears the filter.",
            "A adds a device. Enter opens the selected device's QR and export options.",
            "N renames the selected device and its literal user routes, keeping its UUID.",
            "V shows one account. J there shows masked server fields and C reveals its client JSON for 60 seconds.",
            "X in the device view saves a private client JSON outbound.",
            "R replaces a UUID. D removes a device. Each requires confirmation.",
            "A change restarts Xray and briefly drops connections.", "",
            ("CLIENT IMPORT", 1),
            "P sets the gateway address and client settings used for all devices.",
            "P then F edits only the saved fingerprint. P then A lets you pick one after the port.",
            "On a QR screen, P writes a PNG and L writes a full link in a private text file.",
            "S on the QR screen creates a one-use subscription QR for a phone with an SSH tunnel.",
            "Terminal size in columns x rows: 200 x 100 for all direct QR sizes, 80 x 30 for tunnel QR.",
            "E clears all local QR, JSON and link exports. Devices stay authorized.", "",
            ("SERVICE", 1),
            "C opens the on-disk server config read-only. / searches the masked view, N finds the next match.",
            "Arrows scroll the file. R requires confirmation to show the original file for 60 seconds.",
            "F reloads the config. T checks the file and service. B opens backup and recovery.",
            "U checks or installs Xray-core releases and restores local binary backups.",
            "M opens Xray Admin updates. C checks GitHub on request. R restores a manager backup offline.",
            "Backups contain credentials. Restoring can undo revocations and other edits.",
            "Do not run edits from an SSH connection dependent on this proxy.",
            "Esc backs out. Q leaves the manager from the device list."])

    def draw(self):
        h, w, x, n = self.frame("Devices")
        run = ("DEMO" if self.g.demo else "ACTIVE" if self.running else "INACTIVE")
        self.put(2, x+1, run, 2 if self.running else 4, True)
        self.put(2, x+11, "VLESS / REALITY    %d devices" % len(self.users), 0, True)
        count = len(self.g.backup_list())
        self.put(2, x+n-16, "%3d backups" % count, 1)
        if self.profile:
            a = self.profile["params"]
            mode = ("Custom" if a["encryption"] != "none" else "None")
            extra = " + ML-DSA" if a.get("pqv") else ""
            addr = self.profile["host"]
            if ":" in addr:
                addr = "["+addr+"]"
            self.put(3, x+1, "Client  %s:%d  /  fp=%s  /  %s%s" % (
                    addr, self.profile["port"], a["fp"], mode, extra), 1, False, n-2)
        else:
            self.put(3, x+1, "P  Set up the client address and keys for QR codes", 3, True)
        entries = [i for i, u in enumerate(self.users)
                   if self.search.casefold() in u.get("email", "").casefold()]
        if entries and self.index not in entries:
            self.index = entries[0]
        pos = entries.index(self.index) if entries else 0
        room = h-11
        self.offset = max(0, min(max(pos-room+1, self.offset), pos, max(len(entries)-room,0)))
        wide = n >= 77
        lab = n - (49 if wide else 35)

        def row(no, name, tag, flow):
            def fixed(s, length):
                s = clean(s)
                return (s[:length-1]+"~" if len(s)>length else s.ljust(length))
            s = " " + fixed(no, 5) + " " + fixed(name,lab) + "  " + fixed(tag,22)
            if wide:
                s += "  " + fixed(flow, 13)
            return s.ljust(n)[:n]

        self.put(5, x, row("#", "DEVICE", "ONION OUTBOUND", "FLOW"), 7, True)
        for j, i in enumerate(entries[self.offset:self.offset+room]):
            u = self.users[i]
            name = u.get("email") or "(unnamed)"
            flow = user_flow(self.c, u)
            line = row(str(i+1), name, route_label(self.c,u),
                       "Vision" if flow == VISION else flow or "Default")
            self.put(6+j, x, line, 5 if i == self.index else 0, i == self.index)
        if not entries:
            msg = "No match. Esc clears the filter." if self.search else "No devices. Press A to add one."
            self.put(6,x+1,msg,3)
        total = ("%d / %d" % (pos+1, len(entries))) if entries else "0"
        self.put(h-5, x+1, ("/ "+self.search if self.search else "Up / Down   Select    /   Filter"),
                 1, False, n-16)
        self.put(h-5, x+n-14, total, 1)
        msg = self.note or ("Sandbox only. Changes are discarded on exit." if self.g.demo
                           else "A service restart briefly disconnects clients.")
        self.put(h-4, x+1, msg, 3 if not self.note else 2, False, n-2)
        self.put(h-3, x, " Enter QR  V View  A Add  N Rename  R Rotate  D Remove  P Setup".ljust(n)
                 if n >= 63 else " Enter QR V View A Add N Rename R Rotate D Remove P Setup".ljust(n), 7, True)
        keys = (" C Config  U Core  M Admin  B Backups  T Test  F Reload  E Clear  ? Help  Q Quit" if n >= 80 else
                " C Config U Core M Admin B Backups T Test F Reload E Clear ? Help Q Quit" if n >= 72 else
                " C Config U Core M Admin B Backup T Test F Load E Clear ? Q")
        self.put(h-2, x, keys.ljust(n), 1, True)
        self.w.refresh()
        return entries, pos, room

    def run(self):
        while True:
            if self.resize_needed():
                if keyname(self.key()) in ("q",ESC):
                    return
                continue
            if time.monotonic() - self.last_status >= 12:
                self.update_status()
            entries, pos, room = self.draw()
            k = keyname(self.key(6000))
            if k is None or k == cu.KEY_RESIZE:
                continue
            self.note = ""
            delta = {cu.KEY_DOWN:1, "j":1, cu.KEY_UP:-1, "k":-1, cu.KEY_NPAGE:room,
                     cu.KEY_PPAGE:-room, cu.KEY_HOME:-len(entries), cu.KEY_END:len(entries)}
            try:
                if k == "q":
                    return
                elif k == ESC:
                    self.search = ""
                elif k in delta and entries:
                    self.index = entries[min(len(entries)-1,max(0,pos+delta[k]))]
                elif k == "/":
                    self.search = self.prompt("Filter", "Device label contains", length=63)
                elif k == "?":
                    self.help()
                elif k == "c":
                    self.config_view()
                elif k in ("f",cu.KEY_F5,"t"):
                    self.busy("Reading the configuration...")
                    self.refresh()
                    self.update_status()
                    if k == "t":
                        self.busy("Checking the current configuration...")
                        self.g.validate(self.g.file)
                        if self.profile:
                            check_profile(self.g, self.profile)
                        self.note = ("Demo layout OK." if self.g.demo else "Xray config OK.") + (
                            "" if self.running else " Service is inactive.")
                    else:
                        self.note = "Reloaded the configuration."
                elif k == "u":
                    self.core_menu()
                elif k == "m":
                    message = self.admin_menu()
                    if message:
                        return message
                elif entries and k == "v":
                    self.details(self.users[self.index])
                elif k == "b":
                    self.backup_menu()
                elif k == "p":
                    self.configure()
                elif k == "e":
                    self.clear_exports()
                elif k == "a":
                    self.add()
                elif entries and k in ENTER:
                    self.show_qr(self.users[self.index])
                elif entries and k == "n":
                    self.rename(self.index)
                elif entries and k in ("r","d"):
                    self.remove_or_rotate(self.index, k=="d")
            except Cancel:
                pass
            except (Problem,OSError) as exc:
                try:
                    issue = file_error(exc) if isinstance(exc, OSError) else exc
                    if isinstance(issue, PathProblem):
                        self.page("File access", [(issue.lines[0], 4), *issue.lines[1:]], " Enter Back   Esc Back")
                    else:
                        self.page("Attention", [(str(issue), 4), "", "Use F to reload the current configuration."])
                except Cancel:
                    pass


def launch(gw, check):
    _, c = gw.load()
    ib, users, reality = inspect_config(c)
    if check:
        gw.validate(gw.file)
        profile = gw.saved_profile(c)
        if profile:
            check_profile(gw, profile)
        print(("Demo layout OK" if gw.demo else "Xray " + gw.release + " configuration OK") +
              " | VLESS devices: " + str(len(users)))
        try:
            onion_template(c)
            print("Dedicated onion routing: available")
        except Problem:
            print("Dedicated onion routing: unrecognized layout")
        print("Client profile: " + ("configured" if profile else clean(gw.profile_issue)+" Press P to configure."))
        print("Custom VLESS: " + ("yes" if ib["settings"]["decryption"] != "none" else "no") +
              " | ML-DSA seed: " + ("present" if reality.get("mldsa65Seed") else "absent"))
        if not profile:
            try:
                client_profile(c, "gateway.example.org", gateway_port(c))
                print("Automatic public key setup: available")
            except PathProblem:
                raise
            except Problem as exc:
                print("Automatic setup: " + clean(exc))
                print("Use P then I with a working local share link, or P then M.")
        elif users and not any(u.get("reverse") for u in users):
            n = sum(len(qr_payload(share_uri(c,u,profile))) <= 2953 for u in users)
            print("Fits one QR: %d of %d devices" % (n, len(users)))
            if n < len(users):
                print("Larger profiles: Enter then S for a tunnel QR, or L for a complete link file.")
        if not gw.demo:
            if gw.file.stat().st_mode & 0o004:
                print("Warning: " + str(gw.file) + " is world-readable.")
                print("Verify Xray has owner or group read access before running chmod o-r -- " +
                      shlex.quote(str(gw.file)))
            require(gw.active(), "Service is inactive or systemctl is unavailable.")
            print("xray.service: active")
        return
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Use an interactive terminal, or use --check.")
    locale.setlocale(locale.LC_ALL, "")
    message = cu.wrapper(lambda window: Screen(window, gw).run())
    if message:
        print(message)


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    os.environ["PATH"] = SAFE_PATH
    parser = argparse.ArgumentParser(description="Manage the local vless-in gateway and v2rayNG profiles.",
                                     allow_abbrev=False)
    parser.add_argument("--version", action="version", version="xray-admin " + VERSION)
    parser.add_argument("--demo", action="store_true", help="try disposable sample devices without root or Xray")
    parser.add_argument("--check", action="store_true", help="check config and service without editing or restarting")
    parser.add_argument("--install", action="store_true",
                        help="test and install this verified copy on an existing gateway")
    parser.add_argument("--check-update", action="store_true",
                        help="compare installed Xray with GitHub's latest stable release without installing")
    parser.add_argument("--check-admin-update", "--check-self-update", action="store_true",
                        help="manually check Xray Admin releases on GitHub without installing")
    args = parser.parse_args()
    if args.install:
        require(not (args.check or args.demo or args.check_update or args.check_admin_update),
                "Use --install on its own.")
        require(os.geteuid() == 0, "Run the signed installer as root.")
        gw = Gateway(DEFAULT, STATE)
        try:
            launch(gw, True)
            install_manager(gw)
        finally:
            gw.lock.close()
        return
    if args.check_admin_update:
        require(not (args.check or args.demo or args.check_update), "Use --check-admin-update on its own.")
        print("Installed Xray Admin " + VERSION)
        latest, _ = admin_release()
        print("Latest stable Xray Admin " + latest)
        if vernum(latest) > vernum(VERSION):
            print("Update available. Use M then C to review and I to install.")
            print(ADMIN_RELEASES + "/tag/v" + latest)
        else:
            print("No newer stable release found.")
        return
    if args.check_update:
        require(not (args.check or args.demo), "Use --check-update on its own.")
        require(os.geteuid()==0, "Run as root on the gateway.")
        gw = Gateway(DEFAULT,STATE)
        print("Installed Xray " + gw.release)
        latest = release_info()["version"]
        print("Latest stable release " + latest)
        print("Use U then L to review and install." if vernum(latest)>vernum(gw.release)
              else "No newer stable release found.")
        return
    if args.demo:
        with tempfile.TemporaryDirectory(prefix="xray-admin-demo-") as td:
            d = Path(td)
            c = demo_config()
            write_private(d / "config.json", packed(c))
            gw = Gateway(d/"config.json", d/"state", True)
            try:
                p = client_profile(c, "gateway.example.org", gateway_port(c))
                gw.save_profile(p)
            except PathProblem:
                raise
            except Problem:
                pass
            launch(gw, args.check)
    else:
        require(os.geteuid()==0, "Run as root on the Xray gateway or use --demo.")
        launch(Gateway(DEFAULT, STATE), args.check)


# Bundled QR codec, Project Nayuki v1.8.0, Python source, MIT.
# https://github.com/nayuki/QR-Code-generator/blob/v1.8.0/python/qrcodegen.py
# Future annotations import moved to the top of this file.
# 
# QR Code generator library (Python)
# 
# Copyright (c) Project Nayuki. (MIT License)
# https://www.nayuki.io/page/qr-code-generator-library
# 
# Permission is hereby granted, free of charge, to any person obtaining a copy of
# this software and associated documentation files (the "Software"), to deal in
# the Software without restriction, including without limitation the rights to
# use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
# the Software, and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
# - The above copyright notice and this permission notice shall be included in
#   all copies or substantial portions of the Software.
# - The Software is provided "as is", without warranty of any kind, express or
#   implied, including but not limited to the warranties of merchantability,
#   fitness for a particular purpose and noninfringement. In no event shall the
#   authors or copyright holders be liable for any claim, damages or other
#   liability, whether in an action of contract, tort or otherwise, arising from,
#   out of or in connection with the Software or the use or other dealings in the
#   Software.
# 


import collections, itertools, re
from collections.abc import Sequence
from typing import Callable, Dict, List, Optional, Tuple, Union


# ---- QR Code symbol class ----

class QrCode:
	"""A QR Code symbol, which is a type of two-dimension barcode.
	Invented by Denso Wave and described in the ISO/IEC 18004 standard.
	Instances of this class represent an immutable square grid of dark and light cells.
	The class provides static factory functions to create a QR Code from text or binary data.
	The class covers the QR Code Model 2 specification, supporting all versions (sizes)
	from 1 to 40, all 4 error correction levels, and 4 character encoding modes.
	
	Ways to create a QR Code object:
	- High level: Take the payload data and call QrCode.encode_text() or QrCode.encode_binary().
	- Mid level: Custom-make the list of segments and call QrCode.encode_segments().
	- Low level: Custom-make the array of data codeword bytes (including
	  segment headers and final padding, excluding error correction codewords),
	  supply the appropriate version number, and call the QrCode() constructor.
	(Note that all ways require supplying the desired error correction level.)"""
	
	# ---- Static factory functions (high level) ----
	
	@staticmethod
	def encode_text(text: str, ecl: QrCode.Ecc) -> QrCode:
		"""Returns a QR Code representing the given Unicode text string at the given error correction level.
		As a conservative upper bound, this function is guaranteed to succeed for strings that have 738 or fewer
		Unicode code points (not UTF-16 code units) if the low error correction level is used. The smallest possible
		QR Code version is automatically chosen for the output. The ECC level of the result may be higher than the
		ecl argument if it can be done without increasing the version."""
		segs: List[QrSegment] = QrSegment.make_segments(text)
		return QrCode.encode_segments(segs, ecl)
	
	
	@staticmethod
	def encode_binary(data: Union[bytes,Sequence[int]], ecl: QrCode.Ecc) -> QrCode:
		"""Returns a QR Code representing the given binary data at the given error correction level.
		This function always encodes using the binary segment mode, not any text mode. The maximum number of
		bytes allowed is 2953. The smallest possible QR Code version is automatically chosen for the output.
		The ECC level of the result may be higher than the ecl argument if it can be done without increasing the version."""
		return QrCode.encode_segments([QrSegment.make_bytes(data)], ecl)
	
	
	# ---- Static factory functions (mid level) ----
	
	@staticmethod
	def encode_segments(segs: Sequence[QrSegment], ecl: QrCode.Ecc, minversion: int = 1, maxversion: int = 40, mask: int = -1, boostecl: bool = True) -> QrCode:
		"""Returns a QR Code representing the given segments with the given encoding parameters.
		The smallest possible QR Code version within the given range is automatically
		chosen for the output. Iff boostecl is true, then the ECC level of the result
		may be higher than the ecl argument if it can be done without increasing the
		version. The mask number is either between 0 to 7 (inclusive) to force that
		mask, or -1 to automatically choose an appropriate mask (which may be slow).
		This function allows the user to create a custom sequence of segments that switches
		between modes (such as alphanumeric and byte) to encode text in less space.
		This is a mid-level API; the high-level API is encode_text() and encode_binary()."""
		
		if not (QrCode.MIN_VERSION <= minversion <= maxversion <= QrCode.MAX_VERSION) or not (-1 <= mask <= 7):
			raise ValueError("Invalid value")
		
		# Find the minimal version number to use
		for version in range(minversion, maxversion + 1):
			datacapacitybits: int = QrCode._get_num_data_codewords(version, ecl) * 8  # Number of data bits available
			datausedbits: Optional[int] = QrSegment.get_total_bits(segs, version)
			if (datausedbits is not None) and (datausedbits <= datacapacitybits):
				break  # This version number is found to be suitable
			if version >= maxversion:  # All versions in the range could not fit the given data
				msg: str = "Segment too long"
				if datausedbits is not None:
					msg = f"Data length = {datausedbits} bits, Max capacity = {datacapacitybits} bits"
				raise DataTooLongError(msg)
		assert datausedbits is not None
		
		# Increase the error correction level while the data still fits in the current version number
		for newecl in (QrCode.Ecc.MEDIUM, QrCode.Ecc.QUARTILE, QrCode.Ecc.HIGH):  # From low to high
			if boostecl and (datausedbits <= QrCode._get_num_data_codewords(version, newecl) * 8):
				ecl = newecl
		
		# Concatenate all segments to create the data bit string
		bb = _BitBuffer()
		for seg in segs:
			bb.append_bits(seg.get_mode().get_mode_bits(), 4)
			bb.append_bits(seg.get_num_chars(), seg.get_mode().num_char_count_bits(version))
			bb.extend(seg._bitdata)
		assert len(bb) == datausedbits
		
		# Add terminator and pad up to a byte if applicable
		datacapacitybits = QrCode._get_num_data_codewords(version, ecl) * 8
		assert len(bb) <= datacapacitybits
		bb.append_bits(0, min(4, datacapacitybits - len(bb)))
		bb.append_bits(0, -len(bb) % 8)  # Note: Python's modulo on negative numbers behaves better than C family languages
		assert len(bb) % 8 == 0
		
		# Pad with alternating bytes until data capacity is reached
		for padbyte in itertools.cycle((0xEC, 0x11)):
			if len(bb) >= datacapacitybits:
				break
			bb.append_bits(padbyte, 8)
		
		# Pack bits into bytes in big endian
		datacodewords = bytearray([0] * (len(bb) // 8))
		for (i, bit) in enumerate(bb):
			datacodewords[i >> 3] |= bit << (7 - (i & 7))
		
		# Create the QR Code object
		return QrCode(version, ecl, datacodewords, mask)
	
	
	# ---- Private fields ----
	
	# The version number of this QR Code, which is between 1 and 40 (inclusive).
	# This determines the size of this barcode.
	_version: int
	
	# The width and height of this QR Code, measured in modules, between
	# 21 and 177 (inclusive). This is equal to version * 4 + 17.
	_size: int
	
	# The error correction level used in this QR Code.
	_errcorlvl: QrCode.Ecc
	
	# The index of the mask pattern used in this QR Code, which is between 0 and 7 (inclusive).
	# Even if a QR Code is created with automatic masking requested (mask = -1),
	# the resulting object still has a mask value between 0 and 7.
	_mask: int
	
	# The modules of this QR Code (False = light, True = dark).
	# Immutable after constructor finishes. Accessed through get_module().
	_modules: List[List[bool]]
	
	# Indicates function modules that are not subjected to masking. Discarded when constructor finishes.
	_isfunction: List[List[bool]]
	
	
	# ---- Constructor (low level) ----
	
	def __init__(self, version: int, errcorlvl: QrCode.Ecc, datacodewords: Union[bytes,Sequence[int]], msk: int) -> None:
		"""Creates a new QR Code with the given version number,
		error correction level, data codeword bytes, and mask number.
		This is a low-level API that most users should not use directly.
		A mid-level API is the encode_segments() function."""
		
		# Check scalar arguments and set fields
		if not (QrCode.MIN_VERSION <= version <= QrCode.MAX_VERSION):
			raise ValueError("Version value out of range")
		if not (-1 <= msk <= 7):
			raise ValueError("Mask value out of range")
		
		self._version = version
		self._size = version * 4 + 17
		self._errcorlvl = errcorlvl
		
		# Initialize both grids to be size*size arrays of Boolean false
		self._modules    = [[False] * self._size for _ in range(self._size)]  # Initially all light
		self._isfunction = [[False] * self._size for _ in range(self._size)]
		
		# Compute ECC, draw modules
		self._draw_function_patterns()
		allcodewords: bytes = self._add_ecc_and_interleave(bytearray(datacodewords))
		self._draw_codewords(allcodewords)
		
		# Do masking
		if msk == -1:  # Automatically choose best mask
			minpenalty: int = 1 << 32
			for i in range(8):
				self._apply_mask(i)
				self._draw_format_bits(i)
				penalty = self._get_penalty_score()
				if penalty < minpenalty:
					msk = i
					minpenalty = penalty
				self._apply_mask(i)  # Undoes the mask due to XOR
		assert 0 <= msk <= 7
		self._mask = msk
		self._apply_mask(msk)  # Apply the final choice of mask
		self._draw_format_bits(msk)  # Overwrite old format bits
		
		del self._isfunction
	
	
	# ---- Accessor methods ----
	
	def get_version(self) -> int:
		"""Returns this QR Code's version number, in the range [1, 40]."""
		return self._version
	
	def get_size(self) -> int:
		"""Returns this QR Code's size, in the range [21, 177]."""
		return self._size
	
	def get_error_correction_level(self) -> QrCode.Ecc:
		"""Returns this QR Code's error correction level."""
		return self._errcorlvl
	
	def get_mask(self) -> int:
		"""Returns this QR Code's mask, in the range [0, 7]."""
		return self._mask
	
	def get_module(self, x: int, y: int) -> bool:
		"""Returns the color of the module (pixel) at the given coordinates, which is False
		for light or True for dark. The top left corner has the coordinates (x=0, y=0).
		If the given coordinates are out of bounds, then False (light) is returned."""
		return (0 <= x < self._size) and (0 <= y < self._size) and self._modules[y][x]
	
	
	# ---- Private helper methods for constructor: Drawing function modules ----
	
	def _draw_function_patterns(self) -> None:
		"""Reads this object's version field, and draws and marks all function modules."""
		# Draw horizontal and vertical timing patterns
		for i in range(self._size):
			self._set_function_module(6, i, i % 2 == 0)
			self._set_function_module(i, 6, i % 2 == 0)
		
		# Draw 3 finder patterns (all corners except bottom right; overwrites some timing modules)
		self._draw_finder_pattern(3, 3)
		self._draw_finder_pattern(self._size - 4, 3)
		self._draw_finder_pattern(3, self._size - 4)
		
		# Draw numerous alignment patterns
		alignpatpos: List[int] = self._get_alignment_pattern_positions()
		numalign: int = len(alignpatpos)
		skips: Sequence[Tuple[int,int]] = ((0, 0), (0, numalign - 1), (numalign - 1, 0))
		for i in range(numalign):
			for j in range(numalign):
				if (i, j) not in skips:  # Don't draw on the three finder corners
					self._draw_alignment_pattern(alignpatpos[i], alignpatpos[j])
		
		# Draw configuration data
		self._draw_format_bits(0)  # Dummy mask value; overwritten later in the constructor
		self._draw_version()
	
	
	def _draw_format_bits(self, mask: int) -> None:
		"""Draws two copies of the format bits (with its own error correction code)
		based on the given mask and this object's error correction level field."""
		# Calculate error correction code and pack bits
		data: int = self._errcorlvl.formatbits << 3 | mask  # errCorrLvl is uint2, mask is uint3
		rem: int = data
		for _ in range(10):
			rem = (rem << 1) ^ ((rem >> 9) * 0x537)
		bits: int = (data << 10 | rem) ^ 0x5412  # uint15
		assert bits >> 15 == 0
		
		# Draw first copy
		for i in range(0, 6):
			self._set_function_module(8, i, _get_bit(bits, i))
		self._set_function_module(8, 7, _get_bit(bits, 6))
		self._set_function_module(8, 8, _get_bit(bits, 7))
		self._set_function_module(7, 8, _get_bit(bits, 8))
		for i in range(9, 15):
			self._set_function_module(14 - i, 8, _get_bit(bits, i))
		
		# Draw second copy
		for i in range(0, 8):
			self._set_function_module(self._size - 1 - i, 8, _get_bit(bits, i))
		for i in range(8, 15):
			self._set_function_module(8, self._size - 15 + i, _get_bit(bits, i))
		self._set_function_module(8, self._size - 8, True)  # Always dark
	
	
	def _draw_version(self) -> None:
		"""Draws two copies of the version bits (with its own error correction code),
		based on this object's version field, iff 7 <= version <= 40."""
		if self._version < 7:
			return
		
		# Calculate error correction code and pack bits
		rem: int = self._version  # version is uint6, in the range [7, 40]
		for _ in range(12):
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		bits: int = self._version << 12 | rem  # uint18
		assert bits >> 18 == 0
		
		# Draw two copies
		for i in range(18):
			bit: bool = _get_bit(bits, i)
			a: int = self._size - 11 + i % 3
			b: int = i // 3
			self._set_function_module(a, b, bit)
			self._set_function_module(b, a, bit)
	
	
	def _draw_finder_pattern(self, x: int, y: int) -> None:
		"""Draws a 9*9 finder pattern including the border separator,
		with the center module at (x, y). Modules can be out of bounds."""
		for dy in range(-4, 5):
			for dx in range(-4, 5):
				xx, yy = x + dx, y + dy
				if (0 <= xx < self._size) and (0 <= yy < self._size):
					# Chebyshev/infinity norm
					self._set_function_module(xx, yy, max(abs(dx), abs(dy)) not in (2, 4))
	
	
	def _draw_alignment_pattern(self, x: int, y: int) -> None:
		"""Draws a 5*5 alignment pattern, with the center module
		at (x, y). All modules must be in bounds."""
		for dy in range(-2, 3):
			for dx in range(-2, 3):
				self._set_function_module(x + dx, y + dy, max(abs(dx), abs(dy)) != 1)
	
	
	def _set_function_module(self, x: int, y: int, isdark: bool) -> None:
		"""Sets the color of a module and marks it as a function module.
		Only used by the constructor. Coordinates must be in bounds."""
		assert type(isdark) is bool
		self._modules[y][x] = isdark
		self._isfunction[y][x] = True
	
	
	# ---- Private helper methods for constructor: Codewords and masking ----
	
	def _add_ecc_and_interleave(self, data: bytearray) -> bytes:
		"""Returns a new byte string representing the given data with the appropriate error correction
		codewords appended to it, based on this object's version and error correction level."""
		version: int = self._version
		assert len(data) == QrCode._get_num_data_codewords(version, self._errcorlvl)
		
		# Calculate parameter numbers
		numblocks: int = QrCode._NUM_ERROR_CORRECTION_BLOCKS[self._errcorlvl.ordinal][version]
		blockecclen: int = QrCode._ECC_CODEWORDS_PER_BLOCK  [self._errcorlvl.ordinal][version]
		rawcodewords: int = QrCode._get_num_raw_data_modules(version) // 8
		numshortblocks: int = numblocks - rawcodewords % numblocks
		shortblocklen: int = rawcodewords // numblocks
		
		# Split data into blocks and append ECC to each block
		blocks: List[bytes] = []
		rsdiv: bytes = QrCode._reed_solomon_compute_divisor(blockecclen)
		k: int = 0
		for i in range(numblocks):
			dat: bytearray = data[k : k + shortblocklen - blockecclen + (0 if i < numshortblocks else 1)]
			k += len(dat)
			ecc: bytes = QrCode._reed_solomon_compute_remainder(dat, rsdiv)
			if i < numshortblocks:
				dat.append(0)
			blocks.append(dat + ecc)
		assert k == len(data)
		
		# Interleave (not concatenate) the bytes from every block into a single sequence
		result = bytearray()
		for i in range(len(blocks[0])):
			for (j, blk) in enumerate(blocks):
				# Skip the padding byte in short blocks
				if (i != shortblocklen - blockecclen) or (j >= numshortblocks):
					result.append(blk[i])
		assert len(result) == rawcodewords
		return result
	
	
	def _draw_codewords(self, data: bytes) -> None:
		"""Draws the given sequence of 8-bit codewords (data and error correction) onto the entire
		data area of this QR Code. Function modules need to be marked off before this is called."""
		assert len(data) == QrCode._get_num_raw_data_modules(self._version) // 8
		
		i: int = 0  # Bit index into the data
		# Do the funny zigzag scan
		for right in range(self._size - 1, 0, -2):  # Index of right column in each column pair
			if right <= 6:
				right -= 1
			for vert in range(self._size):  # Vertical counter
				for j in range(2):
					x: int = right - j  # Actual x coordinate
					upward: bool = (right + 1) & 2 == 0
					y: int = (self._size - 1 - vert) if upward else vert  # Actual y coordinate
					if (not self._isfunction[y][x]) and (i < len(data) * 8):
						self._modules[y][x] = _get_bit(data[i >> 3], 7 - (i & 7))
						i += 1
					# If this QR Code has any remainder bits (0 to 7), they were assigned as
					# 0/false/light by the constructor and are left unchanged by this method
		assert i == len(data) * 8
	
	
	def _apply_mask(self, mask: int) -> None:
		"""XORs the codeword modules in this QR Code with the given mask pattern.
		The function modules must be marked and the codeword bits must be drawn
		before masking. Due to the arithmetic of XOR, calling _apply_mask() with
		the same mask value a second time will undo the mask. A final well-formed
		QR Code needs exactly one (not zero, two, etc.) mask applied."""
		if not (0 <= mask <= 7):
			raise ValueError("Mask value out of range")
		masker: Callable[[int,int],int] = QrCode._MASK_PATTERNS[mask]
		for y in range(self._size):
			for x in range(self._size):
				self._modules[y][x] ^= (masker(x, y) == 0) and (not self._isfunction[y][x])
	
	
	def _get_penalty_score(self) -> int:
		"""Calculates and returns the penalty score based on state of this QR Code's current modules.
		This is used by the automatic mask choice algorithm to find the mask pattern that yields the lowest score."""
		result: int = 0
		size: int = self._size
		modules: List[List[bool]] = self._modules
		
		# Adjacent modules in row having same color, and finder-like patterns
		for y in range(size):
			runcolor: bool = False
			runx: int = 0
			runhistory = collections.deque([0] * 7, 7)
			for x in range(size):
				if modules[y][x] == runcolor:
					runx += 1
					if runx == 5:
						result += QrCode._PENALTY_N1
					elif runx > 5:
						result += 1
				else:
					self._finder_penalty_add_history(runx, runhistory)
					if not runcolor:
						result += self._finder_penalty_count_patterns(runhistory) * QrCode._PENALTY_N3
					runcolor = modules[y][x]
					runx = 1
			result += self._finder_penalty_terminate_and_count(runcolor, runx, runhistory) * QrCode._PENALTY_N3
		# Adjacent modules in column having same color, and finder-like patterns
		for x in range(size):
			runcolor = False
			runy = 0
			runhistory = collections.deque([0] * 7, 7)
			for y in range(size):
				if modules[y][x] == runcolor:
					runy += 1
					if runy == 5:
						result += QrCode._PENALTY_N1
					elif runy > 5:
						result += 1
				else:
					self._finder_penalty_add_history(runy, runhistory)
					if not runcolor:
						result += self._finder_penalty_count_patterns(runhistory) * QrCode._PENALTY_N3
					runcolor = modules[y][x]
					runy = 1
			result += self._finder_penalty_terminate_and_count(runcolor, runy, runhistory) * QrCode._PENALTY_N3
		
		# 2*2 blocks of modules having same color
		for y in range(size - 1):
			for x in range(size - 1):
				if modules[y][x] == modules[y][x + 1] == modules[y + 1][x] == modules[y + 1][x + 1]:
					result += QrCode._PENALTY_N2
		
		# Balance of dark and light modules
		dark: int = sum((1 if cell else 0) for row in modules for cell in row)
		total: int = size**2  # Note that size is odd, so dark/total != 1/2
		# Compute the smallest integer k >= 0 such that (45-5k)% <= dark/total <= (55+5k)%
		k: int = (abs(dark * 20 - total * 10) + total - 1) // total - 1
		assert 0 <= k <= 9
		result += k * QrCode._PENALTY_N4
		assert 0 <= result <= 2568888  # Non-tight upper bound based on default values of PENALTY_N1, ..., N4
		return result
	
	
	# ---- Private helper functions ----
	
	def _get_alignment_pattern_positions(self) -> List[int]:
		"""Returns an ascending list of positions of alignment patterns for this version number.
		Each position is in the range [0,177), and are used on both the x and y axes.
		This could be implemented as lookup table of 40 variable-length lists of integers."""
		ver: int = self._version
		if ver == 1:
			return []
		else:
			numalign: int = ver // 7 + 2
			step: int = 26 if (ver == 32) else \
				(ver * 4 + numalign * 2 + 1) // (numalign * 2 - 2) * 2
			result: List[int] = [(self._size - 7 - i * step) for i in range(numalign - 1)] + [6]
			return list(reversed(result))
	
	
	@staticmethod
	def _get_num_raw_data_modules(ver: int) -> int:
		"""Returns the number of data bits that can be stored in a QR Code of the given version number, after
		all function modules are excluded. This includes remainder bits, so it might not be a multiple of 8.
		The result is in the range [208, 29648]. This could be implemented as a 40-entry lookup table."""
		if not (QrCode.MIN_VERSION <= ver <= QrCode.MAX_VERSION):
			raise ValueError("Version number out of range")
		result: int = (16 * ver + 128) * ver + 64
		if ver >= 2:
			numalign: int = ver // 7 + 2
			result -= (25 * numalign - 10) * numalign - 55
			if ver >= 7:
				result -= 36
		assert 208 <= result <= 29648
		return result
	
	
	@staticmethod
	def _get_num_data_codewords(ver: int, ecl: QrCode.Ecc) -> int:
		"""Returns the number of 8-bit data (i.e. not error correction) codewords contained in any
		QR Code of the given version number and error correction level, with remainder bits discarded.
		This stateless pure function could be implemented as a (40*4)-cell lookup table."""
		return QrCode._get_num_raw_data_modules(ver) // 8 \
			- QrCode._ECC_CODEWORDS_PER_BLOCK    [ecl.ordinal][ver] \
			* QrCode._NUM_ERROR_CORRECTION_BLOCKS[ecl.ordinal][ver]
	
	
	@staticmethod
	def _reed_solomon_compute_divisor(degree: int) -> bytes:
		"""Returns a Reed-Solomon ECC generator polynomial for the given degree. This could be
		implemented as a lookup table over all possible parameter values, instead of as an algorithm."""
		if not (1 <= degree <= 255):
			raise ValueError("Degree out of range")
		# Polynomial coefficients are stored from highest to lowest power, excluding the leading term which is always 1.
		# For example the polynomial x^3 + 255x^2 + 8x + 93 is stored as the uint8 array [255, 8, 93].
		result = bytearray([0] * (degree - 1) + [1])  # Start off with the monomial x^0
		
		# Compute the product polynomial (x - r^0) * (x - r^1) * (x - r^2) * ... * (x - r^{degree-1}),
		# and drop the highest monomial term which is always 1x^degree.
		# Note that r = 0x02, which is a generator element of this field GF(2^8/0x11D).
		root: int = 1
		for _ in range(degree):  # Unused variable i
			# Multiply the current product by (x - r^i)
			for j in range(degree):
				result[j] = QrCode._reed_solomon_multiply(result[j], root)
				if j + 1 < degree:
					result[j] ^= result[j + 1]
			root = QrCode._reed_solomon_multiply(root, 0x02)
		return result
	
	
	@staticmethod
	def _reed_solomon_compute_remainder(data: bytes, divisor: bytes) -> bytes:
		"""Returns the Reed-Solomon error correction codeword for the given data and divisor polynomials."""
		result = bytearray([0] * len(divisor))
		for b in data:  # Polynomial division
			factor: int = b ^ result.pop(0)
			result.append(0)
			for (i, coef) in enumerate(divisor):
				result[i] ^= QrCode._reed_solomon_multiply(coef, factor)
		return result
	
	
	@staticmethod
	def _reed_solomon_multiply(x: int, y: int) -> int:
		"""Returns the product of the two given field elements modulo GF(2^8/0x11D). The arguments and result
		are unsigned 8-bit integers. This could be implemented as a lookup table of 256*256 entries of uint8."""
		if (x >> 8 != 0) or (y >> 8 != 0):
			raise ValueError("Byte out of range")
		# Russian peasant multiplication
		z: int = 0
		for i in reversed(range(8)):
			z = (z << 1) ^ ((z >> 7) * 0x11D)
			z ^= ((y >> i) & 1) * x
		assert z >> 8 == 0
		return z
	
	
	def _finder_penalty_count_patterns(self, runhistory: collections.deque) -> int:
		"""Can only be called immediately after a light run is added, and
		returns either 0, 1, or 2. A helper function for _get_penalty_score()."""
		n: int = runhistory[1]
		assert n <= self._size * 3
		core: bool = n > 0 and (runhistory[2] == runhistory[4] == runhistory[5] == n) and runhistory[3] == n * 3
		return (1 if (core and runhistory[0] >= n * 4 and runhistory[6] >= n) else 0) \
		     + (1 if (core and runhistory[6] >= n * 4 and runhistory[0] >= n) else 0)
	
	
	def _finder_penalty_terminate_and_count(self, currentruncolor: bool, currentrunlength: int, runhistory: collections.deque) -> int:
		"""Must be called at the end of a line (row or column) of modules. A helper function for _get_penalty_score()."""
		if currentruncolor:  # Terminate dark run
			self._finder_penalty_add_history(currentrunlength, runhistory)
			currentrunlength = 0
		currentrunlength += self._size  # Add light border to final run
		self._finder_penalty_add_history(currentrunlength, runhistory)
		return self._finder_penalty_count_patterns(runhistory)
	
	
	def _finder_penalty_add_history(self, currentrunlength: int, runhistory: collections.deque) -> None:
		if runhistory[0] == 0:
			currentrunlength += self._size  # Add light border to initial run
		runhistory.appendleft(currentrunlength)
	
	
	# ---- Constants and tables ----
	
	MIN_VERSION: int =  1  # The minimum version number supported in the QR Code Model 2 standard
	MAX_VERSION: int = 40  # The maximum version number supported in the QR Code Model 2 standard
	
	# For use in _get_penalty_score(), when evaluating which mask is best.
	_PENALTY_N1: int =  3
	_PENALTY_N2: int =  3
	_PENALTY_N3: int = 40
	_PENALTY_N4: int = 10
	
	_ECC_CODEWORDS_PER_BLOCK: Sequence[Sequence[int]] = (
		# Version: (note that index 0 is for padding, and is set to an illegal value)
		# 0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40    Error correction level
		(-1,  7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),  # Low
		(-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28),  # Medium
		(-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),  # Quartile
		(-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30))  # High
	
	_NUM_ERROR_CORRECTION_BLOCKS: Sequence[Sequence[int]] = (
		# Version: (note that index 0 is for padding, and is set to an illegal value)
		# 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40    Error correction level
		(-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4,  4,  4,  4,  4,  6,  6,  6,  6,  7,  8,  8,  9,  9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25),  # Low
		(-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5,  5,  8,  9,  9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49),  # Medium
		(-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8,  8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68),  # Quartile
		(-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81))  # High
	
	_MASK_PATTERNS: Sequence[Callable[[int,int],int]] = (
		(lambda x, y:  (x + y) % 2                  ),
		(lambda x, y:  y % 2                        ),
		(lambda x, y:  x % 3                        ),
		(lambda x, y:  (x + y) % 3                  ),
		(lambda x, y:  (x // 3 + y // 2) % 2        ),
		(lambda x, y:  x * y % 2 + x * y % 3        ),
		(lambda x, y:  (x * y % 2 + x * y % 3) % 2  ),
		(lambda x, y:  ((x + y) % 2 + x * y % 3) % 2),
	)
	
	
	# ---- Public helper enumeration ----
	
	class Ecc:
		ordinal: int  # (Public) In the range 0 to 3 (unsigned 2-bit integer)
		formatbits: int  # (Package-private) In the range 0 to 3 (unsigned 2-bit integer)
		
		"""The error correction level in a QR Code symbol. Immutable."""
		# Private constructor
		def __init__(self, i: int, fb: int) -> None:
			self.ordinal = i
			self.formatbits = fb
		
		# Placeholders
		LOW     : QrCode.Ecc
		MEDIUM  : QrCode.Ecc
		QUARTILE: QrCode.Ecc
		HIGH    : QrCode.Ecc
	
	# Public constants. Create them outside the class.
	Ecc.LOW      = Ecc(0, 1)  # The QR Code can tolerate about  7% erroneous codewords
	Ecc.MEDIUM   = Ecc(1, 0)  # The QR Code can tolerate about 15% erroneous codewords
	Ecc.QUARTILE = Ecc(2, 3)  # The QR Code can tolerate about 25% erroneous codewords
	Ecc.HIGH     = Ecc(3, 2)  # The QR Code can tolerate about 30% erroneous codewords



# ---- Data segment class ----

class QrSegment:
	"""A segment of character/binary/control data in a QR Code symbol.
	Instances of this class are immutable.
	The mid-level way to create a segment is to take the payload data
	and call a static factory function such as QrSegment.make_numeric().
	The low-level way to create a segment is to custom-make the bit buffer
	and call the QrSegment() constructor with appropriate values.
	This segment class imposes no length restrictions, but QR Codes have restrictions.
	Even in the most favorable conditions, a QR Code can only hold 7089 characters of data.
	Any segment longer than this is meaningless for the purpose of generating QR Codes."""
	
	# ---- Static factory functions (mid level) ----
	
	@staticmethod
	def make_bytes(data: Union[bytes,Sequence[int]]) -> QrSegment:
		"""Returns a segment representing the given binary data encoded in byte mode.
		All input byte lists are acceptable. Any text string can be converted to
		UTF-8 bytes (s.encode("UTF-8")) and encoded as a byte mode segment."""
		bb = _BitBuffer()
		for b in data:
			bb.append_bits(b, 8)
		return QrSegment(QrSegment.Mode.BYTE, len(data), bb)
	
	
	@staticmethod
	def make_numeric(digits: str) -> QrSegment:
		"""Returns a segment representing the given string of decimal digits encoded in numeric mode."""
		if not QrSegment.is_numeric(digits):
			raise ValueError("String contains non-numeric characters")
		bb = _BitBuffer()
		i: int = 0
		while i < len(digits):  # Consume up to 3 digits per iteration
			n: int = min(len(digits) - i, 3)
			bb.append_bits(int(digits[i : i + n]), n * 3 + 1)
			i += n
		return QrSegment(QrSegment.Mode.NUMERIC, len(digits), bb)
	
	
	@staticmethod
	def make_alphanumeric(text: str) -> QrSegment:
		"""Returns a segment representing the given text string encoded in alphanumeric mode.
		The characters allowed are: 0 to 9, A to Z (uppercase only), space,
		dollar, percent, asterisk, plus, hyphen, period, slash, colon."""
		if not QrSegment.is_alphanumeric(text):
			raise ValueError("String contains unencodable characters in alphanumeric mode")
		bb = _BitBuffer()
		for i in range(0, len(text) - 1, 2):  # Process groups of 2
			temp: int = QrSegment._ALPHANUMERIC_ENCODING_TABLE[text[i]] * 45
			temp += QrSegment._ALPHANUMERIC_ENCODING_TABLE[text[i + 1]]
			bb.append_bits(temp, 11)
		if len(text) % 2 > 0:  # 1 character remaining
			bb.append_bits(QrSegment._ALPHANUMERIC_ENCODING_TABLE[text[-1]], 6)
		return QrSegment(QrSegment.Mode.ALPHANUMERIC, len(text), bb)
	
	
	@staticmethod
	def make_segments(text: str) -> List[QrSegment]:
		"""Returns a new mutable list of zero or more segments to represent the given Unicode text string.
		The result may use various segment modes and switch modes to optimize the length of the bit stream."""
		
		# Select the most efficient segment encoding automatically
		if text == "":
			return []
		elif QrSegment.is_numeric(text):
			return [QrSegment.make_numeric(text)]
		elif QrSegment.is_alphanumeric(text):
			return [QrSegment.make_alphanumeric(text)]
		else:
			return [QrSegment.make_bytes(text.encode("UTF-8"))]
	
	
	@staticmethod
	def make_eci(assignval: int) -> QrSegment:
		"""Returns a segment representing an Extended Channel Interpretation
		(ECI) designator with the given assignment value."""
		bb = _BitBuffer()
		if assignval < 0:
			raise ValueError("ECI assignment value out of range")
		elif assignval < (1 << 7):
			bb.append_bits(assignval, 8)
		elif assignval < (1 << 14):
			bb.append_bits(0b10, 2)
			bb.append_bits(assignval, 14)
		elif assignval < 1000000:
			bb.append_bits(0b110, 3)
			bb.append_bits(assignval, 21)
		else:
			raise ValueError("ECI assignment value out of range")
		return QrSegment(QrSegment.Mode.ECI, 0, bb)
	
	
	# Tests whether the given string can be encoded as a segment in numeric mode.
	# A string is encodable iff each character is in the range 0 to 9.
	@staticmethod
	def is_numeric(text: str) -> bool:
		return QrSegment._NUMERIC_REGEX.fullmatch(text) is not None
	
	
	# Tests whether the given string can be encoded as a segment in alphanumeric mode.
	# A string is encodable iff each character is in the following set: 0 to 9, A to Z
	# (uppercase only), space, dollar, percent, asterisk, plus, hyphen, period, slash, colon.
	@staticmethod
	def is_alphanumeric(text: str) -> bool:
		return QrSegment._ALPHANUMERIC_REGEX.fullmatch(text) is not None
	
	
	# ---- Private fields ----
	
	# The mode indicator of this segment. Accessed through get_mode().
	_mode: QrSegment.Mode
	
	# The length of this segment's unencoded data. Measured in characters for
	# numeric/alphanumeric/kanji mode, bytes for byte mode, and 0 for ECI mode.
	# Always zero or positive. Not the same as the data's bit length.
	# Accessed through get_num_chars().
	_numchars: int
	
	# The data bits of this segment. Accessed through get_data().
	_bitdata: List[int]
	
	
	# ---- Constructor (low level) ----
	
	def __init__(self, mode: QrSegment.Mode, numch: int, bitdata: Sequence[int]) -> None:
		"""Creates a new QR Code segment with the given attributes and data.
		The character count (numch) must agree with the mode and the bit buffer length,
		but the constraint isn't checked. The given bit buffer is cloned and stored."""
		if numch < 0:
			raise ValueError()
		self._mode = mode
		self._numchars = numch
		self._bitdata = list(bitdata)  # Make defensive copy
	
	
	# ---- Accessor methods ----
	
	def get_mode(self) -> QrSegment.Mode:
		"""Returns the mode field of this segment."""
		return self._mode
	
	def get_num_chars(self) -> int:
		"""Returns the character count field of this segment."""
		return self._numchars
	
	def get_data(self) -> List[int]:
		"""Returns a new copy of the data bits of this segment."""
		return list(self._bitdata)  # Make defensive copy
	
	
	# Package-private function
	@staticmethod
	def get_total_bits(segs: Sequence[QrSegment], version: int) -> Optional[int]:
		"""Calculates the number of bits needed to encode the given segments at
		the given version. Returns a non-negative number if successful. Otherwise
		returns None if a segment has too many characters to fit its length field."""
		result = 0
		for seg in segs:
			ccbits: int = seg.get_mode().num_char_count_bits(version)
			if seg.get_num_chars() >= (1 << ccbits):
				return None  # The segment's length doesn't fit the field's bit width
			result += 4 + ccbits + len(seg._bitdata)
		return result
	
	
	# ---- Constants ----
	
	# Describes precisely all strings that are encodable in numeric mode.
	_NUMERIC_REGEX: re.Pattern = re.compile(r"[0-9]*")
	
	# Describes precisely all strings that are encodable in alphanumeric mode.
	_ALPHANUMERIC_REGEX: re.Pattern = re.compile(r"[A-Z0-9 $%*+./:-]*")
	
	# Dictionary of "0"->0, "A"->10, "$"->37, etc.
	_ALPHANUMERIC_ENCODING_TABLE: Dict[str,int] = {ch: i for (i, ch) in enumerate("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:")}
	
	
	# ---- Public helper enumeration ----
	
	class Mode:
		"""Describes how a segment's data bits are interpreted. Immutable."""
		
		_modebits: int  # The mode indicator bits, which is a uint4 value (range 0 to 15)
		_charcounts: Tuple[int,int,int]  # Number of character count bits for three different version ranges
		
		# Private constructor
		def __init__(self, modebits: int, charcounts: Tuple[int,int,int]):
			self._modebits = modebits
			self._charcounts = charcounts
		
		# Package-private method
		def get_mode_bits(self) -> int:
			"""Returns an unsigned 4-bit integer value (range 0 to 15) representing the mode indicator bits for this mode object."""
			return self._modebits
		
		# Package-private method
		def num_char_count_bits(self, ver: int) -> int:
			"""Returns the bit width of the character count field for a segment in this mode
			in a QR Code at the given version number. The result is in the range [0, 16]."""
			return self._charcounts[(ver + 7) // 17]
		
		# Placeholders
		NUMERIC     : QrSegment.Mode
		ALPHANUMERIC: QrSegment.Mode
		BYTE        : QrSegment.Mode
		KANJI       : QrSegment.Mode
		ECI         : QrSegment.Mode
	
	# Public constants. Create them outside the class.
	Mode.NUMERIC      = Mode(0x1, (10, 12, 14))
	Mode.ALPHANUMERIC = Mode(0x2, ( 9, 11, 13))
	Mode.BYTE         = Mode(0x4, ( 8, 16, 16))
	Mode.KANJI        = Mode(0x8, ( 8, 10, 12))
	Mode.ECI          = Mode(0x7, ( 0,  0,  0))



# ---- Private helper class ----

class _BitBuffer(list):
	"""An appendable sequence of bits (0s and 1s). Mainly used by QrSegment."""
	
	def append_bits(self, val: int, n: int) -> None:
		"""Appends the given number of low-order bits of the given
		value to this buffer. Requires n >= 0 and 0 <= val < 2^n."""
		if (n < 0) or (val >> n != 0):
			raise ValueError("Value out of range")
		self.extend(((val >> i) & 1) for i in reversed(range(n)))


def _get_bit(x: int, i: int) -> bool:
	"""Returns true iff the i'th bit of x is set to 1."""
	return (x >> i) & 1 != 0



class DataTooLongError(ValueError):
	"""Raised when the supplied data does not fit any QR Code version. Ways to handle this exception include:
	- Decrease the error correction level if it was greater than Ecc.LOW.
	- If the encode_segments() function was called with a maxversion argument, then increase
	  it if it was less than QrCode.MAX_VERSION. (This advice does not apply to the other
	  factory functions because they search all versions up to QrCode.MAX_VERSION.)
	- Split the text data into better or optimal segments in order to reduce the number of bits required.
	- Change the text or binary data to be shorter.
	- Change the text to fit the character set of a particular segment mode (e.g. alphanumeric).
	- Propagate the error upward to the caller/user."""
	pass



if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (Problem, OSError) as exc:
        issue = file_error(exc) if isinstance(exc, OSError) else exc
        if isinstance(issue, PathProblem):
            sys.exit("xray-admin: file access\n" + "\n".join(clean(line) for line in issue.lines))
        sys.exit("xray-admin: " + clean(issue))
    except (locale.Error, cu.error):
        sys.exit("xray-admin: check the terminal settings and locale.")
    except Exception:
        sys.exit("xray-admin: unexpected error. Check the config layout and service status before retrying.")
