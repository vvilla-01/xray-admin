"""Offline regression tests for Xray Admin. No running Xray or root needed."""
import copy
import hashlib
import importlib.util
import io
import json
import shlex
import stat
import tarfile
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("xray_admin", ROOT / "xray-admin.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


class DeviceTests(unittest.TestCase):
    def setUp(self):
        self.cfg = app.demo_config()

    def test_demo_port_and_live_detection_are_independent(self):
        c = self.cfg
        self.assertEqual(app.gateway_port(c), 443)
        with mock.patch.object(app, "public_value", return_value=app.b64(b"p" * 32)):
            profile = app.client_profile(c, "gateway.example.org", app.gateway_port(c))
        user = app.inspect_config(c)[1][0]
        self.assertIn("@gateway.example.org:443?", app.share_uri(c, user, profile))
        c["inbounds"][0]["port"] = 9443
        self.assertEqual(app.gateway_port(c), 9443)
        c["inbounds"].pop(0)
        self.assertEqual(app.gateway_port(c), 8443)

    def test_reversible_device_changes(self):
        for dedicated in (True, False):
            with self.subTest(dedicated=dedicated):
                c = copy.deepcopy(self.cfg)
                u = app.provision(c, "test-phone", dedicated)
                if dedicated:
                    rule = c["routing"]["rules"][-2]
                    self.assertEqual(rule["user"], ["test-phone"])
                    self.assertEqual(rule["outboundTag"], app.route_label(c, u))
                else:
                    self.assertEqual(app.route_label(c, u), "shared")
                with self.assertRaises(app.Problem):
                    app.provision(c, "TEST-phone")
                app.revoke(c, -1)
                self.assertEqual(c, self.cfg)

    def test_referenced_outbound_retained(self):
        u = app.provision(self.cfg, "test-phone")
        tag = app.route_label(self.cfg, u)
        self.cfg["routing"]["rules"].append({"domain": ["example.org"], "outboundTag": tag})
        app.revoke(self.cfg, -1)
        self.assertTrue(any(o.get("tag") == tag for o in self.cfg["outbounds"]))

    def test_masked_details(self):
        u = app.provision(self.cfg, "demo-phone")
        record = json.dumps(app.device_server(self.cfg, u))
        self.assertIn("demo-phone", record)
        self.assertNotIn(u["id"], record)
        for ob in self.cfg["outbounds"]:
            if "pass" in ob.get("settings", {}):
                self.assertNotIn(ob["settings"]["pass"], record)

    def test_duplicate_keys_fail(self):
        with self.assertRaises(app.Problem):
            app.strict_json('{"id":1,"id":2}')

    def test_rename_preserves_credentials_routes_and_order(self):
        c = self.cfg
        u = app.inspect_config(c)[1][0]
        old, new = u["email"], "work-laptop"
        tag = app.route_label(c,u)
        before = copy.deepcopy(u)
        outbounds = copy.deepcopy(c["outbounds"])
        rules = c["routing"]["rules"]
        rules.extend([{"user":old+",other","outboundTag":"direct"},
                      {"user":["other",old],"outboundTag":"direct"},
                      {"user":[old+"2"],"outboundTag":"direct"}])
        self.assertEqual(app.rename_device(c,0,new),3)
        self.assertEqual(u,dict(before,email=new))
        self.assertEqual(c["outbounds"],outbounds)
        self.assertEqual(app.route_label(c,u),tag)
        self.assertEqual(rules[-3]["user"],new+",other")
        self.assertEqual(rules[-2]["user"],["other",new])
        self.assertEqual(rules[-1]["user"],[old+"2"])
        self.assertFalse(app.named_rules(c,old))

    def test_shared_rename_and_revocation(self):
        c = self.cfg
        app.provision(c,"shared-1",False)
        before = copy.deepcopy(c["routing"])
        self.assertEqual(app.rename_device(c,-1,"shared-2"),0)
        self.assertEqual(c["routing"],before)
        app.rename_device(c,0,"renamed")
        app.revoke(c,0)
        self.assertFalse(app.named_rules(c,"renamed"))

    def test_rename_fails_closed(self):
        c = self.cfg
        for label in ("PHONE","", "laptop","space here", "a"*64):
            before = copy.deepcopy(c)
            with self.assertRaises(app.Problem):
                app.rename_device(c,0,label)
            self.assertEqual(c,before)
        c["routing"]["rules"].append({"user":["regexp:.*"],"outboundTag":"direct"})
        before = copy.deepcopy(c)
        with self.assertRaises(app.Problem):
            app.rename_device(c,0,"valid")
        self.assertEqual(c,before)
        c["routing"]["rules"].pop()
        c["inbounds"].append({"tag":"another","settings":{"clients":[{"email":"laptop"}]}})
        with self.assertRaises(app.Problem):
            app.rename_device(c,0,"valid")

    def gateway(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = Path(d.name)
        app.write_private(path / "config.json",app.packed(self.cfg))
        g = app.Gateway(path/"config.json",path/"state",demo=True)
        self.addCleanup(g.lock.close)
        return g

    def test_enter_without_profile_does_not_launch_wizard(self):
        g = self.gateway()
        screen = object.__new__(app.Screen)
        screen.g = g
        screen.raw,screen.c = g.load()
        screen.configure = mock.Mock()
        screen.page = mock.Mock(side_effect=app.Cancel)
        with self.assertRaises(app.Cancel):
            screen.show_qr(app.inspect_config(screen.c)[1][0])
        screen.configure.assert_not_called()
        self.assertIn("No gateway address",g.profile_issue)
        self.assertEqual(screen.page.call_args[0][0],"Device import")
        self.assertFalse(g.clientfile.exists())

    def test_reopen_legacy_profile_after_reordering_and_rename(self):
        g = self.gateway()
        ib, users, reality = app.inspect_config(self.cfg)
        with mock.patch.object(app,"public_value",return_value=app.b64(b"p"*32)):
            p = app.client_profile(self.cfg,"gateway.example.org",8443)
            legacy = hashlib.sha256(app.packed([reality,ib["settings"]["decryption"]])).hexdigest()
            g.save_profile(dict(p,binding=legacy))
            before = g.clientfile.read_bytes()
            self.assertEqual(g.saved_profile(self.cfg),p)
            original = app.share_uri(self.cfg,users[0],p)
            ib["streamSettings"]["realitySettings"] = dict(reversed(list(reality.items())))
            app.rename_device(self.cfg,0,"new-label")
            saved = g.saved_profile(self.cfg)
            self.assertEqual(saved,p)
            self.assertEqual(app.share_uri(self.cfg,users[0],saved),
                             original.rsplit("#",1)[0]+"#new-label")
            self.assertEqual(g.clientfile.read_bytes(),before)
        with mock.patch.object(app,"public_value",return_value=app.b64(b"x"*32)):
            self.assertIsNone(g.saved_profile(self.cfg))
            self.assertIn("mismatch",g.profile_issue)

    def test_stale_or_corrupt_profile_does_not_hide_cause(self):
        g = self.gateway()
        with mock.patch.object(app,"public_value",return_value=app.b64(b"p"*32)):
            g.save_profile(app.client_profile(self.cfg,"gateway.example.org",8443))
            app.inspect_config(self.cfg)[2]["shortIds"] = ["00"]
            self.assertIsNone(g.saved_profile(self.cfg))
            self.assertIn("Short ID",g.profile_issue)
        g.clientfile.write_bytes(b"{")
        self.assertIsNone(g.saved_profile(self.cfg))
        self.assertIn("JSON",g.profile_issue)

    def test_large_profile_preserves_client_values(self):
        ib, users, real = app.inspect_config(self.cfg)
        real["mldsa65Seed"] = app.b64(secrets.token_bytes(32))
        ib["settings"]["decryption"] = "mlkem768x25519plus.native.600s." + app.b64(secrets.token_bytes(64))
        # Mock local crypto so this fixture works on machines without ML-DSA.
        keys = {kind: app.b64(secrets.token_bytes(sizes[2]))
                for kind, sizes in app.KEY_FORMATS.items()}
        with mock.patch.object(app, "public_value", side_effect=lambda kind, _: keys[kind]):
            profile = app.client_profile(self.cfg, "gateway.example.org", 8443)
            link = app.share_uri(self.cfg, users[0], profile)
            self.assertEqual(app.import_template(self.cfg, link), profile)
        self.assertGreater(len(link), 2953)
        self.assertIsNone(app.matrix(app.qr_payload(link)))
        self.assertIn(keys["ML-DSA-65"], link)
        self.assertIn(keys["ML-KEM-768"], link)
        self.assertNotIn(real["privateKey"], link)
        self.assertNotIn(real["mldsa65Seed"], link)
        self.assertNotIn(ib["settings"]["decryption"].split(".")[-1], link)
        self.assertNotIn(users[0]["id"], json.dumps(profile))

    def test_failed_restart_restores_previous_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            file = Path(td) / "config.json"
            original = app.packed(self.cfg)
            app.write_private(file, original)
            gw = app.Gateway(file, Path(td) / "state", demo=True)
            self.addCleanup(gw.lock.close)
            app.provision(self.cfg, "another")
            gw.restart = mock.Mock(side_effect=[False, True])
            with self.assertRaisesRegex(app.Problem, "restored"):
                gw.commit(original, app.packed(self.cfg))
            self.assertEqual(file.read_bytes(), original)
            self.assertEqual(gw.restart.call_count, 2)
            self.assertEqual(gw.backup_list()[0].read_bytes(), original)
            with self.assertRaisesRegex(app.Problem, "outside"):
                gw.commit(original + b" ", app.packed(self.cfg))

    def test_transfer_rejects_unexpected_requests(self):
        # Exercise the request parser directly. No socket is opened.
        transfer = object.__new__(app.LocalTransfer)
        transfer.addr = "127.0.0.1:18761"
        transfer.path = "/demo"
        req = b"GET /demo HTTP/1.1\r\nHost: 127.0.0.1:18761\r\n\r\n"
        self.assertTrue(transfer.valid(req))
        self.assertFalse(transfer.valid(req.replace(b"demo", b"wrong")))
        self.assertFalse(transfer.valid(req.replace(b"GET", b"HEAD")))
        self.assertFalse(transfer.valid(req.replace(b"127.0.0.1", b"example.org")))
        self.assertFalse(transfer.valid(req[:-2] + b"Origin: https://example.org\r\n\r\n"))

    def test_release_checks(self):
        digest = hashlib.sha256(b"test archive").hexdigest()
        info = {"digest": digest, "url": "https://github.com/example", "size": 12}
        with mock.patch.object(app, "github_bytes", return_value=("SHA2-256= " + digest).encode()):
            self.assertEqual(app.archive_hash(info), digest)
            with self.assertRaises(app.Problem):
                app.archive_hash(dict(info, digest="0" * 64))
        with mock.patch.object(app, "github_bytes", return_value=b"bad archive!"):
            with self.assertRaisesRegex(app.Problem, "mismatch"):
                app.verified_binary(info, digest)
        for address in ("http://github.com", "https://github.com.example.org", "file:///tmp/"):
            with self.assertRaises(app.Problem):
                app.trusted_url(address)


class FingerprintTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        self.cfg = app.demo_config()
        ib, self.users, real = app.inspect_config(self.cfg)
        real["serverNames"].append("alternate.example.org")
        real["shortIds"].append("fedcba98")
        real["mldsa65Seed"] = app.b64(secrets.token_bytes(32))
        ib["settings"]["decryption"] = "mlkem768x25519plus.native.600s." + app.b64(secrets.token_bytes(64))
        values = {k: app.b64(secrets.token_bytes(sizes[2])) for k, sizes in app.KEY_FORMATS.items()}
        keys = mock.patch.object(app, "public_value", side_effect=lambda k, _: values[k])
        keys.start()
        self.addCleanup(keys.stop)
        self.profile = app.client_profile(self.cfg, "gw.example.org", 8443, {
            "sni": real["serverNames"][1], "sid": real["shortIds"][1], "spx": "/test?q=1",
            "encryption": "mlkem768x25519plus.native.0rtt." + values["ML-KEM-768"]})
        app.write_private(root / "config.json", app.packed(self.cfg))
        self.g = app.Gateway(root / "config.json", root / "state", demo=True)
        self.addCleanup(self.g.lock.close)
        self.g.restart = mock.Mock(side_effect=AssertionError("unexpected service restart"))
        self.g.save_profile(self.profile)
        s = self.screen = object.__new__(app.Screen)
        s.g, s.index, s.w = self.g, 0, mock.Mock()
        s.refresh()
        s.frame = mock.Mock(return_value=(17, 62, 1, 60))
        s.resize_needed = mock.Mock(return_value=False)
        s.put, s.prompt, s.busy, s.confirm = mock.Mock(), mock.Mock(), mock.Mock(), mock.Mock()
        s.key, s.page = mock.Mock(return_value="F"), mock.Mock(return_value="f")

    def test_fingerprint_only_preserves_all_other_settings_and_devices(self):
        s = self.screen
        before = self.g.clientfile.read_bytes()
        with mock.patch.object(app, "check_profile") as check, mock.patch.object(app, "github_bytes") as net:
            s.configure()
            check.assert_called_once_with(self.g, s.profile)
            net.assert_not_called()
        s.prompt.assert_not_called()
        s.confirm.assert_called_once()
        self.assertEqual(self.g.clientfile.read_bytes(), before.replace(b'"chrome"', b'"firefox"'))
        self.assertEqual(self.g.file.read_bytes(), s.raw)
        self.assertEqual(self.g.saved_profile(self.cfg), s.profile)
        self.assertEqual(self.g.clientfile.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.g.backup_list(), [])
        for u in self.users:
            old = app.share_uri(self.cfg, u, self.profile)
            new = app.share_uri(self.cfg, u, s.profile)
            self.assertEqual(new, old.replace("&fp=chrome&", "&fp=firefox&"))
            self.assertEqual(app.import_template(self.cfg, new), s.profile)
            settings = app.device_client(self.cfg, u, s.profile)["outbounds"][0]
            self.assertEqual(settings["streamSettings"]["realitySettings"]["fingerprint"], "firefox")

    def test_legacy_binding_is_preserved(self):
        ib, _, r = app.inspect_config(self.cfg)
        legacy = hashlib.sha256(app.packed([r, ib["settings"]["decryption"]])).hexdigest()
        self.g.save_profile(dict(self.profile, binding=legacy))
        self.screen.refresh()
        self.screen.configure()
        self.assertEqual(app.strict_json(self.g.clientfile.read_bytes())["binding"], legacy)
        self.assertEqual(self.g.saved_profile(self.cfg)["params"]["fp"], "firefox")

    def test_automatic_picker_default_and_saved_value(self):
        s = self.screen
        self.g.clientfile.unlink()
        s.refresh()
        s.page.return_value = "a"
        for key, expected in (("\r", "chrome"), ("f", "firefox"), ("\r", "firefox")):
            s.prompt.side_effect = ["gw.example.org", "8443"]
            s.key.return_value = key
            s.configure()
            self.assertEqual(self.g.saved_profile(self.cfg)["params"]["fp"], expected)
            self.assertTrue(s.profile["params"]["pqv"])
            self.assertIn("Fingerprint   " + expected, s.confirm.call_args.args[1])

    def test_picker_navigation_shortcuts_and_custom_value(self):
        s = self.screen
        s.key.side_effect = [app.cu.KEY_RESIZE, app.cu.KEY_DOWN, "\r"]
        self.assertEqual(s.pick_fingerprint(), "firefox")
        s.key.side_effect = None
        for shortcut, _, fp in app.FINGERPRINTS:
            if fp:
                s.key.return_value = shortcut.upper()
                self.assertEqual(s.pick_fingerprint(), fp)
        s.key.return_value = "x"
        s.prompt.return_value = "hellofirefox_auto"
        s.configure()
        self.assertEqual(self.g.saved_profile(self.cfg)["params"]["fp"], "hellofirefox_auto")
        for value in ("Unsafe", "hellogolang", "bad name", "a"*41):
            s.prompt.return_value = value
            with self.assertRaises(app.Problem):
                s.configure()
        self.assertEqual(self.g.saved_profile(self.cfg), s.profile)

    def test_noop_cancel_and_validation_failure_leave_profile_untouched(self):
        s = self.screen
        before = self.g.clientfile.read_bytes()
        s.key.return_value = "\r"
        s.configure()
        s.confirm.assert_not_called()
        s.key.return_value = app.ESC
        with self.assertRaises(app.Cancel):
            s.configure()
        s.key.return_value = "f"
        s.confirm.side_effect = app.Cancel
        with self.assertRaises(app.Cancel):
            s.configure()
        s.confirm.side_effect = None
        with mock.patch.object(app, "check_profile", side_effect=app.Problem("rejected")):
            with self.assertRaisesRegex(app.Problem, "rejected"):
                s.configure()
        self.assertEqual(self.g.clientfile.read_bytes(), before)
        self.assertEqual(s.profile, self.profile)

    def test_stale_profile_and_external_config_edits_are_preserved(self):
        s = self.screen
        other = dict(self.profile, port=9999)
        self.g.save_profile(other)
        with self.assertRaisesRegex(app.Problem, "settings changed"):
            s.configure()
        self.assertEqual(self.g.saved_profile(self.cfg), other)
        self.g.save_profile(self.profile)
        def concurrent_change(*_):
            self.g.save_profile(other)
        with mock.patch.object(app, "check_profile", side_effect=concurrent_change):
            with self.assertRaisesRegex(app.Problem, "settings changed"):
                s.configure()
        self.assertEqual(self.g.saved_profile(self.cfg), other)
        self.g.save_profile(self.profile)
        self.g.file.write_bytes(s.raw + b"\n")
        with self.assertRaisesRegex(app.Problem, "outside"):
            s.configure()
        self.assertEqual(self.g.saved_profile(self.cfg), self.profile)


class SecurityAndViewerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.file = self.base / "config.json"
        self.c = app.demo_config()
        self.c["custom"] = {"token-name-only": "hidden extension data"}
        ib, users, reality = app.inspect_config(self.c)
        reality["mldsa65Seed"] = app.b64(secrets.token_bytes(32))
        self.raw = app.packed(self.c)
        app.write_private(self.file, self.raw)
        self.g = app.Gateway(self.file, self.base / "state", True)
        self.addCleanup(self.g.lock.close)
        self.g.restart = mock.Mock(side_effect=AssertionError("unexpected restart"))
        self.screen = object.__new__(app.Screen)
        self.screen.g, self.screen.raw, self.screen.c = self.g, self.raw, self.c
        self.screen.w = mock.Mock()
        self.screen.w.getmaxyx.return_value = (24, 80)
        self.screen.put = mock.Mock()
        self.screen.key = mock.Mock()
        self.screen.confirm = mock.Mock()
        self.screen.prompt = mock.Mock()

    def test_allowlisted_view_hides_credentials_and_unknown_keys(self):
        ib, users, real = app.inspect_config(self.c)
        self.c["outbounds"][0].setdefault("settings", {})["headers"] = {"Authorization": "exampleheader"}
        confidential = [real["privateKey"], real["mldsa65Seed"], ib["settings"]["decryption"],
                        *real["shortIds"], *real["serverNames"], "exampleheader",
                        "token-name-only", "hidden extension data"] + [u["id"] for u in users]
        for out in self.c["outbounds"]:
            for field in ("user", "pass", "address"):
                if field in out["settings"]:
                    confidential.append(out["settings"][field])
        data = app.packed(self.c)
        masked = "\n".join(app.config_lines(data))
        for item in confidential:
            self.assertNotIn(item, masked)
        self.assertIn('"privateKey": "[hidden]"', masked)
        self.assertIn('"port": 443', masked)
        self.assertIn('"protocol": "vless"', masked)
        self.assertIn('"outboundTag"', masked)
        self.assertEqual("\n".join(app.config_lines(data, reveal=True)), data.decode().rstrip("\n"))
        self.assertEqual(app.packed(self.c), data)

    def test_viewer_search_scroll_and_reload_are_read_only(self):
        s = self.screen
        s.key.side_effect = ["/", "n", app.cu.KEY_NPAGE, app.cu.KEY_RIGHT, app.cu.KEY_HOME,
                             app.cu.KEY_END, app.cu.KEY_PPAGE, "f", app.ESC]
        s.prompt.return_value = "outboundTag"
        with mock.patch.object(app, "cmd") as cmd, mock.patch.object(app, "github_bytes") as net:
            s.config_view()
            cmd.assert_not_called()
            net.assert_not_called()
        s.confirm.assert_not_called()
        visible = [c.args[2] for c in s.put.call_args_list]
        self.assertTrue(any("Match on line" in v for v in visible))
        self.assertFalse(any("hidden extension data" in v for v in visible))
        self.assertEqual(self.file.read_bytes(), self.raw)
        self.assertFalse(list(self.g.exports.iterdir()))
        self.assertFalse(self.g.backup_list())

    def test_reveal_requires_confirmation_and_same_file(self):
        s = self.screen
        s.key.side_effect = ["r", app.ESC]
        s.confirm.side_effect = app.Cancel
        s.config_view()
        self.assertTrue(s.confirm.call_args.args[2])
        self.assertFalse(any("PRIVATE" in c.args[2] for c in s.put.call_args_list))
        s.key.side_effect = ["r"]
        s.confirm.side_effect = lambda *_: self.file.write_bytes(self.raw + b" ")
        with self.assertRaisesRegex(app.Problem, "outside"):
            s.config_view()
        self.assertFalse(any("PRIVATE" in c.args[2] for c in s.put.call_args_list))

    def test_private_view_clears_and_expires_without_reset(self):
        s = self.screen
        s.key.side_effect = ["r", app.ESC, app.ESC]
        s.config_view()
        self.assertTrue(any("PRIVATE" in c.args[2] for c in s.put.call_args_list))
        self.assertIn("masked", [c.args[2] for c in s.put.call_args_list if c.args[0] == 0][-1])
        s.key.reset_mock()
        s.key.side_effect = [app.cu.KEY_DOWN]
        with mock.patch.object(app.time, "monotonic", side_effect=[0, 1, 61]):
            self.assertIsNone(s.config_pager(["test"], seconds=60))
        s.key.assert_called_once_with(250)

    def test_json_and_terminal_safety(self):
        for raw in (b'{"n":NaN}', b'{"n":1e999}', b'{"a":1,"a":2}', b'"\xff"'):
            with self.assertRaises(app.Problem):
                app.strict_json(raw)
        self.assertNotIn("\x1b", app.clean("one\x1b\ntwo"))
        with self.assertRaises(app.Problem):
            app.config_lines(b"["*51 + b"0" + b"]"*51)

    def test_first_unsafe_parent_is_named_with_minimal_fix(self):
        target = Path("/usr/local/etc/xray/config.json")
        def info(path):
            mode = 0o775 if path == target.parent else 0o755
            return mock.Mock(st_mode=stat.S_IFDIR | mode, st_uid=0, st_gid=0)
        with mock.patch.object(Path, "lstat", info), self.assertRaises(app.PathProblem) as failure:
            app.trusted_parents(target)
        lines = failure.exception.lines
        self.assertIn("Path  /usr/local/etc/xray", lines)
        self.assertIn("Mode  0775 (drwxrwxr-x)   UID 0   GID 0", lines)
        self.assertIn("chmod g-w -- /usr/local/etc/xray", lines)
        self.assertNotIn("config.json", str(failure.exception))

    def test_file_access_dialog_reports_path_and_leaves_mode_intact(self):
        self.file.chmod(0o662)
        s = self.screen
        s.draw = mock.Mock(return_value=([], 0, 8))
        s.busy, s.page = mock.Mock(), mock.Mock()
        s.last_status = app.time.monotonic()
        s.resize_needed = mock.Mock(return_value=False)
        s.key.side_effect = ["f", "q"]
        s.run()
        title, rows, _ = s.page.call_args.args
        self.assertEqual(title, "File access")
        self.assertEqual(rows[0][0], "Path  " + str(self.file))
        self.assertIn("chmod go-w -- " + shlex.quote(str(self.file)), rows)
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o662)
        self.assertEqual(self.file.read_bytes(), self.raw)
        self.g.restart.assert_not_called()

    def test_specific_private_state_and_executable_fixes(self):
        for kind, mode, opts, change in [
                (stat.S_IFREG, 0o640, dict(private=True), "0600"),
                (stat.S_IFDIR, 0o755, dict(private=True, directory=True), "0700"),
                (stat.S_IFREG, 0o644, dict(executable=True), "u+x"),
                (stat.S_IFREG, 0o646, {}, "o-w")]:
            st = mock.Mock(st_uid=0, st_gid=0, st_nlink=1, st_mode=kind | mode)
            path = "/test/one file's $(echo test)"
            with mock.patch.object(app.os, "geteuid", return_value=0), self.assertRaises(app.PathProblem) as failure:
                app.check_permissions(path, st, **opts)
            cmd = next(x for x in failure.exception.lines if x.startswith("chmod "))
            self.assertEqual(shlex.split(cmd), ["chmod", change, "--", path])
        st.st_uid, st.st_mode = 41, stat.S_IFREG | 0o640
        with self.assertRaises(app.PathProblem) as failure:
            app.check_permissions("/test/tool", st)
        self.assertIn("chown --no-dereference root -- /test/tool", failure.exception.lines)
        self.assertNotIn("chmod", str(failure.exception))

    def test_no_automatic_repair_or_unsafe_path_interpolation(self):
        error = app.file_error(PermissionError(13, "secret stderr", "/test/path with space"))
        self.assertNotIn("secret stderr", str(error))
        self.assertIn("namei -l -- '/test/path with space'", error.lines)
        odd = app.file_error(PermissionError(13, "", "/test/\x1b[2J\ninvalid"))
        self.assertNotIn("\x1b", str(odd))
        self.assertNotIn("namei", str(odd))
        link = self.base / "link"
        link.symlink_to(self.file)
        with self.assertRaises(app.PathProblem) as failure:
            app.read_bytes(link)
        self.assertIn(str(link), str(failure.exception))
        self.assertNotIn("chmod", str(failure.exception))
        self.assertNotIn("chown", str(failure.exception))

    def test_file_modes_links_and_size_limits(self):
        p = self.base / "sensitive"
        original = app.os.umask(0)
        try:
            app.write_private(p, b"one")
        finally:
            app.os.umask(original)
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            app.write_private(p, b"two")
        with self.assertRaises(app.Problem):
            app.read_bytes(p, limit=2)
        link = self.base / "link"
        link.symlink_to(p)
        with self.assertRaises(app.Problem):
            app.read_bytes(link)
        app.os.link(p, self.base / "another")
        with self.assertRaises(app.Problem):
            app.read_bytes(p)
        self.file.chmod(0o640)
        self.assertEqual(app.read_bytes(self.file), self.raw)
        with self.assertRaises(app.Problem):
            app.read_bytes(self.file, private=True)
        self.file.chmod(0o660)
        with self.assertRaises(app.Problem):
            self.g.load()

    def test_lock_and_private_files(self):
        with self.assertRaisesRegex(app.Problem, "Another"):
            app.Gateway(self.file, self.g.root, True)
        newlock = self.g.root / "other.lock"
        newlock.symlink_to(self.file)
        with self.assertRaises((OSError, app.Problem)):
            app.instance_lock(newlock)
        self.assertEqual(self.file.read_bytes(), self.raw)
        app.write_private(self.g.clientfile, b"{}")
        self.g.clientfile.chmod(0o644)
        with self.assertRaises(app.Problem):
            self.g.profile_snapshot()
        with self.assertRaises(app.Problem):
            self.g.export(".bin", b"unexpected")
        self.g.exports.chmod(0o755)
        with self.assertRaises(app.Problem):
            self.g.export(".txt", b"test")

    def test_external_profile_change_blocks_exports(self):
        self.g.save_profile({"test": "one"})
        captured = self.g.profile_snapshot()
        self.g.check_client(self.raw, captured)
        self.g.save_profile({"test": "two"})
        with self.assertRaisesRegex(app.Problem, "settings changed"):
            self.g.check_client(self.raw, captured)
        self.assertFalse(list(self.g.exports.iterdir()))

    def test_commit_detects_permissions_changed_during_validation(self):
        changed = copy.deepcopy(self.c)
        app.provision(changed, "new-one")
        self.g.validate = mock.Mock(side_effect=lambda _: self.file.chmod(0o640))
        with self.assertRaisesRegex(app.Problem, "metadata"):
            self.g.commit(self.raw, app.packed(changed))
        self.assertEqual(self.file.read_bytes(), self.raw)
        self.g.restart.assert_not_called()

    def test_process_environment_is_restricted(self):
        with mock.patch.object(app.subprocess, "run") as run:
            app.cmd(["/usr/bin/systemctl", "is-active", "xray.service"])
        opts = run.call_args.kwargs
        self.assertEqual(set(opts["env"]), {"PATH", "LC_ALL", "SYSTEMD_PAGER"})
        self.assertEqual(opts["cwd"], "/")
        self.assertFalse(opts.get("shell", False))

    def test_release_redirects_stay_on_the_expected_resource(self):
        handler = app.ReleaseRedirect()
        meta = app.urllib.request.Request(app.ADMIN_API)
        asset = app.urllib.request.Request(app.ADMIN_RELEASES + "/download/v1.5.0/example")
        for req, dest in ((meta, app.API + "/latest"), (meta, "https://github.com/example"),
                          (asset, "https://github.com/other/project"),
                          (asset, "https://github.com/invalid\nvalue")):
            with self.assertRaises(app.Problem):
                handler.redirect_request(req, None, 302, "", {}, dest)
        location = "https://release-assets.githubusercontent.com/fixture?download=1"
        self.assertEqual(handler.redirect_request(asset, None, 302, "", {}, location).full_url, location)

    def test_measured_qr_dimensions(self):
        for data, size in (("http://127.0.0.1:18761/" + "x"*32, (42, 23)),
                           ("x"*2953, (186, 95))):
            grid = app.matrix(data)
            self.assertEqual((len(grid)+1, len(app.halfblocks(grid))+2), size)
        self.assertIsNone(app.matrix("x"*2954))

    def test_loopback_request_validation(self):
        service = object.__new__(app.LocalTransfer)
        service.addr = "127.0.0.1:18761"
        service.path = "/unit"
        start = b"GET /unit HTTP/1.1\r\nHost: 127.0.0.1:18761\r\n"
        self.assertTrue(service.valid(start + b"User-Agent: v2rayNG\r\n\r\n"))
        for header in (b" Cookie: abc", b"Two words: abc", b"Host: second", b"Origin: null",
                       b"Sec-Fetch-Site: cross-site", b"Forwarded: value", b"Expect: 100-continue",
                       b"X-Test: incomplete\nline", b"Content-Length: 1"):
            self.assertFalse(service.valid(start + header + b"\r\n\r\n"))


class AdminUpdateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.g = mock.Mock(root=self.root, demo=False)
        self.screen = object.__new__(app.Screen)
        self.screen.g = self.g
        self.screen.busy = mock.Mock()
        self.screen.page = mock.Mock()
        self.screen.prompt = mock.Mock()
        self.screen.confirm = mock.Mock()
        self.version = "9.10.2"
        self.base = app.ADMIN_RELEASES + "/download/v" + self.version + "/"
        self.key = "Xray-Admin-" + self.version + "-ML-DSA-87.pem"
        self.archive = "xray-admin-" + self.version + "-signed.tar.gz"
        self.files = {self.key: b"public key", self.archive: b"archive",
                      self.archive + ".mldsa87": b"s" * 4627}
        self.assets = [{"name": n, "size": len(b), "state": "uploaded", "browser_download_url": self.base + n,
                        "digest": "sha256:" + hashlib.sha256(b).hexdigest()} for n, b in self.files.items()]
        self.meta = dict(prerelease=False, draft=False, tag_name="v"+self.version, assets=self.assets)
        self.pin = hashlib.sha256(self.files[self.key]).hexdigest()

    def fetch(self, address, limit):
        if address == app.ADMIN_API:
            return app.packed(self.meta)
        self.assertTrue(address.startswith(self.base))
        return self.files[address[len(self.base):]]

    def test_menu_is_local_and_demo_never_contacts_github(self):
        with mock.patch.object(app, "github_bytes") as get:
            self.screen.page.side_effect = app.Cancel
            with self.assertRaises(app.Cancel):
                self.screen.admin_menu()
            self.screen.page.side_effect = ["r"]
            with self.assertRaisesRegex(app.Problem, "No manager backups"):
                self.screen.admin_menu()
            self.g.demo = True
            self.screen.page.side_effect = ["c", "\r"]
            self.screen.admin_menu()
            get.assert_not_called()

    def test_launch_refresh_and_help_remain_offline(self):
        cfg = app.demo_config()
        self.g.load.return_value = app.packed(cfg), cfg
        self.g.release = "sample"
        self.g.backup_list.return_value = []
        self.g.saved_profile.return_value = None
        window = mock.Mock()
        window.getmaxyx.return_value = (24, 80)
        # Simulate idle refreshes, reload, help, opening and leaving the admin menu, then quit.
        window.get_wch.side_effect = [None, None, "f", "?", "\r", "m", app.ESC, "q"]
        with mock.patch.object(app, "github_bytes") as get, mock.patch.object(app.cu, "has_colors", return_value=False), \
                mock.patch.object(app.time, "monotonic", side_effect=iter(range(0, 1000, 20))):
            screen = app.Screen(window, self.g)
            screen.run()
            self.assertGreater(self.g.active.call_count, 2)
            get.assert_not_called()
            self.g.restart.assert_not_called()

    def test_manual_check_does_not_download_or_install(self):
        for version, available in (("9.10.2", True), (app.VERSION, False), ("1.0.0", False)):
            with self.subTest(version=version), mock.patch.object(app, "github_bytes", side_effect=self.fetch) as get:
                self.meta["tag_name"] = "v" + version
                self.screen.page.side_effect = ["c", "\r"]
                self.assertIsNone(self.screen.admin_menu())
                get.assert_called_once_with(app.ADMIN_API, 1024 * 1024)
                text = self.screen.page.call_args.args[1][0][0]
                self.assertEqual(text, "Update available" if available else "No newer stable release found.")
                self.screen.confirm.assert_not_called()
                self.screen.prompt.assert_not_called()
        self.g.restart.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_cli_check_does_not_open_gateway_or_trigger_core_updater(self):
        with mock.patch.object(app, "github_bytes", side_effect=self.fetch) as get, \
                mock.patch.object(app, "Gateway") as gateway, mock.patch.object(app, "release_info") as core, \
                mock.patch.object(app.sys, "argv", ["xray-admin", "--check-admin-update"]), \
                mock.patch.object(app.sys, "stdout", new_callable=io.StringIO) as out, \
                mock.patch.object(app.resource, "setrlimit"), mock.patch.object(app.os, "umask"), \
                mock.patch.dict(app.os.environ):
            app.main()
            self.assertIn("Update available", out.getvalue())
            self.assertIn(self.version, out.getvalue())
            get.assert_called_once_with(app.ADMIN_API, 1024 * 1024)
            core.assert_not_called()
            gateway.assert_not_called()

    def test_stable_versions_only(self):
        self.assertGreater(app.vernum("1.10.0"), app.vernum("1.9.20"))
        for overrides in (dict(prerelease=True), dict(draft=True), dict(tag_name="v1.5.0-rc"),
                          dict(tag_name="v1.05.0"), dict(tag_name="../main"), dict(tag_name=3)):
            with mock.patch.object(app, "github_bytes", return_value=app.packed(dict(self.meta, **overrides))):
                with self.assertRaises(app.Problem):
                    app.admin_release()
        for v in (app.VERSION, "1.0.0"):
            with self.assertRaisesRegex(app.Problem, "newer"):
                app.admin_bundle(v, self.assets)

    def test_asset_metadata(self):
        for change in (dict(size=0), dict(size=app.LIMIT+1), dict(size=True), dict(digest="sha256:x"),
                       dict(browser_download_url="https://github.com/another/repo"), dict(state="new")):
            with self.assertRaises(app.Problem):
                app.admin_bundle(self.version, [dict(self.assets[0], **change)] + self.assets[1:])
        for assets in (self.assets[:2], self.assets*2, None):
            with self.assertRaises(app.Problem):
                app.admin_bundle(self.version, assets)

    def test_pin_and_signature_checked_before_unpacking(self):
        with mock.patch.object(app, "github_bytes", side_effect=self.fetch) as get, \
                mock.patch.object(app, "admin_script") as extract, \
                mock.patch.object(app.subprocess, "run", return_value=mock.Mock(returncode=1)) as verify:
            with self.assertRaisesRegex(app.Problem, "64-character"):
                app.verified_admin(self.version, self.assets, "")
            get.assert_not_called()
            with self.assertRaisesRegex(app.Problem, "fingerprint"):
                app.verified_admin(self.version, self.assets, "0"*64)
            self.assertEqual(get.call_count, 1)
            verify.assert_not_called()
            with self.assertRaisesRegex(app.Problem, "signature verification"):
                app.verified_admin(self.version, self.assets, self.pin)
            self.assertIn("-verify", verify.call_args.args[0])
            extract.assert_not_called()
            self.files[self.archive] = b"changed"
            with self.assertRaisesRegex(app.Problem, "SHA-256 mismatch"):
                app.verified_admin(self.version, self.assets, self.pin)
            extract.assert_not_called()

    def test_unsigned_or_unexpected_members_never_extracted_to_disk(self):
        name = "xray-admin-" + self.version + "/xray-admin.py"
        def archive(names, link=False):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as bundle:
                for entry in names:
                    item = tarfile.TarInfo(entry)
                    if link:
                        item.type, item.linkname = tarfile.SYMTYPE, "other"
                    else:
                        item.size = 3
                    bundle.addfile(item, io.BytesIO(b"abc"))
            return buf.getvalue()
        self.assertEqual(app.admin_script(archive([name]), self.version), b"abc")
        for data in (b"garbage", archive([name, name]), archive([name], True), archive(["/tmp/x"]),
                     archive([name, name + "/../other"]), archive([]), archive([name + ".old"])):
            with self.assertRaises(app.Problem):
                app.admin_script(data, self.version)

    def test_cancelling_after_verification_keeps_installed_manager(self):
        self.screen.page.side_effect = ["c", "i"]
        self.screen.prompt.return_value = self.pin
        self.screen.confirm.side_effect = app.Cancel
        with mock.patch.object(app, "github_bytes", side_effect=self.fetch), \
                mock.patch.object(app, "admin_identity"), mock.patch.object(app, "switch_admin") as switch, \
                mock.patch.object(app, "verified_admin", return_value=b"test") as verified:
            with self.assertRaises(app.Cancel):
                self.screen.admin_menu()
            verified.assert_called_once_with(self.version, self.assets, self.pin)
            switch.assert_not_called()

    def test_backup_hash_and_post_install_rollback(self):
        path = self.root / "xray-admin"
        path.write_bytes(b"old")
        path.chmod(0o755)
        with mock.patch.object(app, "ADMIN_PATH", path), \
                mock.patch.object(app, "admin_identity", return_value=123), \
                mock.patch.object(app, "admin_version_ok", side_effect=[True, True, False, True]), \
                mock.patch.object(app, "cmd", return_value=mock.Mock(returncode=0)):
            with self.assertRaisesRegex(app.Problem, "Restored"):
                app.switch_admin(self.g, 123, self.version, b"candidate")
        self.assertEqual(path.read_bytes(), b"old")
        backup, = app.admin_backups(self.g)
        self.assertEqual(app.previous_admin(self.g, backup), (app.VERSION, b"old"))
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        backup.write_bytes(b"corrupt")
        with self.assertRaisesRegex(app.Problem, "hash mismatch"):
            app.previous_admin(self.g, backup)
        self.g.restart.assert_not_called()

    def test_failed_stage_never_replaces_manager(self):
        path = self.root / "xray-admin"
        path.write_bytes(b"keep")
        path.chmod(0o755)
        with mock.patch.object(app, "ADMIN_PATH", path), \
                mock.patch.object(app, "admin_identity", return_value=123), \
                mock.patch.object(app, "admin_version_ok", return_value=True), \
                mock.patch.object(app, "cmd", return_value=mock.Mock(returncode=1)):
            with self.assertRaisesRegex(app.Problem, "changed"):
                app.switch_admin(self.g, 321, self.version, b"bad")
            with self.assertRaisesRegex(app.Problem, "isolated test"):
                app.switch_admin(self.g, 123, self.version, b"bad")
        self.assertEqual(path.read_bytes(), b"keep")
        self.assertEqual(list(self.root.iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
