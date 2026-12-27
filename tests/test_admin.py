"""Offline regression tests for Xray Admin. No running Xray or root needed."""
import copy
import hashlib
import importlib.util
import io
import json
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
