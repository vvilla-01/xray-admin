"""Offline regression tests for Xray Admin. No running Xray or root needed."""
import copy
import hashlib
import importlib.util
import json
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


if __name__ == "__main__":
    unittest.main()
