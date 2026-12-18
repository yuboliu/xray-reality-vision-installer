import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import reality_installer as app


class GoogleRoutingTests(unittest.TestCase):
    def setUp(self):
        self.config = app.build_xray_config(port=443, uuid="example", server_name="example.org",
                                            private_key="dummy", short_id="00")
        with patch("sys.stdin", io.StringIO("proxy.invalid:1080:test-user:test:password")):
            self.proxy = app.read_proxy(False)

    def test_order_identity_and_disable(self):
        original = copy.deepcopy(self.config)
        app.configure_google(self.config, self.proxy)
        rules = self.config["routing"]["rules"]
        self.assertEqual(rules[0], original["routing"]["rules"][0])
        self.assertEqual(rules[1]["domain"], ["geosite:youtube"])
        self.assertEqual(rules[1]["outboundTag"], "direct")
        self.assertEqual((rules[2]["network"], rules[2]["port"], rules[2]["outboundTag"]),
                         ("udp", "443", "blocked"))
        self.assertEqual(rules[3]["domain"], ["geosite:google"])
        self.assertEqual(rules[3]["outboundTag"], self.config["outbounds"][2]["tag"])
        self.assertTrue(self.config["inbounds"][0]["sniffing"]["routeOnly"])
        app.configure_google(self.config, dict(self.proxy, port=1234))
        self.assertEqual(len(self.config["outbounds"]), 3)
        self.assertEqual(self.config["outbounds"][2]["settings"]["port"], 1234)
        app.configure_google(self.config, None)
        self.assertEqual(self.config, original)

    def test_bad_proxy_and_redaction(self):
        self.assertEqual(self.proxy["pass"], "test:password")
        self.assertEqual(app.redact_config_secrets("test-user test:password", self.proxy),
                         "<REDACTED> <REDACTED>")
        for invalid in ["bad", "localhost:99999:u:p", "host:80::p"]:
            with patch("sys.stdin", io.StringIO(invalid)), self.assertRaises(app.DeploymentError):
                app.read_proxy(False)

    def test_custom_rules_preserved(self):
        self.config["routing"]["rules"].append({"outboundTag": "custom"})
        with self.assertRaises(app.DeploymentError):
            app.configure_google(self.config, self.proxy)

    def test_geosite_integrity(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "geosite.dat"
            with patch.object(app, "GEOSITE_PATH", path), patch.object(
                    app.urllib.request, "urlopen", return_value=io.BytesIO(b"bad")):
                with self.assertRaises(app.DeploymentError):
                    app.ensure_geosite(False)
                self.assertFalse(path.exists())

    def test_restart_failure_restores_original(self):
        args = app.build_parser().parse_args(["--routing-only", "--google-residential"])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_text(json.dumps(self.config))
            with patch.object(app, "XRAY_CONFIG_DEFAULT", str(path)), \
                    patch.object(app, "get_service_identity", return_value=(None, None)), \
                    patch.object(app, "read_proxy", return_value=self.proxy), \
                    patch.object(app, "ensure_geosite"), \
                    patch.object(app, "run_cmd", side_effect=[app.DeploymentError("error"), None]), \
                    self.assertRaises(app.DeploymentError):
                app.update_google(args)
            self.assertEqual(json.loads(path.read_bytes()), self.config)
