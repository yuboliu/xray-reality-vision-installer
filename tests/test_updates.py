import copy
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import check_deployment as health
import check_updates as updates
import reality_installer as app


class UpdateTests(unittest.TestCase):
    def test_release_channel(self):
        data = dict(tag_name="v1.2.3", draft=False, prerelease=False)
        self.assertEqual(updates.stable_version(data), "1.2.3")
        for changes in (dict(draft=True), dict(prerelease=True), dict(tag_name="v1.2.3-beta")):
            with self.assertRaises(ValueError):
                updates.stable_version({**data, **changes})

    def test_release_and_advisories(self):
        item = dict(ghsa_id="GHSA-test-test-test", vulnerabilities=[dict(patched_versions=">= v1.2.3")])
        with patch.object(updates, "XRAY_VERSION", "1.2.3"), redirect_stdout(io.StringIO()):
            self.assertEqual(updates.review("1.2.2", "1.2.3", [item]), 1)
            self.assertEqual(updates.review("1.2.3", "1.2.3", [item]), 0)
            item["vulnerabilities"][0]["patched_versions"] = None
            self.assertEqual(updates.review("1.2.3", "1.2.3", [item]), 1)

    def test_offline_is_incomplete(self):
        with patch.object(updates.subprocess, "run", side_effect=OSError), redirect_stdout(io.StringIO()):
            self.assertEqual(updates.main(), 2)

    def test_routing_and_migration(self):
        config = app.build_xray_config(port=443, uuid="demo", server_name="example.org",
                                       private_key="demo", short_id="00")
        direct = config["outbounds"][0]
        old = copy.deepcopy(config)
        old["outbounds"][0] = dict(tag="direct", protocol="freedom",
                                   settings=dict(domainStrategy="UseIP"))
        app.configure_google(old, app.read_proxy(True))
        self.assertEqual(old["outbounds"][0], direct)
        with patch.object(health, "report") as report, patch.object(health, "GEOSITE_PATH"), \
                patch.object(health, "GEOSITE_SHA256", health.hashlib.sha256(b"").hexdigest()):
            health.GEOSITE_PATH.read_bytes.return_value = b""
            health.check_routing(old)
            self.assertEqual([c.args[0] for c in report.call_args_list], ["PASS", "PASS"])
            old["routing"]["rules"].reverse()
            health.check_routing(old)
            self.assertEqual(report.call_args_list[-2].args[0], "FAIL")
