import os
import tempfile
import time
import unittest
from unittest import mock

import web_panel as panel


class UserTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.paths = {name: getattr(panel, name) for name in (
            "CONF_DIR", "CONF_FILE", "TARGETS_FILE", "AUTH_FILE", "USERS_FILE", "OWNERS_FILE",
        )}
        panel.CONF_DIR = self.temp.name
        panel.CONF_FILE = os.path.join(self.temp.name, "port-forward.conf")
        panel.TARGETS_FILE = os.path.join(self.temp.name, "targets.conf")
        panel.AUTH_FILE = os.path.join(self.temp.name, "web-auth.conf")
        panel.USERS_FILE = os.path.join(self.temp.name, "web-users.json")
        panel.OWNERS_FILE = os.path.join(self.temp.name, "web-resource-owners.json")
        panel.ensure_auth()
        self.user = panel.save_subuser({"username": "child", "password": "child-password"})

    def tearDown(self):
        for name, value in self.paths.items():
            setattr(panel, name, value)
        self.temp.cleanup()

    def test_subuser_traffic_includes_historical_target_counters(self):
        rule = {"lport": 21001, "ip": "198.51.100.11", "dport": 21001, "enabled": True}
        panel.set_resource_owner("rules", rule["lport"], "child")
        user = panel.current_user("child")
        user["trafficBaseline"] = 150
        user["lastResetCycle"] = panel.datetime.now(panel.POLICY_TIMEZONE).strftime("%Y-%m")
        panel.save_users([next(u for u in panel.read_users() if u["role"] == "admin"), user])
        counters = {
            "21001|198.51.100.10|21001": {"upload": {"packets": 1, "bytes": 50}, "download": {"packets": 1, "bytes": 100}},
            panel.rule_counter_key(rule): {"upload": {"packets": 1, "bytes": 123}, "download": {"packets": 1, "bytes": 456}},
        }
        with mock.patch.object(panel, "parse_rules", return_value=[rule]):
            panel.enforce_user_limits(counters=counters, now=int(time.time()))
        self.assertEqual(panel.current_user("child")["trafficUsed"], 579)

    def test_subuser_password_is_independent(self):
        panel.set_user_password("child", "child-password", "new-password")
        self.assertFalse(panel.verify_user_password("child", "child-password"))
        self.assertTrue(panel.verify_user_password("child", "new-password"))
        self.assertTrue(panel.verify_user_password("admin", "admin"))

    def test_subuser_can_only_use_own_target(self):
        panel.write_targets([{"alias": "admin-host", "ip": "198.51.100.10"}, {"alias": "child-host", "ip": "198.51.100.11"}])
        panel.set_resource_owner("targets", "198.51.100.10", "admin")
        panel.set_resource_owner("targets", "198.51.100.11", "child")
        panel.require_target_owner("child", ["198.51.100.11"])
        with self.assertRaisesRegex(ValueError, "无权"):
            panel.require_target_owner("child", ["198.51.100.10"])

    def test_delete_subuser_removes_owned_targets(self):
        panel.write_targets([{"alias": "child-host", "ip": "198.51.100.11"}])
        panel.set_resource_owner("targets", "198.51.100.11", "child")
        panel.delete_subuser(self.user["id"])
        self.assertIsNone(panel.current_user("child"))
        self.assertEqual(panel.read_targets(), [])
        self.assertEqual(panel.read_owners()["targets"], {})


if __name__ == "__main__":
    unittest.main()
