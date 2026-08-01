import json
import os
import tempfile
import unittest
from unittest import mock

import web_panel as panel


class ForwardingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_paths = {
            name: getattr(panel, name)
            for name in ("CONF_DIR", "CONF_FILE", "SETTINGS_FILE", "STATS_LOCK_FILE")
        }
        panel.CONF_DIR = self.temp.name
        panel.CONF_FILE = os.path.join(self.temp.name, "port-forward.conf")
        panel.SETTINGS_FILE = os.path.join(self.temp.name, "web-settings.json")
        panel.STATS_LOCK_FILE = os.path.join(self.temp.name, ".web-stats.lock")

    def tearDown(self):
        for name, value in self.old_paths.items():
            setattr(panel, name, value)
        self.temp.cleanup()

    @staticmethod
    def rule(protocol="tcp+udp", host="edge.example.com"):
        return {
            "lport": 21001,
            "ip": host,
            "dport": 31001,
            "alias": "edge",
            "desc": "test",
            "statsMode": "total",
            "enabled": True,
            "protocol": protocol,
        }

    def render(self, protocol="tcp+udp", ipv6=True):
        with open(panel.SETTINGS_FILE, "w", encoding="utf-8") as target:
            json.dump({"ipv6Forwarding": ipv6}, target)
        path = os.path.join(self.temp.name, "rendered.conf")
        with mock.patch.object(panel, "local_ip", return_value="192.0.2.10"), \
             mock.patch.object(panel, "local_ipv6", return_value="2001:db8::10"), \
             mock.patch.object(panel, "resolve_host_addresses", return_value=("198.51.100.20", "2001:db8::20")):
            panel.write_rules_file(path, [self.rule(protocol)])
        with open(path, encoding="utf-8") as source:
            return source.read()

    def test_protocol_specific_rules_do_not_leak_other_protocol(self):
        tcp = self.render("tcp", ipv6=False)
        self.assertIn("tcp dport 21001", tcp)
        self.assertNotIn("udp dport 21001", tcp)

        udp = self.render("udp", ipv6=False)
        self.assertIn("udp dport 21001", udp)
        self.assertNotIn("tcp dport 21001", udp)

    def test_tcp_udp_generates_both_families_when_ipv6_is_available(self):
        rendered = self.render("tcp+udp", ipv6=True)
        self.assertIn("table ip port_forward", rendered)
        self.assertIn("table ip6 port_forward", rendered)
        self.assertIn("dnat to [2001:db8::20]:31001", rendered)
        self.assertIn("tcp dport 21001", rendered)
        self.assertIn("udp dport 21001", rendered)
        self.assertIn("# META_RESOLVED|edge.example.com|198.51.100.20|2001:db8::20", rendered)

    def test_ipv6_switch_removes_ipv6_table(self):
        rendered = self.render("tcp+udp", ipv6=False)
        self.assertIn("table ip port_forward", rendered)
        self.assertNotIn("table ip6 port_forward", rendered)

    def test_legacy_metadata_defaults_to_tcp_udp(self):
        with open(panel.CONF_FILE, "w", encoding="utf-8") as target:
            target.write("# META_RULE|21001|198.51.100.20|31001|edge|||total|1\n")
        rules = panel.parse_rules()
        self.assertEqual(rules[0]["protocol"], "tcp+udp")

    def test_metric_summary_reports_loss_and_jitter(self):
        metrics = panel.metric_summary([10, 20, 30], 4)
        self.assertEqual(metrics["latency"], 20.0)
        self.assertEqual(metrics["packetLoss"], 25.0)
        self.assertGreater(metrics["jitter"], 0)

    def test_failed_ipv6_change_restores_setting(self):
        with open(panel.SETTINGS_FILE, "w", encoding="utf-8") as target:
            json.dump(
                {"panelTitle": "nft-manager", "dashboardPollSeconds": 10, "ipv6Forwarding": True},
                target,
            )
        with mock.patch.object(panel, "apply_ipv6_forwarding_setting", side_effect=RuntimeError("no sysctl")):
            with self.assertRaisesRegex(RuntimeError, "no sysctl"):
                panel.save_settings({"ipv6Forwarding": False})
        self.assertTrue(panel.read_settings()["ipv6Forwarding"])

    def test_ddns_change_rewrites_and_reloads_rules(self):
        with open(panel.CONF_FILE, "w", encoding="utf-8") as target:
            target.write("# META_RESOLVED|edge.example.com|198.51.100.10|2001:db8::10\n")
        settings = {"ddnsResolveEnabled": True, "ipv6Forwarding": True}
        with mock.patch.object(panel, "read_settings", return_value=settings), \
             mock.patch.object(panel, "parse_rules", return_value=[self.rule()]), \
             mock.patch.object(panel, "resolve_host_addresses", return_value=("198.51.100.20", "2001:db8::20")), \
             mock.patch.object(panel, "write_rules") as write_rules, \
             mock.patch.object(panel, "reload_rules") as reload_rules:
            self.assertTrue(panel.refresh_domain_rules())
        write_rules.assert_called_once()
        reload_rules.assert_called_once_with(clear_ports={21001})

    def test_ddns_unchanged_does_not_reload(self):
        current = "# META_RESOLVED|edge.example.com|198.51.100.20|2001:db8::20\n"
        with open(panel.CONF_FILE, "w", encoding="utf-8") as target:
            target.write(current)
        settings = {"ddnsResolveEnabled": True, "ipv6Forwarding": True}
        with mock.patch.object(panel, "read_settings", return_value=settings), \
             mock.patch.object(panel, "local_ipv6", return_value="2001:db8::1"), \
             mock.patch.object(panel, "parse_rules", return_value=[self.rule()]), \
             mock.patch.object(panel, "resolve_host_addresses", return_value=("198.51.100.20", "2001:db8::20")), \
             mock.patch.object(panel, "write_rules") as write_rules, \
             mock.patch.object(panel, "reload_rules") as reload_rules:
            self.assertFalse(panel.refresh_domain_rules())
        write_rules.assert_not_called()
        reload_rules.assert_not_called()

    def test_ddns_resolution_failure_keeps_current_rules(self):
        with open(panel.CONF_FILE, "w", encoding="utf-8") as target:
            target.write("# META_RESOLVED|edge.example.com|198.51.100.10|2001:db8::10\n")
        settings = {"ddnsResolveEnabled": True, "ipv6Forwarding": True}
        with mock.patch.object(panel, "read_settings", return_value=settings), \
             mock.patch.object(panel, "parse_rules", return_value=[self.rule()]), \
             mock.patch.object(panel, "resolve_host_addresses", return_value=("", "")), \
             mock.patch.object(panel, "write_rules") as write_rules, \
             mock.patch.object(panel, "reload_rules") as reload_rules:
            self.assertFalse(panel.refresh_domain_rules())
        write_rules.assert_not_called()
        reload_rules.assert_not_called()

    def test_ddns_reload_failure_restores_previous_config(self):
        previous = "# META_RESOLVED|edge.example.com|198.51.100.10|2001:db8::10\n"
        with open(panel.CONF_FILE, "w", encoding="utf-8") as target:
            target.write(previous)
        settings = {"ddnsResolveEnabled": True, "ipv6Forwarding": True}

        def replace_config(_rules):
            panel.atomic_write(panel.CONF_FILE, "new config\n")

        with mock.patch.object(panel, "read_settings", return_value=settings), \
             mock.patch.object(panel, "parse_rules", return_value=[self.rule()]), \
             mock.patch.object(panel, "resolve_host_addresses", return_value=("198.51.100.20", "2001:db8::20")), \
             mock.patch.object(panel, "write_rules", side_effect=replace_config), \
             mock.patch.object(panel, "reload_rules", side_effect=[RuntimeError("load failed"), None]) as reload_rules:
            with self.assertRaisesRegex(RuntimeError, "load failed"):
                panel.refresh_domain_rules()
        with open(panel.CONF_FILE, encoding="utf-8") as source:
            self.assertEqual(source.read(), previous)
        self.assertEqual(reload_rules.call_count, 2)
        self.assertEqual(
            reload_rules.call_args_list,
            [mock.call(clear_ports={21001}), mock.call(clear_ports={21001})],
        )

    def test_domain_resolution_is_stable_with_multiple_dns_answers(self):
        answers = [
            (panel.socket.AF_INET, panel.socket.SOCK_STREAM, 6, "", ("198.51.100.20", 0)),
            (panel.socket.AF_INET6, panel.socket.SOCK_STREAM, 6, "", ("2001:db8::20", 0, 0, 0)),
            (panel.socket.AF_INET, panel.socket.SOCK_STREAM, 6, "", ("198.51.100.10", 0)),
            (panel.socket.AF_INET6, panel.socket.SOCK_STREAM, 6, "", ("2001:db8::10", 0, 0, 0)),
        ]
        with mock.patch.object(panel.socket, "getaddrinfo", return_value=answers):
            self.assertEqual(
                panel.resolve_host_addresses("edge.example.com"),
                ("198.51.100.10", "2001:db8::10"),
            )


if __name__ == "__main__":
    unittest.main()
