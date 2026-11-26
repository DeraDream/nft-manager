import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import web_panel as panel


class TrafficBackendTests(unittest.TestCase):
    def test_reload_uses_single_nft_batch(self):
        with tempfile.TemporaryDirectory() as directory:
            config = os.path.join(directory, 'port-forward.conf')
            with open(config, 'w', encoding='utf-8') as output:
                output.write('table ip port_forward {}\n')
            commands = []
            def fake_nft(args, timeout=8):
                if args[0] == '-f':
                    with open(args[1], encoding='utf-8') as batch:
                        commands.append(batch.read())
                return SimpleNamespace(returncode=0, stderr='')
            with patch.object(panel, 'CONF_FILE', config), patch.object(panel, 'nft_counters'), patch.object(panel, 'run_nft', side_effect=fake_nft):
                panel.reload_rules()
            self.assertEqual(len(commands), 1)
            self.assertIn('delete table ip port_forward', commands[0])
            self.assertIn('include "' + config + '"', commands[0])

    def test_domain_counter_marker(self):
        line = ('ct original protocol tcp ct original proto-dst 123 ip daddr example.com '
                'tcp dport 80 ct status dnat counter packets 4 bytes 320 '
                'comment "META_COUNTER_UPLOAD|123|example.com|80"')
        self.assertEqual(panel.parse_kernel_counters(line)['123|example.com|80']['upload']['bytes'], 320)

    def test_failed_read_does_not_replace_last_kernel_or_double_count(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.multiple(panel, CONF_DIR=directory,
                                STATS_FILE=os.path.join(directory, 'stats.json'),
                                HISTORY_FILE=os.path.join(directory, 'history.json'),
                                STATS_LOCK_FILE=os.path.join(directory, '.lock')):
                value = panel.empty_counter()
                value['upload']['bytes'] = 100
                with patch.object(panel, 'read_kernel_counters_with_status', return_value=(True, {'123|1.2.3.4|80': value})):
                    panel.nft_counters()
                with open(panel.STATS_FILE, encoding='utf-8') as saved:
                    before = saved.read()
                with patch.object(panel, 'read_kernel_counters_with_status', return_value=(False, {})):
                    with self.assertRaises(RuntimeError):
                        panel.nft_counters()
                with open(panel.STATS_FILE, encoding='utf-8') as saved:
                    self.assertEqual(saved.read(), before)
                value['upload']['bytes'] = 120
                with patch.object(panel, 'read_kernel_counters_with_status', return_value=(True, {'123|1.2.3.4|80': value})):
                    counters, _ = panel.nft_counters()
                self.assertEqual(counters['123|1.2.3.4|80']['upload']['bytes'], 120)


if __name__ == '__main__':
    unittest.main()
