import json
import subprocess
import tempfile
import unittest
from pathlib import Path


class CliRulesTests(unittest.TestCase):
    def test_remove_accounts_preserves_rules_targets_and_owners(self):
        source = Path(__file__).resolve().parents[1] / 'nft.sh'
        prelude = source.read_text().split('# ============== 入口 ==============')[0]
        with tempfile.TemporaryDirectory() as directory:
            files = {'port-forward.conf': 'rule', 'targets.conf': 'host',
                     'web-resource-owners.json': '{"rules":{"1234":"child1"}}',
                     'web-auth.conf': 'admin|salt|digest',
                     'web-users.json': '{"users":[{"digest":"secret"}]}'}
            for name, value in files.items():
                (Path(directory) / name).write_text(value)
            command = f'''CONF_DIR="{directory}"
WEB_AUTH_FILE="$CONF_DIR/web-auth.conf"
WEB_USERS_FILE="$CONF_DIR/web-users.json"
remove_legacy_accounts
'''
            result = subprocess.run(['bash', '-c', prelude + '\n' + command], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for name in ('port-forward.conf', 'targets.conf', 'web-resource-owners.json'):
                self.assertTrue((Path(directory) / name).exists(), name)
            for name in ('web-auth.conf', 'web-users.json'):
                self.assertFalse((Path(directory) / name).exists(), name)

    def test_list_shows_legacy_child_rules_and_disabled_status(self):
        source = Path(__file__).resolve().parents[1] / 'nft.sh'
        prelude = source.read_text().split('# ============== 入口 ==============')[0]
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'port-forward.conf'
            config.write_text('# META_RULE|1234|1.2.3.4|80|子用户规则|||total|0\n'
                              '# META_RULE|5678|1.2.3.4|80|管理员规则|||total|1\n')
            owners = Path(directory) / 'web-resource-owners.json'
            owners.write_text(json.dumps({'rules': {'1234': 'child1'}}))
            command = f'''CONF_DIR="{directory}"
CONF_FILE="{config}"
OWNERS_FILE="{owners}"
init_conf() {{ :; }}
load_targets() {{ TARGETS=(); }}
do_list
'''
            result = subprocess.run(['bash', '-c', prelude + '\n' + command], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('child1', result.stdout)
            self.assertIn('admin', result.stdout)
            self.assertIn('1234', result.stdout)
            self.assertIn('停用', result.stdout)

    def test_ssh_rewrite_keeps_disabled_rule_and_metadata(self):
        source = Path(__file__).resolve().parents[1] / 'nft.sh'
        prelude = source.read_text().split('# ============== 入口 ==============')[0]
        with tempfile.TemporaryDirectory() as directory:
            fake_nft = Path(directory) / 'nft'
            fake_nft.write_text('#!/bin/sh\nexit 0\n')
            fake_nft.chmod(0o755)
            config = Path(directory) / 'port-forward.conf'
            config.write_text('''# META_RULE|1234|1.2.3.4|80|测试||备注|upload|0
# META_RULE|5678|1.2.3.4|80|正常|||total|1
''')
            command = f'''CONF_DIR="{directory}"
CONF_FILE="{config}"
NFT_BIN="{fake_nft}"
get_local_ip() {{ echo 10.0.0.1; }}
load_rules
write_conf_file
[[ "${{RULE_ENABLED[1234]}}" == 0 ]]
grep -q 'META_RULE|1234|1.2.3.4|80|测试||备注|upload|0' "$CONF_FILE"
! grep -q 'tcp dport 1234 counter dnat' "$CONF_FILE"
grep -q 'tcp dport 5678 counter dnat' "$CONF_FILE"
'''
            result = subprocess.run(['bash', '-c', prelude + '\n' + command], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
