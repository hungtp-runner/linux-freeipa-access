import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
ANSIBLE = shutil.which('ansible-playbook')


@unittest.skipUnless(ANSIBLE, 'Optional Ansible controller not installed')
class GuardTests(unittest.TestCase):
    def reject(self, playbook, variables, extra=()):
        result = subprocess.run([ANSIBLE, '-i', 'tests/guard-inventory.ini', 'playbooks/' + playbook,
                                 '-e', json.dumps(variables), *extra], cwd=ROOT, text=True,
                                capture_output=True, timeout=30, env=dict(os.environ, ANSIBLE_NOCOLOR='1'))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('before', result.stdout)
        self.assertIn('Select one lab client' if playbook == 'client.yml' else 'HBAC reads require', result.stdout)
        self.assertNotIn('TASK [Read guest facts', result.stdout)
        self.assertNotIn('TASK [Build validated probe matrix', result.stdout)

    def client_variables(self):
        return dict(identity_mode='enroll', identity_allow_client_access=True,
                    identity_confirmation='ENROLL-lab-web-01.lab.example.com',
                    identity_expected_machine_id='1' * 32)

    def test_client_disabled_by_default(self):
        self.reject('client.yml', {})

    def test_enroll_mode_alone_is_not_permission(self):
        self.reject('client.yml', {'identity_mode': 'enroll'})

    def test_client_multi_host_is_rejected(self):
        self.reject('client.yml', self.client_variables())

    def test_client_wrong_confirmation_is_rejected(self):
        values = self.client_variables(); values['identity_confirmation'] = 'ENROLL-other'
        self.reject('client.yml', values, ['--limit', 'lab-web-01.lab.example.com'])

    def test_missing_machine_id_is_rejected(self):
        values = self.client_variables(); del values['identity_expected_machine_id']
        self.reject('client.yml', values, ['--limit', 'lab-web-01.lab.example.com'])

    def test_check_mode_never_authorizes_enrollment(self):
        self.reject('client.yml', self.client_variables(), ['--limit', 'lab-web-01.lab.example.com', '--check'])

    def test_hbac_read_disabled_by_default(self):
        self.reject('verify-hbac.yml', {})

    def test_hbac_requires_explicit_ticket_cache(self):
        self.reject('verify-hbac.yml', dict(identity_allow_hbac_read=True,
                                          identity_confirmation='HBAC-lab-web-01.lab.example.com'))

    def test_hbac_check_mode_refuses_remote_reads(self):
        self.reject('verify-hbac.yml', dict(identity_allow_hbac_read=True,
                                          identity_confirmation='HBAC-lab-web-01.lab.example.com',
                                          identity_admin_ccache='/run/user/1000/identity-lab.ccache'), ['--check'])


if __name__ == '__main__':
    unittest.main()
