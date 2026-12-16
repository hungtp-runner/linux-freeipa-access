import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from identity_access.__main__ import IdentityError, handoff, hbac_decision, main, plan, validate, verify_hbac, verify_retirement


ROOT = Path(__file__).resolve().parents[1]


def spec():
    return json.loads((ROOT / 'examples/identity.json').read_text())


def vm():
    return json.loads((ROOT / 'examples/lifecycle-create.json').read_text())


def hbac():
    return [dict(user=p['user'], service=p['service'], rc=0 if p['expected'] else 1,
                 stdout='Access granted: ' + str(p['expected']) + '\n', stderr='')
            for p in plan(spec())['hbac_probes']]


def retirement():
    return dict(fqdn=spec()['fqdn'], vmid=spec()['vmid'], node=spec()['node'],
                ssh_access_revoked=True, sudo_access_revoked=True, host_memberships_removed=True,
                host_principal_disabled=True, sessions_and_caches_reviewed=True,
                dns_and_certs_reviewed=True, shared_groups_preserved=True)


class PolicyTests(unittest.TestCase):
    def test_non_proxmox_hosts_do_not_need_dummy_vm_context(self):
        data = spec(); data.update(vmid=None, node=None)
        self.assertEqual(plan(data)['policy']['hostgroup_members'], [data['fqdn']])
        with self.assertRaises(IdentityError):
            handoff(data, vm())

    def test_partial_vm_context_is_rejected(self):
        for key in ('vmid', 'node'):
            data = spec(); data[key] = None
            with self.subTest(key=key), self.assertRaises(IdentityError):
                validate(data)

    def test_offline_plan_never_runs_process_or_network(self):
        with patch('subprocess.run', side_effect=AssertionError('forbidden')), \
                patch('socket.create_connection', side_effect=AssertionError('forbidden')):
            result = plan(spec())
        self.assertFalse(result['directory_changes_applied'])
        self.assertFalse(result['ca_bytes_verified'])

    def test_policy_scopes_both_hbac_and_sudo_and_limits_commands(self):
        policy = plan(spec())['policy']
        self.assertEqual(policy['hbac_hostgroup'], 'lab-web-hosts')
        self.assertEqual(policy['sudo_hostgroup'], 'lab-web-hosts')
        self.assertEqual(policy['sudo_allowed_commands'], ['/usr/bin/id'])
        self.assertFalse(policy['passwordless'])
        self.assertEqual(policy['hbac_services'], ['sshd', 'sudo'])

    def test_positive_and_negative_probe_matrix(self):
        probes = plan(spec())['hbac_probes']
        self.assertEqual(len(probes), 4)
        self.assertEqual({p['expected'] for p in probes}, {True, False})
        self.assertTrue(all(not any(a.startswith('--rules') for a in p['argv']) for p in probes))

    def test_ad_external_group_is_nested_into_posix_group(self):
        data = spec(); data['access']['ad_group'] = 'web-operators@ad.example.test'
        mapping = plan(data)['policy']['ad_mapping']
        self.assertEqual(mapping['external_group'], 'lab-web-external')
        self.assertEqual(mapping['nest_external_into_posix_group'], 'lab-web-users')

    def test_native_groups_do_not_claim_ad_integration(self):
        self.assertNotIn('ad_mapping', plan(spec())['policy'])

    def test_secrets_unknown_fields_and_privilege_overrides_are_rejected(self):
        for location, field in [('top', 'password'), ('directory', 'token'), ('access', 'sudo_commands')]:
            data = spec(); target = data if location == 'top' else data[location]; target[field] = 'SENSITIVE'
            with self.subTest(location=location), self.assertRaises(IdentityError):
                validate(data)

    def test_invalid_identity_inputs_are_rejected(self):
        for field, value in [('vmid', True), ('vmid', 1), ('project', 'admins'), ('project', 'lab-../../x'),
                             ('node', '-bad'), ('bootstrap_user', 'root'), ('fqdn', 'shortname'),
                             ('address', '127.0.0.1'), ('address', '::1')]:
            data = spec(); data[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                validate(data)

    def test_realm_server_and_host_domain_must_match(self):
        for field, value in [('realm', 'OTHER.EXAMPLE.COM'), ('server', 'ipa.other.example.com'),
                             ('ca_sha256', 'not-a-pin')]:
            data = spec(); data['directory'][field] = value
            with self.subTest(field=field), self.assertRaises(IdentityError):
                validate(data)

    def test_users_are_bounded_unique_and_disjoint(self):
        for field, value in [('allow_users', []), ('allow_users', ['alice', 'alice']),
                             ('deny_users', ['alice']), ('deny_users', [';shell']), ('ad_group', 'unqualified')]:
            data = spec(); data['access'][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(IdentityError):
                validate(data)


class EvidenceTests(unittest.TestCase):
    def test_matching_lifecycle_requests_are_not_live_attestation(self):
        result = handoff(spec(), vm())
        self.assertTrue(result['handoff_matches'])
        self.assertIn('not live', result['note'])

    def test_mismatched_lifecycle_handoff_is_rejected(self):
        for field, value in [('action', 'delete'), ('vmid', 9102), ('vmid', True), ('name', 'other'),
                             ('domain', 'other.example.com'), ('cloud_user', 'root'),
                             ('node', 'other'), ('address', '192.0.2.11/24')]:
            with self.subTest(field=field), self.assertRaises(IdentityError):
                handoff(spec(), dict(vm(), **{field: value}))

    def test_complete_hbac_matrix(self):
        result = verify_hbac(spec(), hbac())
        self.assertEqual(result['probes_checked'], 4)
        self.assertIn('not an SSH login', result['note'])

    def test_broad_allow_rule_cannot_hide_failed_negative_test(self):
        records = hbac(); records[2].update(stdout='Access granted: True\n', rc=0)
        with self.assertRaises(IdentityError):
            verify_hbac(spec(), records)

    def test_command_errors_are_not_successful_denial(self):
        for change in [dict(stderr='server unavailable'), dict(stdout=''), dict(rc=255),
                       dict(stdout='Access granted: True\n', rc=1), dict(rc=True)]:
            records = hbac(); records[2].update(change)
            with self.subTest(change=change), self.assertRaises(IdentityError):
                verify_hbac(spec(), records)

    def test_missing_duplicate_or_unknown_probe_is_rejected(self):
        alternatives = [hbac()[:-1], hbac() + [hbac()[0]]]
        records = hbac(); records[0]['user'] = 'someone-else'; alternatives.append(records)
        for records in alternatives:
            with self.subTest(records=records), self.assertRaises(IdentityError):
                verify_hbac(spec(), records)

    def test_ambiguous_decision_is_rejected(self):
        with self.assertRaises(IdentityError):
            hbac_decision('Access granted: True\nAccess granted: False\n', 0)

    def test_retirement_record_never_authorizes_vm_destroy(self):
        result = verify_retirement(spec(), retirement())
        self.assertTrue(result['retirement_record_complete'])
        self.assertIs(result['vm_deletion_authorized'], False)

    def test_incomplete_retirement_or_reused_vmid_is_rejected(self):
        for key, value in [('vmid', True), ('vmid', 9102), ('fqdn', 'other.lab.example.com'),
                           ('host_principal_disabled', False), ('shared_groups_preserved', 'true'),
                           ('sessions_and_caches_reviewed', 1)]:
            data = retirement(); data[key] = value
            with self.subTest(key=key), self.assertRaises(IdentityError):
                verify_retirement(spec(), data)

    def test_cli_does_not_leak_secret_or_traceback(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / 'spec.json'; file.write_text(json.dumps(dict(spec(), password='SENSITIVE')))
            with contextlib.redirect_stderr(io.StringIO()) as output:
                self.assertEqual(main(['plan', '--spec', str(file)]), 1)
            self.assertNotIn('SENSITIVE', output.getvalue())
            self.assertNotIn('Traceback', output.getvalue())


if __name__ == '__main__':
    unittest.main()
