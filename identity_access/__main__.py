"""Offline policy/handoff planning; never enrolls or mutates a directory."""

import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys


class IdentityError(ValueError):
    pass


def exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise IdentityError('Missing or unknown fields')


def dns(value):
    if (not isinstance(value, str) or len(value) > 253 or '.' not in value
            or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in value.split('.'))):
        raise IdentityError('Require a lowercase fully qualified DNS name')
    return value


def account(value):
    if not isinstance(value, str) or len(value) > 160:
        raise IdentityError('Invalid account')
    name, *domain = value.split('@')
    if len(domain) > 1 or not re.fullmatch(r'[a-z][a-z0-9_.-]{0,63}', name):
        raise IdentityError('Invalid account')
    if domain:
        dns(domain[0])
    return value


def validate(spec):
    exact(spec, ['project', 'fqdn', 'address', 'vmid', 'node', 'bootstrap_user', 'directory', 'access'])
    if not isinstance(spec['project'], str) or not re.fullmatch(r'lab-[a-z][a-z0-9-]{0,23}', spec['project']):
        raise IdentityError('Policy objects must use a bounded lab- project prefix')
    if spec['vmid'] is not None or spec['node'] is not None:
        if type(spec['vmid']) is not int or not 100 <= spec['vmid'] <= 999999999:
            raise IdentityError('Invalid VMID')
        if not isinstance(spec['node'], str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,61}', spec['node']):
            raise IdentityError('Invalid node')
    if (not isinstance(spec['bootstrap_user'], str)
            or not re.fullmatch(r'[a-z][a-z0-9-]{0,31}', spec['bootstrap_user'])
            or spec['bootstrap_user'] == 'root'):
        raise IdentityError('Use a non-root bootstrap user')
    dns(spec['fqdn'])
    if not isinstance(spec['address'], str):
        raise IdentityError('Invalid address')
    address = ipaddress.IPv4Address(spec['address'])
    if address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local:
        raise IdentityError('Unusable address')
    directory = spec['directory']
    exact(directory, ['domain', 'realm', 'server', 'ca_sha256'])
    domain = dns(directory['domain'])
    dns(directory['server'])
    if (directory['realm'] != domain.upper() or not spec['fqdn'].endswith('.' + domain)
            or not directory['server'].endswith('.' + domain)):
        raise IdentityError('Host, server, realm and directory domain must agree')
    if not isinstance(directory['ca_sha256'], str) or not re.fullmatch(r'[a-f0-9]{64}', directory['ca_sha256']):
        raise IdentityError('Require an independently trusted CA SHA256')
    access = spec['access']
    exact(access, ['allow_users', 'deny_users', 'ad_group'])
    for field in ('allow_users', 'deny_users'):
        values = access[field]
        if not isinstance(values, list) or not values or len(values) > 20:
            raise IdentityError('Require bounded positive and negative test users')
        for value in values:
            account(value)
        if len(set(values)) != len(values):
            raise IdentityError('Duplicate test users')
    if set(access['allow_users']) & set(access['deny_users']):
        raise IdentityError('Allowed and denied users must differ')
    if access['ad_group'] is not None:
        account(access['ad_group'])
        if '@' not in access['ad_group']:
            raise IdentityError('AD group must include a trusted AD domain')
    return spec


def plan(spec):
    validate(spec)
    project, access = spec['project'], spec['access']
    group = project + '-users'
    policy = {
        'group': group, 'hostgroup': project + '-hosts',
        'hbac_rule': project + '-login', 'hbac_services': ['sshd', 'sudo'],
        'hbac_group': group, 'hbac_hostgroup': project + '-hosts', 'sudo_rule': project + '-id',
        'sudo_group': group, 'sudo_hostgroup': project + '-hosts', 'sudo_allowed_commands': ['/usr/bin/id'],
        'sudo_runas': 'root', 'passwordless': False,
        'group_membership': 'Administrator must populate and review actual memberships',
        'hostgroup_members': [spec['fqdn']],
    }
    if access['ad_group']:
        policy['ad_mapping'] = {'trusted_ad_group': access['ad_group'],
                                'external_group': project + '-external',
                                'nest_external_into_posix_group': group}
    probes = [{'user': user, 'service': service, 'expected': expected,
               'argv': ['ipa', 'hbactest', '--user=' + user, '--host=' + spec['fqdn'], '--service=' + service]}
              for expected, field in ((True, 'allow_users'), (False, 'deny_users'))
              for user in access[field] for service in ('sshd', 'sudo')]
    return {'mode': 'offline', 'directory_changes_applied': False, 'ca_bytes_verified': False,
            'client_profile': 'ubuntu-26.04',
            'identity': {'fqdn': spec['fqdn'], 'vmid': spec['vmid'], 'node': spec['node']},
            'policy': policy, 'hbac_probes': probes,
            'prerequisites': ['Trusted DNS/time/CA and existing FreeIPA server',
                              'Review broad rules such as allow_all; never change them automatically',
                              'Verify client sudo provider supports SSSD; HBAC alone does not grant commands'],
            'retirement_order': ['Revoke host-scoped access and review live sessions/caches',
                                 'Disable host principal and review DNS/certificates',
                                 'Verify deny results; retain groups used by other hosts',
                                 'Separately confirm the exact VM destroy request']}


def handoff(spec, vm):
    validate(spec)
    if spec['vmid'] is None:
        raise IdentityError('Lifecycle handoff requires VM context')
    if not isinstance(vm, dict) or vm.get('action') != 'create' or not isinstance(vm.get('name'), str):
        raise IdentityError('Require a lifecycle create request')
    address = ipaddress.IPv4Interface(vm['address'])
    if (type(vm.get('vmid')) is not int or vm['vmid'] != spec['vmid'] or vm.get('node') != spec['node']
            or vm.get('name') + '.' + spec['directory']['domain'] != spec['fqdn']
            or vm.get('domain') != spec['directory']['domain']
            or vm.get('cloud_user') != spec['bootstrap_user'] or str(address.ip) != spec['address']):
        raise IdentityError('Lifecycle and identity handoff do not match')
    return {'handoff_matches': True, 'note': 'Checks supplied requests, not live VM or DNS state.'}


def hbac_decision(text, returncode):
    decisions = re.findall(r'^\s*Access granted:\s*(True|False)\s*$', text, flags=re.MULTILINE)
    if len(decisions) != 1 or returncode not in (0, 1) or (decisions[0] == 'True' and returncode != 0):
        raise IdentityError('HBAC command did not return one authoritative decision')
    return decisions[0] == 'True'


def verify_hbac(spec, records):
    expected = {(p['user'], p['service']): p['expected'] for p in plan(spec)['hbac_probes']}
    if not isinstance(records, list):
        raise IdentityError('HBAC evidence must be a list')
    seen = set()
    for record in records:
        exact(record, ['user', 'service', 'stdout', 'stderr', 'rc'])
        account(record['user'])
        if record['service'] not in ('sshd', 'sudo'):
            raise IdentityError('Unknown service')
        key = (record['user'], record['service'])
        if key not in expected or key in seen or not isinstance(record['stdout'], str):
            raise IdentityError('Unknown or duplicate HBAC probe')
        if record['stderr'] != '' or type(record['rc']) is not int:
            raise IdentityError('Probe errors are not evidence of access denial')
        if hbac_decision(record['stdout'], record['rc']) is not expected[key]:
            raise IdentityError('HBAC decision does not match expected positive/negative policy')
        seen.add(key)
    if seen != set(expected):
        raise IdentityError('Incomplete HBAC probe matrix')
    return {'hbac_records_match': True, 'probes_checked': len(seen),
            'note': 'HBAC simulation is not an SSH login or sudo command test.'}


def verify_retirement(spec, evidence):
    validate(spec)
    if spec['vmid'] is None:
        raise IdentityError('VM retirement records require VM context')
    flags = ['ssh_access_revoked', 'sudo_access_revoked', 'host_memberships_removed',
             'host_principal_disabled', 'sessions_and_caches_reviewed', 'dns_and_certs_reviewed',
             'shared_groups_preserved']
    exact(evidence, ['fqdn', 'vmid', 'node'] + flags)
    if (type(evidence['vmid']) is not int or any(evidence[key] != spec[key] for key in ('fqdn', 'vmid', 'node'))
            or any(evidence[key] is not True for key in flags)):
        raise IdentityError('Retirement identity or required evidence is incomplete')
    return {'retirement_record_complete': True, 'vm_deletion_authorized': False,
            'note': 'Supplied records are not attestation; lifecycle destroy needs independent live guards.'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['plan', 'check-handoff', 'check-retirement', 'check-hbac'])
    parser.add_argument('--spec', type=Path, required=True)
    parser.add_argument('--vm-spec', type=Path)
    parser.add_argument('--evidence', type=Path)
    args = parser.parse_args(argv)
    try:
        spec = json.loads(args.spec.read_text())
        if args.command == 'plan':
            result = plan(spec)
        elif args.command == 'check-handoff':
            result = handoff(spec, json.loads(args.vm_spec.read_text()))
        elif args.command == 'check-retirement':
            result = verify_retirement(spec, json.loads(args.evidence.read_text()))
        else:
            result = verify_hbac(spec, json.loads(args.evidence.read_text()))
        print(json.dumps(result, indent=2))
        return 0
    except (IdentityError, OSError, ValueError, TypeError, KeyError, AttributeError):
        print('Identity check failed: validate inputs and required evidence; no changes applied.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
