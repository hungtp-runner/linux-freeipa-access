# Verification evidence

## Offline checks

Local run on 2026-12-16: 30 tests passed (21 Python policy/evidence checks and
9 real local Ansible negative guard checks), with Python 3.12.3 / Core 2.21.7.
All three playbooks passed syntax checks. The offline plan completed normally
and under check mode with `changed=0`; synthetic lifecycle handoff matched.

The Python suite tests manifest validation, scoped desired policy, optional AD
mapping, request handoff, strict positive/negative HBAC-record classification and
retirement records. No test connects to a directory or executes an installer.

Real local Ansible negative guard tests use synthetic inventory with an invalid
interpreter as a second barrier. They reject disabled/missing opt-in, multiple
targets, wrong confirmation, missing machine ID/cache and check-mode live reads
before remote fact/command execution. They explicitly skip without Ansible on PATH.

Reproduce after installing the optional controller requirements:

```bash
PATH="$PWD/.venv/bin:$PATH" .venv/bin/python -m unittest discover -s tests -v
python3 -m identity_access check-handoff --spec examples/identity.json --vm-spec examples/lifecycle-create.json
.venv/bin/ansible-playbook playbooks/plan.yml
.venv/bin/ansible-playbook playbooks/plan.yml --check
.venv/bin/ansible-playbook -i tests/guard-inventory.ini playbooks/client.yml --syntax-check
.venv/bin/ansible-playbook -i tests/guard-inventory.ini playbooks/verify-hbac.yml --syntax-check
```

## Live behavior: pending

Enrollment, package/provider compatibility, CA trust, DNS/time, KDC host-ticket
authentication, SSSD/PAM, actual global HBAC output, native/AD group resolution,
real SSH/sudo grants/denials and revocation/cache/session effects require a
dedicated lab. No client, IPA server, AD domain or company system was changed
to produce this portfolio. Policy application and retirement are administrator
runbooks, not implemented live adapters. No end-to-end provisioning/deletion claim
or measured production impact follows from passing the offline tests.
