# Linux FreeIPA Access

An independent portfolio for planning host-scoped Linux identity/access policy,
explicitly enrolling a disposable Ubuntu 26.04 client and reading authoritative
FreeIPA HBAC decisions. It does not require Proxmox or another portfolio package.
Company inventory, credentials, account conventions and history are not copied.

## Implemented scope

| Component | Implementation | Verification boundary |
| --- | --- | --- |
| Policy | Offline desired-state plan: POSIX group, hostgroup, scoped HBAC and limited sudo | Does not create/change directory objects |
| Client | Guarded enroll/verify Ansible playbook using host-bound OTP and pinned CA | Syntax and refusal guards tested; live enrollment pending |
| HBAC | Read-only server probes for allowed/denied users on sshd and sudo | Parser/guard checks tested; real server decisions pending |
| AD | Optional external-group to POSIX-group mapping in the plan | Existing AD trust required; no AD/trust creation or live test |
| Lifecycle handoff | Offline request matching and retirement-record checks | No orchestration or authorization of VM destroy |

Policy application is a **separate administrator step**, not an implemented
directory-write adapter. Passing HBAC simulation does not establish real SSH
authentication, SSSD cache behavior or authorization to execute a sudo command.

## Flow

```mermaid
flowchart LR
  Host[Existing Linux host / optional VM lifecycle] --> Handoff[Check FQDN, IP, node, VMID and bootstrap user]
  Handoff --> Preflight[Trusted SSH + machine ID + DNS/time/CA]
  Preflight --> Enroll[Explicit client enroll / host-bound OTP]
  Plan[Offline scoped access plan] --> Admin[Administrator applies policy in lab]
  Enroll --> Verify[Host ticket + SSSD checks]
  Admin --> HBAC[Global positive and negative HBAC probes]
  Verify --> Login[Manual real SSH and sudo checks]
  HBAC --> Login
  Login --> Retire[Host-scoped revoke + sessions/caches + principal/DNS review]
  Retire --> Destroy[Separately guarded VM deletion, if applicable]
```

## Offline quick start

The Python checks use only the standard library, Python 3.10+:

```bash
python3 -m unittest discover -s tests -v
python3 -m identity_access plan --spec examples/identity.json
python3 -m identity_access check-handoff --spec examples/identity.json --vm-spec examples/lifecycle-create.json
```

Examples use documentation IPs and synthetic users. The all-zero CA hash is a
deliberate **placeholder**, not a trusted certificate; enrollment refuses it.
No password, OTP or token belongs in an identity manifest.
For hosts outside Proxmox, set both `vmid` and `node` to `null`; enrollment and
policy planning do not need synthetic Proxmox identifiers.

Optional controller: Python 3.12+ and pinned Ansible Core 2.21.7:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-ansible.txt
.venv/bin/ansible-playbook playbooks/plan.yml
.venv/bin/ansible-playbook playbooks/plan.yml --check
PATH="$PWD/.venv/bin:$PATH" .venv/bin/python -m unittest discover -s tests -v
```

The default playbook is offline with `changed=0`. Optional live playbooks are
disabled by default and reject check mode before connecting. They never create
an IPA server/AD trust, reset a hostname, force-rejoin a client, switch sudo
providers, rewrite `/etc/resolv.conf`, force-stop a VM or destroy directory/VM objects.

## Lab workflows

Read [enrollment and policy steps](docs/lab-workflow.md) before any live operation.
Use a fresh, disposable client with console access and a reviewed rollback plan.
The installer changes Kerberos/NSS/PAM/SSSD state; it is not an atomic operation.

The sudo example deliberately permits only `/usr/bin/id` as root on the project
hostgroup, with password authentication. It is not a NOPASSWD/ALL admin rule.
Ubuntu 26.04 sudo-provider/SSSD compatibility must be checked separately after
join; this repo does not automatically change sudo/PAM to make a test green.

For optional integration with [proxmox-vm-lifecycle](https://github.com/hungtp-runner/proxmox-vm-lifecycle),
see the [handoff and retirement contract](docs/lifecycle-handoff.md). Both repos
are independent; create/resize/delete currently do **not** invoke this workflow.

See [verification](docs/verification.md), [security](SECURITY.md) and the
[sanitized source context](docs/source-context.md). No live enrollment, access
grant/revocation or directory integration has been demonstrated by these offline checks.

## Author

Tran Phu Hung · [hungtp-runner](https://github.com/hungtp-runner)
