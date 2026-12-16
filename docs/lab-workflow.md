# Enrollment and access verification in a dedicated lab

## Prerequisites and operator boundaries

Provide an existing FreeIPA deployment, working DNS forward/reverse records,
synchronized clocks and a trusted CA certificate. This repo does not build a
server, create DNS records or set up AD trust. Copy the synthetic inventory and
manifest into ignored `local/`, and change them only for infrastructure you own.

The client profile is Ubuntu 26.04 with systemd, Python, sudo bootstrap access
and a verified static FQDN/IP. Obtain the client machine ID through a trusted
console and trust its SSH key out of band. Preserve a working local break-glass
account/console before changing identity/PAM. Do not use a golden template that
is already joined: clones must not inherit a host keytab or enrollment state.

Pre-stage the correct IPA CA at `/run/identity-lab/ipa-ca.crt` and put its
independently verified SHA256 in the manifest. A matching checksum does not
authenticate a CA obtained over an untrusted channel. Check the domain/realm
association with the directory administrator; the client installer trusts the
explicit CA file. The all-zero example hash cannot authorize enrollment.

## Explicit enrollment

Have the administrator pre-register this exact lab FQDN and issue a host-bound
one-time enrollment password. Store it only as `identity_enrollment_otp` in a
protected Ansible Vault file under ignored local/, or an approved secret source.
Use `ansible-vault create local/enrollment.vault.yml`; do not pass the plaintext
secret as a shell argument. The manifest schema rejects credential fields.

```bash
.venv/bin/ansible-playbook -i local/hosts.ini playbooks/client.yml \
  --limit lab-web-01.lab.example.com \
  -e identity_spec_file=/absolute/path/to/local/identity.json \
  -e identity_mode=enroll -e identity_allow_client_access=true \
  -e identity_confirmation=ENROLL-lab-web-01.lab.example.com \
  -e identity_expected_machine_id=REPLACE_WITH_TRUSTED_32_HEX_ID \
  -e @local/enrollment.vault.yml --ask-vault-pass
```

The opt-in, single-target, exact confirmation and machine ID are required. Before
package/config changes, the client facts must match the expected FQDN/IP and OS;
existing IPA config/keytab/SSSD config is refused rather than force-adopted. Time
must already be synchronized and the CA bytes must match the non-placeholder pin.
Package installation has a bounded apt lock wait; it is not a full system upgrade.

Enrollment uses `ipa-client-install` with the host OTP and explicit server/domain/
realm/CA. It does not set `--force`, `--force-join` or `--permit`. `--no-ntp`,
`--no-ssh` and `--no-sshd` avoid replacing those existing policies. NSS/PAM/SSSD and
Kerberos changes are still intrinsic to enrollment; no automatic rollback is promised.

**Credential limitation:** `no_log` suppresses Ansible output, but the native
installer OTP argument can be visible to sufficiently privileged client-side
process inspection. Use a short-lived, host-bound OTP on a trusted disposable
client, never a reusable directory administrator password. If that exposure is
unacceptable, stop and design a separately reviewed enrollment transport; this
repo does not claim process-list secrecy or implement PKINIT.

After joining, the playbook checks configured domain/realm, SSSD config/service
and authenticates the host principal via its keytab. Its transient ticket cache
is isolated under /run and removed in an always block. It never clears an
operator's default cache. Repeat these checks with `identity_mode=verify` and
`VERIFY-FQDN` confirmation; reenrollment is deliberately not an idempotent no-op.

If installation partially succeeds, inspect guest logs and server host/key state
through the console. Do not blindly retry, uninstall or delete the host. Obtain
a fresh OTP only after explicit recovery review. Avoid automatic config removal
or global `kdestroy`, which could affect unrelated operator sessions.

## Apply the planned directory policy manually

Generate and review `identity_access plan` first. A directory administrator then
creates or verifies the project-owned objects through approved FreeIPA tooling:

1. A POSIX user group and hostgroup, with actual reviewed members and the exact
   host added to the hostgroup. Positive/negative test users must exist; a missing
   account or lookup error is not proof of intended access denial.
2. An HBAC rule binding that group **and hostgroup** to `sshd` and `sudo` only.
3. A sudo rule binding the same group/hostgroup to `/usr/bin/id` as root, without
   a passwordless option. No all-users/all-hosts/all-commands category is planned.
4. If AD mapping is requested, verify an existing trust and SID/name resolution;
   place the trusted AD group in the external IPA group, then nest that external
   group into the POSIX group. This is a planned mapping, not implemented AD automation.

Do not overwrite shared policy objects. Review all enabled rules, especially the
default broad `allow_all` HBAC rule. It can make a negative test unexpectedly
pass. Disabling a broad rule is a separate approved administrator action after
break-glass checks, never an automatic step in this repository.

This repo has **no directory-write adapter**. Administrator steps are not counted
as automated or verified grants. A future adapter needs authoritative readback,
ownership/collision handling, partial-failure recovery and dedicated lab tests.

## Read authoritative global HBAC results

On a trusted administration host matching the configured IPA server, prepare a
private FILE Kerberos cache with the least privileges needed for HBAC simulation.
Acquire the ticket interactively/through an approved mechanism outside these
playbooks; no reusable admin password is embedded in code or passed on argv.

```bash
.venv/bin/ansible-playbook -i local/hosts.ini playbooks/verify-hbac.yml \
  -e identity_spec_file=/absolute/path/to/local/identity.json \
  -e identity_allow_hbac_read=true \
  -e identity_confirmation=HBAC-lab-web-01.lab.example.com \
  -e identity_admin_ccache=/run/user/1000/identity-lab.ccache
```

The remote login must own/access that cache and have `ipa`/`klist` installed.
The playbook only reads server policy. It tests **all enabled rules**, not merely
the new rule. Every expected user/service pair must return exactly one matching
decision; command errors, stderr, incomplete matrices and duplicate records fail
closed. Local transient evidence is removed; the operator's existing cache is
neither modified nor destroyed.

## Real client SSH and sudo checks remain separate

HBAC simulation is not authentication or a sudo-command evaluator. On the actual
client, verify NSS/SSSD resolves each user/group and the intended supplementary
memberships. Establish a separately reviewed SSH authentication method: this
playbook intentionally does not install an AuthorizedKeysCommand or enable
password/GSSAPI SSH login. Inspect effective `sshd -T` and PAM policy.

Verify the installed sudo provider consults SSSD's sudo source. Ubuntu 26.04's
sudo provider differs from older Ubuntu releases; inspect the actual binary and
NSS/PAM behavior. Do not switch sudo providers before SSSD/console recovery are
ready, and do not add local NOPASSWD/ALL as a workaround. Any provider switch is
a separate reviewed lab step, not performed by these playbooks.

Perform an allowed SSH login and permitted `sudo /usr/bin/id` with appropriate
authentication. Verify the denied user cannot SSH and cannot gain the sudo
capability through another rule. Test a command outside the allowed set too.
Record sanitized outcomes only after real execution; cached credentials, offline
rules and existing sessions need explicit review during revocation.

## References

- [FreeIPA client installer manual](https://github.com/freeipa/freeipa/blob/master/client/man/ipa-client-install.1): enrollment, host-bound OTP, trusted CA and configuration changes.
- [FreeIPA client installation workshop](https://github.com/freeipa/freeipa/blob/master/doc/workshop/2-client-install.rst): enrollment and HBAC boundary.
- [Red Hat HBAC documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_identity_management/configuring-host-based-access-control-rules_configuring-and-managing-idm): global policy testing.
