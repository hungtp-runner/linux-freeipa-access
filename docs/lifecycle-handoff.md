# Independent lifecycle handoff and retirement

No repository imports, installs or executes the other. Use any existing Linux
host; Proxmox metadata is optional workflow context, not guest identity attestation.
The example contract intentionally matches the sibling lifecycle create fixture.
For non-Proxmox hosts, set both `vmid` and `node` to `null`. Policy/enrollment
remain available; VM-specific handoff and retirement-record checks refuse that context.

| Field | Lifecycle request | Identity manifest |
| --- | --- | --- |
| VM identity | node + vmid | node + vmid |
| Host identity | name + domain | fqdn |
| Network | IPv4 part of address/CIDR | address |
| Bootstrap SSH account | cloud_user | bootstrap_user |
| Enrollment secrets | Not in request | Not in manifest; separate protected input |

```bash
python3 -m identity_access check-handoff --spec local/identity.json --vm-spec local/create.json
```

This verifies the supplied request values only. It does not check the live VM,
SSH key, DNS ownership or machine ID. The lifecycle tool still performs its own
API identity/tag/protection checks. The identity playbook separately requires
trusted SSH and observed machine ID/FQDN/IP before guest changes.

Provisioning order: prepare a clean cloud-init template → create/boot VM → verify
SSH/DNS/time/CA → enroll → administrator applies scoped policy → verify global
HBAC → verify real SSH/sudo. Templates must never contain a joined host keytab.
This sequence is a contract/runbook, **not an implemented end-to-end orchestrator**.

## Retire identity before destroying a VM

The lifecycle destroy command does **not** consult this repository or enforce an
identity cleanup gate. An operator/orchestrator must impose this ordering:

1. Resolve the exact node/VMID/name/FQDN and current guest identity; account for
   VMID reuse and stale inventory. Preserve console/break-glass access as needed.
2. Revoke this host's scoped HBAC/sudo/hostgroup associations through approved
   admin tooling. Do not delete a shared project group, trusted AD group or
   policy used by another VM, and do not remove shared users merely to retire a host.
3. Review/terminate relevant active sessions and address cached/offline SSSD/sudo
   access. Removing an LDAP membership does not instantly invalidate every session.
4. Disable/revoke the host principal/key material as appropriate; review host
   certificates and DNS records. Disabling is not the same as permanently deleting
   an identity record, and the correct retention decision is environment-specific.
5. Verify real deny results and record cleanup evidence. Only then independently
   revalidate and confirm lifecycle deletion. An unavailable guest still needs
   explicit directory-side cleanup; do not skip it because SSH is gone.

`check-retirement --spec ... --evidence ...` checks a supplied record with the
exact fqdn/vmid/node and these strictly boolean fields set to true:

```text
ssh_access_revoked
sudo_access_revoked
host_memberships_removed
host_principal_disabled
sessions_and_caches_reviewed
dns_and_certs_reviewed
shared_groups_preserved
```

A complete record still returns `vm_deletion_authorized=false`. It is not signed
attestation, proof of revocation or a bypass for the lifecycle tool. This repo
does not run directory revocation, host deletion, client uninstall or VM destroy.
