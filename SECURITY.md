# Security boundaries

Use a dedicated lab with a trusted controller, verified guest SSH keys, console
recovery and scoped administrator privileges. Examples are not company inventory.
The Python CLI performs offline input/record checks only and has no network or
process execution adapter. Supplied evidence is not attestation or authorization.

The optional enrollment playbook changes guest authentication state and consumes
a host-bound OTP. Never give it a reusable directory administrator password.
Protect Vault files, controller memory/temp files and client logs. `no_log`
suppresses Ansible output but does not hide native installer argv from privileged
process inspection. A short-lived OTP still has exposure until consumed; do not
claim process-list secrecy. Use a separately reviewed enrollment mechanism if
this risk is not acceptable.

The explicit CA pin must come from an independently trusted source. DNS/time/CA
and a non-spoofed guest identity remain prerequisites, not consequences of a plan.
Neither a matching hostname nor a human confirmation is cryptographic identity
attestation. Do not bypass task guards with task-start/tag tricks or untrusted vars.

Enrollment is not atomic. Existing IPA/keytab/SSSD state is refused, not adopted
or force-rejoined. No automatic uninstall, rollback, resolver rewrite, SSH policy
rewrite, sudo provider switch, server policy write, AD trust change or VM delete
is implemented. The installer still changes Kerberos/NSS/PAM/SSSD configuration;
keep a console and inspect partial failures before retrying.

Client verification uses a private transient host-ticket cache and removes only
that cache. HBAC reads use the operator's explicitly selected, pre-authenticated
FILE cache without modifying/destroying it. Do not use an unrelated default admin
cache or log secret-bearing command output/evidence. Temporary controller records
are removed during normal cleanup; process termination may require manual review.

HBAC, sudo command authorization, SSH authentication and live sessions/caches are
different controls. A group membership or positive hbactest is not sufficient
proof of access correctness. Test both allowed and denied users against all
enabled rules and actual client behavior. Never disable global/shared policies
or delete shared groups automatically to make a test pass.

No production security assessment, server/AD installation, complete deprovisioning
or end-to-end identity lifecycle is claimed. Avoid public release of real CA
files, keytabs, tickets, OTPs, topology or identifiable access records.
