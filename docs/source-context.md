# Source practices and portfolio boundary

The author's operational source includes guest enrollment, FreeIPA policy work,
AD external-group mapping and SSH/sudo troubleshooting. This portfolio is a new,
smaller lab implementation, not a sanitized copy of the complete company stack.
Original accounts, naming conventions, shared admin policies, topology and
credential flows remain in the company repositories.

Practices carried into the design include stable host identity, separation of
HBAC decisions from sudo authorization, external-to-POSIX group mapping, positive
and negative checks, and identity cleanup before VM retirement. Company-specific
all-service HBAC, broad shared sudo and password/shell enrollment are not copied.

AD trust, group creation, authoritative policy writes, existing-host migration,
sudo-provider changes and comprehensive client SSH configuration are not automated
here. Offline tests of this repository are not evidence that these operational
integrations have been deployed or that the entire source workflow is reproduced.
