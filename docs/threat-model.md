# Threat model

Our project asks whether an investigator can detect changes to an audit log after someone with storage access tampers with it. The scenario is a synthetic, unauthorized export of `payroll.db`. The attacker wants to change the stored evidence so the export is less apparent or the recorded history is misleading.

## What the attacker controls

We model an attacker who has compromised the **log-storage account**. That account can alter the records already saved to disk, but it does not control the trusted components that created and verify them.

| The attacker can | The attacker cannot |
|---|---|
| Read stored log files | Read secret HMAC keys |
| Modify record contents | Modify trusted checkpoints |
| Delete individual records | Control the trusted logger |
| Reorder records | Change verifier code or trusted configuration |
| Truncate the end of a log | |
| Replace or rewrite a stored log | |

This boundary is deliberate. An insider who also has access to the HMAC keys, checkpoint store, or verification service would represent a stronger attacker than the one tested here.

The experiment implements four specific transformations: **modify, delete, reorder, and truncate**. Full-log fabrication is not implemented as a separate attack, although replacing a stored log remains within the attacker's stated capabilities.

## What we need to trust

For Modes C and D, the secret keys must be unavailable to the attacker. Mode D also requires:

- A protected checkpoint history covering every expected record.
- A complete, current, stable view of those checkpoints during verification.
- An expected log identity supplied independently of the attacker-controlled file.
- A trusted logger and verifier, with appropriate separation from the compromised storage account.

Our prototype places keys, checkpoints, and logs in different directories. **That does not, by itself, establish independent access controls.** A real deployment would need to ensure that the compromised account could not read key material or modify checkpoint history.

The model also assumes there is no attacker action in the interval between writing a log entry and publishing its checkpoint. The implementation does not provide an atomic transaction across those two writes.

## What each security mechanism addresses

- **Mode A:** Checks structure and sequence numbers, but does not establish cryptographic integrity.
- **Mode B:** Detects changes when public SHA-256 links are left unrepaired. An attacker able to rebuild the chain can still make altered evidence pass.
- **Mode C:** Uses HMAC to authenticate stored record contents and links under a protected secret key. It can still accept an authentic prefix after the end of the log is removed.
- **Mode D:** Adds independently trusted per-record checkpoints. With complete, current history, it can identify records missing from the end of the file as well as the other tested changes.

Our conclusions apply to these mechanisms, this attacker model, and the attack strategies actually executed.

## Limits we do not claim to solve

The system does **not** protect the confidentiality of log contents, prove that an event was logged in the first place, or establish that an event or timestamp reflects what really happened.

Compromise of the HMAC keys or trusted checkpoint history is outside the tested model. So is full administrative control of the logger, verifier, or key storage.

Mode D does not currently have an independent freshness marker. If an attacker could supply matching older versions of both the log and checkpoint history, that rollback might pass verification. The checkpoint loader also does not lock the store or guarantee an atomic snapshot while another process writes to it.

Checkpoint publication prevents conflicting replacement of an existing checkpoint, but this is not a complete multiwriter or crash-safe transaction protocol. A crash or power loss can leave incomplete files or state, and a successful file flush does not guarantee that directory updates are durable. On Windows, the POSIX creation modes used in the prototype do not establish ACL protection.

These boundaries are part of the result, not details to overlook. They explain what Mode D demonstrated and what would still need engineering work before a real deployment.
