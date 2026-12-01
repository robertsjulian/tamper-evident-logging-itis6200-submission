# System architecture

Our project compares four ways to preserve the integrity of an audit log. All four modes process the same generated events, but each protects the stored record history differently. The purpose is to show which changes a verifier can identify, and where an attacker can still make the evidence appear valid.

## Components and responsibilities

| Component | Source | Role |
|---|---|---|
| Synthetic events | `events.py` | Lucas generates the common, reproducible input. |
| Record format | `schema.py` and `serialization.py` | Shared schema and Lucas's canonical serialization keep record contents consistent. |
| Four loggers | `loggers.py` | Lucas implements the loggers and connects Mode D to Ashton's checkpoint mechanism. |
| Key management | `keyring.py` | Ashton generates, stores, and retains historical HMAC keys. |
| Checkpoint storage | `checkpoints.py` | Ashton provides the separate checkpoint history used by Mode D. |
| Attack operations | `attacks.py` | Julian creates altered copies without accessing keys or checkpoints. |
| Verification | `verifier.py` | Julian validates records using the selected mode and its trusted dependencies. |
| Experiment and CLI | `experiment.py` and `cli.py` | Julian's runner coordinates the comparisons, with team integration and review. |

We separate **attacker-writable log files** from the **trusted key and checkpoint stores**. That is the central boundary in our threat model.

```text
                         shared synthetic events
                                  |
                       four independently configured
                                loggers
                           /                \
                JSONL audit logs       keys / checkpoints
                (attacker-writable)     (trusted stores)
                       |
             independent attack copies
                       |
                mode-specific verifier <--- trusted configuration
                       |                    + required stores
                verified result
                       |
                results.json / matrix.md
```

The same event content is written independently in each mode. Modes A and B do not use secret keys. Modes C and D rely on HMAC key material, and Mode D also publishes one trusted checkpoint per record.

## How an experiment runs

1. Generate one event stream from the requested count and seed.
2. Write a fresh original log for each of Modes A, B, C, and D.
3. Verify each original before applying an attack.
4. Copy the original into a separate workspace for each attack.
5. Apply the modification, deletion, reordering, or truncation, including any sequence or public-hash reconstruction the attacker can perform.
6. Check that the intended alteration actually occurred, then verify the attacked copy.
7. Recheck the untouched original and, for Mode D, the checkpoint history before classifying the outcome.

This matters because a failed verification is only meaningful if the original log and required trusted data were valid. An unavailable key, corrupted test setup, or failed attack operation is not automatically counted as tampering detection.

## Trust boundaries and limitations

The prototype represents trusted storage using separate directories. **That separation by itself does not enforce independent permissions.** A production deployment would need access controls that prevent the compromised log-storage account from reading keys or modifying checkpoints.

Verification assumes stable captured inputs. The current implementation does not lock files during reads, provide an atomic transaction between log writes and checkpoint publication, or prove that a checkpoint snapshot is the latest one. Mode D therefore relies on a complete, current, protected checkpoint history.

For precise function contracts, see [Interfaces](interfaces.md). The attacker assumptions are explained in [Threat Model](threat-model.md), and the actual experiment procedure is in [Experiments](experiments.md).
