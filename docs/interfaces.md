# Implemented interfaces

This document explains the functions and file formats behind our logging experiment. The [README](../README.md) introduces the project, while this page gives the details needed to inspect the code or extend it. Function signatures and actual code take precedence over this description.

Our trusted-store requirements are **deployment assumptions**, not proof that the prototype enforces separate access controls.

## Records and serialization

Each log entry is one JSON object on one line, or JSONL. The verifier requires exactly eight fields:

| Field | What the verifier requires |
|---|---|
| `log_id` | A string consistent across the file. Mode D also checks an independently supplied identity. |
| `seq` | An integer, not a boolean, beginning at zero and increasing by one in file order. |
| `timestamp` | Valid UTC date and time using `YYYY-MM-DDTHH:MM:SS[.fraction]Z` or the equivalent `+00:00` ending. |
| `event_type` | A string. There is no event-type enumeration or proof that an event occurred. |
| `details` | A JSON object. Mode A accepts finite floats, but cryptographic modes require canonical values. |
| `key_id` | `null` in Modes A/B, or a safe historical-key identifier in Modes C/D. |
| `prev_tag` | `null` in A, otherwise 64 lowercase hexadecimal characters. The first chained record uses a public tag of 64 zeroes. |
| `tag` | `null` in A, otherwise 64 lowercase hexadecimal characters. This field is excluded from its own digest input. |

The strict verifier checks JSONL lines individually. It rejects blank or malformed lines, invalid UTF-8, duplicate keys at any nesting level, missing or extra fields, invalid types, and incorrectly formed tags. It checks actual calendar/time validity, but not whether a timestamp is truthful or chronological. Other ISO 8601 variants, offsets other than UTC, and leap seconds are outside the supported profile.

### Canonical representation

`canonical_bytes(record: LogRecord) -> bytes` includes the fields `log_id`, `seq`, `timestamp`, `event_type`, `details`, `key_id`, and `prev_tag`. It sorts object keys, uses fixed JSON separators, escapes non-ASCII characters, and encodes the result in UTF-8. Signed payloads permit strings, integers, booleans, nulls, lists, and objects with string keys. They reject floats and unsupported values.

The tag is not included in the data used to calculate that same tag.

Two related helpers have different purposes:

- `record_to_jsonl(record) -> str` serializes a record including its tag but does not append the newline.
- `jsonl_to_record(line) -> LogRecord` is a convenience decoder, **not the strict verification boundary**. It does not independently enforce all duplicate-key and schema checks.

The `LogRecord` dataclass defines record fields. Instantiating it does not establish that a stored log has passed verification.

## Event generator and loggers

`generate_events(count=50, seed=42)` yields `(timestamp, event_type, details)` tuples. A seed produces the same synthetic input events, but does not determine secret HMAC keys. The generator requires at least four events. In the 50-event, seed-42 experiment, the `payroll.db` export is at zero-based sequence 25.

The constructors are:

```python
PlaintextLogger(log_id, path)
HashChainLogger(log_id, path)
HMACChainLogger(log_id, path, key_id, key_store=None, key=None)
HMACCheckpointLogger(log_id, path, key_id, checkpoint_store,
                     key_store=None, key=None, checkpoint_interval=1)
```

All four loggers expose `append(timestamp, event_type, details) -> LogRecord`. They refuse to continue a nonempty existing log because restarting from sequence zero would corrupt that history.

Modes C and D load protected key material through `keyring.load_key`. Key bytes can also be supplied directly for local API testing, but the experiment uses persisted keys. `switch_key(new_key_id, key=None)` changes the key for future records without restarting the hash chain or rewriting historical records. Keys must be at least 32 bytes.

Mode D writes a log entry and then publishes its checkpoint. Its logger accepts configurable checkpoint intervals, but the **current Mode D verifier and experiment require interval 1**, or one checkpoint for every record. Sparse histories are not accepted as complete coverage.

## Verifier APIs

```python
verify_plaintext(path: Path) -> VerificationResult
verify_hash_chain(path: Path) -> VerificationResult
verify_hmac_chain(path: Path, key_store: Path) -> VerificationResult
verify_hmac_checkpoint(path: Path, key_store: Path,
                       checkpoint_store: Path, *,
                       expected_log_id: str) -> VerificationResult
```

The shared verifier in `verifier.py` checks file structure, record identity, and sequence position. Modes B through D also validate previous-tag linkage and recompute the stored digest. For HMAC modes, the verifier loads the key identified by each record's validated `key_id` and uses `hmac.compare_digest` to compare tags.

The verifier's **mode and trusted store locations come from the caller**, not from the stored log. Mode D's `expected_log_id` also comes from trusted configuration.

Mode C can authenticate records but has no independent expected end-of-log reference. Mode D compares each record with its corresponding trusted checkpoint. If the log ends before the checkpoint history, the missing expected records are detected. The checkpoint list must be nonempty, valid, and consecutive from sequence zero.

### What VerificationResult means

| Field | Description |
|---|---|
| `mode` | Mode selected by the caller. |
| `log_id` | First valid record's identity when available; Mode D uses the independently supplied expected identity. |
| `total_records` | Physical lines examined, including an invalid line; missing lines do not add to this count. |
| `valid` | Whether the selected checks passed under the documented assumptions. |
| `first_bad_seq` | Expected zero-based position of the first invalid or missing record, when identified. |
| `error` | Reason for a rejected record or missing expected entry; `None` on success. |

Malformed records, incorrect digest/linkage values, and mismatches against well-formed checkpoints return `valid=False`. Missing or invalid trusted key/checkpoint material instead raises a `RuntimeError` beginning with `cannot verify:`. The experiment reports relevant dependency failures as `CANNOT_VERIFY`, not as successful attack detections. Other unexpected exceptions may propagate.

Modes A, B, and C propagate missing-file errors. Mode D returns an invalid verification result for a missing log after loading trusted checkpoints. An existing empty file can pass A/B/C. Mode D requires a nonempty trusted checkpoint history and an expected log identity; a missing or incomplete history cannot establish completeness.

**Verification is not a lock or filesystem snapshot.** The result describes the input as read. This code cannot guarantee a storage attacker will not change a writable file before or after verification.

## Attack functions

The implemented helpers are:

```python
modify_record(path: Path, target_seq: int, new_details: dict) -> Path
delete_record(path: Path, target_seq: int) -> Path
reorder_records(path: Path, seq_a: int, seq_b: int) -> Path
truncate_log(path: Path, keep_count: int) -> Path
repair_sequences(path: Path) -> Path
rebuild_hash_chain(path: Path) -> Path
```

Each helper creates a **new sibling artifact** rather than modifying the original. An existing destination or symlink causes an error rather than an overwrite.

Modification, deletion, and reordering identify the target by its stored sequence label, not its physical line position. Modification replaces the full `details` object. Reordering swaps two distinct records. Truncation keeps the requested number of physical records, from zero to the original record count inclusive.

The four basic attacks preserve the existing labels and authentication tags. `repair_sequences` can renumber A/B records, while `rebuild_hash_chain` rebuilds Mode B's public sequence numbers, previous-tag values, and SHA-256 digests from genesis. These reconstruction helpers do not forge HMACs and reject HMAC-labelled input.

The attack parser rejects ambiguous or malformed input, including duplicate sequence labels, mixed log identities, and mixed mechanism families. It intentionally allows gaps or reordered labels so that repair operations can process previously attacked files. These helpers do not independently authenticate input records.

Output JSON is reformatted using the shared serializer. Returning a path only establishes that the transformation was written. It does not mean the resulting log evaded detection. I/O errors may leave incomplete output artifacts.

Full-log fabrication is not an implemented attack operation and is not among the four strategies evaluated in the experiment.

## Experiment runner and CLI

The experiment entry point is `run_experiment(*, output_dir=Path("experiment-results"), event_count=50, seed=42)`. It returns the report dictionary also exported to `results.json`. `render_matrix(report) -> str` formats the recorded outcomes.

The only implemented CLI subcommand is:

```sh
tamperlog experiment --output-dir /tmp/tamperlog-experiments --event-count 50 --seed 42
```

Other operations are available through their Python functions, not through separate `generate`, `verify`, `attack`, or `keys` commands.

The runner generates one event stream, writes and verifies four untouched baselines, and stages 16 independently attacked copies. It checks that each transformation occurred, verifies the attacked artifact, and rechecks the untouched control. For Mode D, it also compares a hash of the trusted checkpoint history before and after each case. Results include run parameters, attack targets, verifier results, positions, artifact hashes, and source/runtime fingerprints.

| Status | Meaning |
|---|---|
| `DETECTED` | The attack took effect, verification rejected the altered log, and controls remained valid. |
| `MISSED` | The attack took effect, verification accepted the altered log, and controls remained valid. |
| `CANNOT_VERIFY` | A required dependency or trustworthy control comparison was unavailable. |
| `BLOCKED` | A baseline or prerequisite prevented the case from running. |
| `ERROR` | An execution, protocol, or evidence problem prevented a reliable outcome. |

A successful CLI exit means a report was produced, not necessarily that all 16 cases ran successfully. Inspect `results.json`. See [Experiments](experiments.md) and [Reproduction](reproduction.md) for the method and recorded results.

## Key and checkpoint persistence

Key and checkpoint files are trusted dependencies. Their presence in separate directories is **not** sufficient protection unless the operator enforces access controls that exclude the storage attacker.

### Keys

| Function | Implemented behavior |
|---|---|
| `generate_key(key_id, store_path) -> None` | Creates 32 random key bytes in a new file, without replacing an existing key. |
| `load_key(key_id, store_path) -> bytes` | Returns the exact key bytes. A missing key raises `KeyError`; invalid stored bytes cause an error. It never substitutes a new or current key. |
| `rotate_key(new_key_id, store_path) -> str` | Creates a new key for later records, keeping historical keys available. |
| `list_keys(store_path) -> list[str]` | Lists identifiers of existing stored key files. |

New key-store directories request POSIX permissions `0700`, and new key files request `0600`. Existing directory permissions are not automatically changed. POSIX permissions do not configure Windows ACLs.

### Checkpoints

A `Checkpoint` contains `log_id`, `seq`, and `tag`. Its filename is `<log_id>_cp_<seq>.json`.

| Function | Implemented behavior |
|---|---|
| `create_checkpoint(log_id, seq, tag, store_path) -> Checkpoint` | Writes and flushes a temporary checkpoint, then publishes it with a non-replacing hard link. A checkpoint with conflicting contents cannot replace the existing record. |
| `load_checkpoints(log_id, store_path) -> list[Checkpoint]` | Validates matching checkpoint files and returns their contents sorted numerically by sequence. Invalid matching entries are not silently skipped. |

Checkpoint publication requires same-directory hard-link support. It prevents conflicting replacement but does not guarantee directory-entry durability after a power failure. The loader returns an in-memory list, **not a locked or atomic snapshot**. The current verifier relies on the trusted checkpoint store remaining complete and current.

Trusted-store identifiers must contain 1 to 128 ASCII characters. The first character must be alphanumeric, and the rest may use letters, digits, underscores, or hyphens. Dots, path separators, whitespace, Unicode aliases, and Windows device names such as `CON`, `PRN`, `COM1`, and `LPT1` are rejected. Ordinary logger string parameters do not independently enforce every trusted-store naming restriction.

## What remains outside this interface

We have not implemented an independently trusted checkpoint freshness marker, a fully transactional write between each log record and its checkpoint, store snapshot locking, or multiwriter logging. Matching older log and checkpoint histories can pass if trusted-state freshness is compromised.

The verifier has no explicit file-size, line-size, payload-depth, CPU, or memory limits. It does not establish event truth, confidentiality, or that an event was logged in the first place. Those constraints are important if adapting the prototype beyond this course experiment.

See [Threat Model](threat-model.md) for the security assumptions that determine which conclusions are justified.
