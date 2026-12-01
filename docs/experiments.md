# Experiment methodology

We wanted the comparison to reflect what the code actually does, rather than assign results based on the logging mode. Each test writes a real JSONL log, applies a specific change to an isolated copy, and invokes the verifier. Modes C and D use persisted HMAC keys, while Mode D also reads its trusted checkpoints. There are no fallback keys or mocked verification results in the experiment.

## Running an experiment

After installing the project, run:

```sh
tamperlog experiment --output-dir /tmp/tamperlog-experiments --event-count 50 --seed 42
```

Or run the same command from an uninstalled checkout:

```sh
PYTHONPATH=src python3 -m tamperlog.cli experiment --output-dir /tmp/tamperlog-experiments --event-count 50 --seed 42
```

Defaults are 50 events, seed 42, and an `experiment-results` output directory. Event counts must be integers of at least 4. The Python API, `run_experiment(*, output_dir=Path("experiment-results"), event_count=50, seed=42)`, returns the dictionary written to `results.json`.

Every run creates its own `run-*` directory. Existing run directories and files are not reused. The generated events and attack targets are reproducible from the seed; the HMAC keys are generated independently with cryptographic randomness. Therefore, keyed tags and file hashes can differ between runs even when the outcome matrix is the same.

A successful CLI exit means the report was exported. **It does not mean every experiment case succeeded.** Review the results and control status in `results.json`.

## What we compare

The 50-event, seed-42 stream contains a single `DATA_EXPORT` event for `payroll.db` at zero-based sequence 25. We use that event as the common target.

| Attack | Change made |
|---|---|
| **Modify** | Change the export filename to `reports/q3.xlsx`, keeping its other details. |
| **Delete** | Remove the export record. |
| **Reorder** | Swap the export with the next event; the export is still present. |
| **Truncate** | Keep sequences 0 through 24 and remove the export and everything after it. |

The attack methods are adapted to each logging mode:

- **Mode A:** Repair sequence numbers after deletion and reordering so the altered file remains structurally plausible.
- **Mode B:** Rebuild the public sequence, previous-tag links, and SHA-256 digests after every attack.
- **Modes C and D:** Preserve the existing authentication tags and stored sequence labels. The attacker cannot obtain the HMAC keys or update trusted checkpoints under our threat model.

These are deliberate attacker strategies, not identical byte edits. For example, a missed reordering means the changed chronology passed verification, not that the export was hidden.

## Controls and evidence

We use the following process for each of the 16 mode-and-attack combinations:

1. Generate the same input events for all modes and write a separate original log for each.
2. Verify the untouched log and compare its records and count with the generated event stream. A bad baseline prevents that mode from being scored.
3. Stage a byte-identical copy of the original in a dedicated attack directory.
4. Apply the attack and check the resulting records against the intended change.
5. Verify the modified copy using the correct verifier and trusted configuration.
6. Reverify the untouched control. For Mode D, also compare checkpoint snapshot hashes to confirm the trusted history did not change.
7. Record the outcome, the verification result, the first reported bad position when available, and hashes of relevant artifacts.

The report also records the run parameters, attack targets, runtime details, and source fingerprints. Original evidence is not overwritten by an attack helper.

## How results are classified

| Status | Meaning |
|---|---|
| `DETECTED` | The requested attack happened, the verifier rejected the altered log, and the controls remained valid. |
| `MISSED` | The requested attack happened, but the verifier accepted the altered log with valid controls. |
| `CANNOT_VERIFY` | A required verification dependency or reliable control comparison was unavailable. |
| `BLOCKED` | The baseline or another prerequisite prevented the test from running. |
| `ERROR` | The experiment encountered an execution, I/O, protocol, or evidence-integrity problem. |

Untouched baselines use their own statuses, including `VALID` and `INVALID`. A missing historical key or unavailable checkpoint history does not count as a successful attack detection. Unexpected exceptions also do not become detections by default.

`first_bad_seq` refers to the verifier's reported first bad or missing zero-based position, if one exists. The full record-level details and supporting hashes are saved in `results.json`, while `matrix.md` gives a compact comparison.

## Observed 50-event results

| Attack | A | B | C | D |
|---|---|---|---|---|
| Modify | MISSED | MISSED | DETECTED | DETECTED |
| Delete | MISSED | MISSED | DETECTED | DETECTED |
| Reorder | MISSED | MISSED | DETECTED | DETECTED |
| Truncate | MISSED | MISSED | MISSED | DETECTED |

All four untouched baselines passed. All 16 attacks were applied, and all 16 post-attack controls remained valid in the recorded submission run. That produced **7 detections and 9 misses** for the strategies tested.

The difference between Modes C and D is especially important. Mode C authenticates the surviving records but can accept a truncated prefix. Mode D detects that missing tail by checking against a separately trusted, complete checkpoint history.

See [Reproduction](reproduction.md) for the recorded test environment and validation details.
