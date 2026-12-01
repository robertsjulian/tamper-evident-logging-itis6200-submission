# Reproducing our results

This guide covers installation, testing, and evidence review for the tamper-evident logging experiment. The four modes write real JSONL logs and verify the resulting files. Modes C and D use stored HMAC keys, and Mode D also verifies trusted checkpoints.

## Requirements

- Python 3.10 or newer.
- A filesystem supporting same-directory hard links for checkpoint publication.
- A writable temporary directory outside the repository for experiment output.

The implementation uses Python's standard library. The development installation includes `pytest`; no presentation interface is required.

## Install and test

From the repository root on macOS or Linux:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pip check
python -m pytest -q -rs
```

To test a regular package installation independently of the source checkout, use a separate environment:

```sh
python3 -m venv /tmp/itis6200-venv
/tmp/itis6200-venv/bin/python -m pip install ".[dev]"
/tmp/itis6200-venv/bin/python -m pip check
mkdir /tmp/itis6200-tests
cp tests/*.py /tmp/itis6200-tests/
cd /tmp
/tmp/itis6200-venv/bin/python -m pytest -q -rs --import-mode=importlib /tmp/itis6200-tests
```

Choose new temporary paths if those directories already exist. Running copied tests outside the checkout checks the installed package without relying on the repository's pytest path configuration.

## Run the experiment

With the editable environment activated, run the standard scenario and a larger comparison:

```sh
OUT=$(mktemp -d /tmp/tamperlog-validation.XXXXXX)
tamperlog experiment --output-dir "$OUT" --event-count 50 --seed 42
tamperlog experiment --output-dir "$OUT" --event-count 1000 --seed 99
```

Each command creates a separate private `run-*` directory containing the event stream, original logs, attack artifacts, `results.json`, and `matrix.md`. The run also generates trusted key and checkpoint files that must remain private.

The seed makes the events and attack targets reproducible. HMAC keys are generated with fresh randomness, so keyed tags and file hashes can differ between runs even when the verification outcomes match.

## Recorded results

On December 1, 2026, the project was tested on macOS with Python 3.13.3 and pytest 9.2.0. The local editable installation completed successfully, and `pip check` reported no broken requirements.

| Validation | Result |
|---|---|
| Full test suite | **485 passed in 3.25 seconds**, 0 failed, 0 skipped |
| Standard experiment | 50 events, seed 42 |
| Larger experiment | 1,000 events, seed 99 |
| Untouched baselines | 4 of 4 valid in each run |
| Applied attacks | 16 of 16 in each run |
| Untouched controls | 16 of 16 valid in each run |
| Outcomes | 7 detected, 9 missed in each run |

Both experiments returned the same matrix:

| Attack | A | B | C | D |
|---|---|---|---|---|
| Modify | MISSED | MISSED | DETECTED | DETECTED |
| Delete | MISSED | MISSED | DETECTED | DETECTED |
| Reorder | MISSED | MISSED | DETECTED | DETECTED |
| Truncate | MISSED | MISSED | MISSED | DETECTED |

We reviewed both exported `results.json` reports, covering **32 attack cases**. Every case recorded a successful attack application and a valid untouched control with the configured event count. None was classified as `BLOCKED`, `CANNOT_VERIFY`, or `ERROR`.

Within each report, the recorded SHA-256 hash of every staged attack input matched its corresponding baseline hash. Mode D's checkpoint snapshot fingerprint remained consistent across its four attacks. Its verifier detected truncation at zero-based sequence 25 in the standard run and 500 in the larger run. Both reports also recorded matching source-file fingerprints.

**Evidence scope:** These are checks of the exported reports and their internal consistency. We did not independently recompute the reported hashes from the original local JSONL and trusted-store files. Those files are needed for a separate byte-level integrity audit.

## Review the evidence

Each `run-*/results.json` includes the configuration, baseline verification results, 16 attack results, untouched controls, first invalid sequence positions, and recorded artifact hashes. When reviewing it, confirm that:

1. All four baselines are `VALID` and each verifier checked the configured number of records.
2. Each attack has `attack_applied: true`, a valid `control_result`, and the expected outcome from the matrix.
3. Attack-input hashes match the original baseline hashes, and Mode D's checkpoint snapshot fingerprint is unchanged.
4. Recorded artifact hashes match the actual files if independently verifying the saved evidence.

The accompanying `matrix.md` summarizes the results but does not replace the detailed JSON evidence. A successful CLI exit confirms that a report was written, **not** that every case established a valid result.

## Platform considerations

A separate non-editable package test on an earlier code-only snapshot reported **485 passed, 0 failed, 0 skipped** on macOS 26.6.2 arm64. The current revision was validated with the editable installation above; a new non-editable package test has not been recorded for this revision.

Earlier team testing on November 25 reported **485 passing tests on Ubuntu** and **482 passing / 3 failing on Windows**. The Windows failures involved two symlink privilege cases and one POSIX `0600` permission assertion. Windows was not retested for this submission.

Trusted key and checkpoint storage requires appropriate operating-system access controls. Windows ACL behavior differs from POSIX permissions, and filesystems without hard-link support cannot publish checkpoints using the implemented mechanism. These results do not establish identical behavior on every platform.

## Evidence handling

Do not commit HMAC keys, trusted stores, or complete keyed experiment directories. Keep generated files outside the repository and share only reviewed, nonsecret summaries.

For the attack procedure and outcome definitions, see [Experiments](experiments.md). For the security assumptions, see [Threat Model](threat-model.md).
