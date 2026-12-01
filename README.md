# Tamper-Evident Logging: ITIS 6200

If someone can change an audit log after an incident, how can an investigator tell whether the evidence is still reliable? That was the question behind our project.

We built four logging modes and tested each one against an attacker who can alter stored log files. The experiment uses synthetic security events and runs from the command line. This repository contains the implementation, tests, and instructions needed to reproduce our results without the presentation interface.

## Project background

This is the code-only submission of our team project, originally developed in [lwheel31/tamper-evident-logging](https://github.com/lwheel31/tamper-evident-logging). It was prepared from commit `3609293a67dc7f9ca2cd522487e5965cb623f483`. The original repository, including its presentation materials, remains intact.

Our contributions were divided as follows:

- **Lucas Wheeler:** Event generation, serialization, logging Modes A through C, and Mode D logger integration.
- **Ashton:** HMAC key management and trusted checkpoint persistence.
- **Julian Roberts:** Verification, attack implementations, experiment automation, CLI integration, testing, and integration review.

We also worked together on the interfaces, integration, and final review. The [architecture guide](docs/architecture.md) outlines the component responsibilities, and AI-assisted work is disclosed separately.

## What we tested

The scenario centers on an unauthorized export of `payroll.db`. We generate 50 events, including that export, then attempt to change the stored evidence without changing the trusted logging system.

Our threat model gives the attacker control over the **stored JSONL log files**. They can read, modify, delete, reorder, truncate, or replace log records. They cannot access the secret HMAC keys, alter trusted checkpoints, or modify the logger or verifier. The verifier's mode, trusted-store paths, and Mode D's expected log identity come from trusted configuration.

We compare four approaches:

| Mode | How it works | What the experiment demonstrates |
|---|---|---|
| **A: Plaintext** | Checks the record structure, consistent log identity, and consecutive sequence numbers. | An attacker can make plausible edits and repair the sequence numbers without triggering an integrity check. |
| **B: SHA-256 hash chain** | Hashes each record together with the preceding tag. | An uncorrected edit is detectable, but the attacker can rebuild a valid public hash chain. |
| **C: HMAC-SHA256 chain** | Uses a secret key to authenticate each record and its link to the previous one. | Modified records and altered ordering fail verification in our tests. Removing an unchanged tail can still pass. |
| **D: HMAC with trusted checkpoints** | Adds a protected checkpoint for every record and verifies against an independently expected log identity. | All four tested attacks are detected when the checkpoint history is complete, current, and protected. |

### How record verification works

For Modes B through D, the logger and verifier use the same canonical JSON representation. It includes `log_id`, `seq`, `timestamp`, `event_type`, `details`, `key_id`, and `prev_tag`. The `tag` itself is excluded so that a record is not hashed with its own result. JSON keys are sorted, separators are fixed, and the data is encoded as UTF-8. Signed data rejects floating-point values and non-string object keys.

Modes C and D use randomly generated 32-byte keys. Each record identifies the key used to authenticate it, so the verifier can still check older records after a key rotation. Mode D writes one checkpoint per record, using a checkpoint interval of **1**.

The implementation details are in [Architecture](docs/architecture.md), [Interfaces](docs/interfaces.md), and [Threat Model](docs/threat-model.md).

## Run the project

You'll need **Python 3.10 or newer**. The runtime uses Python's standard library, while `pytest` is included for testing. The checkpoint store also needs a filesystem that supports hard links within the same directory.

From the repository root on macOS or Linux:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pip check
python -m pytest -q -rs
tamperlog experiment --output-dir /tmp/tamperlog-itis6200-runs --event-count 50 --seed 42
```

On Windows, create the environment with `py -m venv .venv`, activate it through `.venv\Scripts\Activate.ps1`, and select an output directory outside the checkout. The [reproduction guide](docs/reproduction.md) documents the historical Windows-specific test failures and provides a separate, non-editable installation procedure.

The only implemented CLI subcommand is `tamperlog experiment`. You can inspect the options with `tamperlog --help` or `tamperlog experiment --help`. The other logging, attack, and verification operations are available through the Python modules.

Every experiment creates a new private `run-*` directory containing the generated events, original and attacked logs, `results.json`, and `matrix.md`. Modes C and D also create a private `trusted/` directory for keys and checkpoints.

**Success case:** The command verifies an untouched original log in each mode. All four baselines should be `VALID`. **Failure case:** The same command modifies, deletes, reorders, and truncates separate copies of those logs, then invokes each mode's verifier. For example, Mode C detects record modification but misses tail truncation, while Mode D detects that truncation using trusted checkpoints. Open the generated `matrix.md` for the comparison and `results.json` for the individual verifier and control results.

**Do not commit generated HMAC keys, trusted stores, or entire keyed experiment directories.** Keep custom experiment output outside the repository. Our submission includes the code and nonsecret results, not private key material.

## The attacks

Each attack starts from its own copy of a verified original log. With 50 events and seed 42, the target export is at zero-based sequence **25**.

| Attack | Change made to the log |
|---|---|
| **Modify** | Replace the export's filename with `reports/q3.xlsx` while keeping the other details. |
| **Delete** | Remove the export record. |
| **Reorder** | Swap the export with the following event. The export remains in the log, but its position changes. |
| **Truncate** | Keep only the records before the export, removing the target and the rest of the log. |

The attacker also uses the capabilities available in each mode. For Mode A, they repair sequence numbers after deletion or reordering. For Mode B, they rebuild the sequence numbers, hash links, and public tags after every attack. They cannot generate replacement HMACs for Modes C or D because they do not have the secret keys.

These are four specific attack strategies, not a claim that every possible attack has been tested. Full-log fabrication is outside the implemented experiment.

## Results

These are the outcomes of the 50-event, seed-42 experiment:

| Attack | Mode A | Mode B | Mode C | Mode D |
|---|---|---|---|---|
| Modify | MISSED | MISSED | DETECTED | DETECTED |
| Delete | MISSED | MISSED | DETECTED | DETECTED |
| Reorder | MISSED | MISSED | DETECTED | DETECTED |
| Truncate | MISSED | MISSED | MISSED | DETECTED |

All four untouched baselines verified successfully. The experiment also checks the actual effect of each attack, verifies an unchanged control after every case, and confirms that Mode D's trusted checkpoints were not altered.

- **DETECTED:** The attack was applied, and verification rejected the altered log while the control remained valid.
- **MISSED:** The attack was applied, but verification still accepted the altered log with a valid control.
- **CANNOT_VERIFY, BLOCKED, or ERROR:** The case could not establish a valid detection result. We do not count these as successful detections.

A `MISSED` reorder result means the changed event order passed verification; it does not mean the export disappeared. Likewise, a successful CLI exit indicates that the report was written, not necessarily that every case passed. Check the generated `results.json` and `matrix.md`.

For the experiment procedure and the recorded test environment, see [Experiments](docs/experiments.md) and [Reproduction](docs/reproduction.md).

## What this project does not prove

Our results depend on the attacker model. In the prototype, keys and checkpoints are stored in separate directories, but **separate directories are not a substitute for independently enforced access controls**. A real deployment would need to protect those stores from the account that can edit the logs.

Mode D also assumes that trusted checkpoints are complete and current. If both the log and its checkpoints are rolled back to matching older versions, our current design may accept that state. We have not implemented a separate freshness marker, atomic log/checkpoint transactions, multiwriter logging, or checkpoint snapshot locking. A crash or power loss can also leave incomplete state.

The project does not encrypt log contents, prove that every real-world event was logged, or establish that recorded timestamps are truthful. HMAC does not provide nonrepudiation. Modes A, B, and C can accept an existing empty log; Mode D requires a nonempty trusted checkpoint history. We have not added explicit resource limits, and POSIX file permissions alone do not establish equivalent Windows access controls.

These limitations matter because our goal was to evaluate specific integrity mechanisms against a defined storage attacker, not to claim that one implementation solves every logging threat.

## AI assistance and disclosure

AI tools supported code generation, testing, integration review, and documentation. The [AI assistance and attribution log](docs/ai-usage.md) identifies the tools, operators, and work involved.

We remain responsible for understanding the code, explaining the security mechanisms, and accurately reporting the experiment's results and limitations.
