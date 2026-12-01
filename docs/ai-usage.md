# AI assistance and attribution

This document records AI assistance relevant to the ITIS 6200 Tamper-Evident Logging code-only submission. The [README](../README.md) identifies the team's component responsibilities. The entries below describe where AI tools supported code generation, testing, integration, and documentation.

## Documented assistance

| Date | Tool and operator | Scope of assistance |
|---|---|---|
| November 15, 2026 | **Claude Code (Claude Opus 4.6)**, Lucas Wheeler | Generated the initial repository structure, module and interface placeholders, test skeletons, and starting documentation. Security mechanisms were not implemented during this session. |
| November 16, 2026 | **Claude**, Lucas Wheeler | Assisted with generating and refining event generation, canonical serialization, logging Modes A through C, Mode D logger integration, and related tests, including work in `events.py`, `serialization.py`, and `loggers.py`. |
| November 17, 2026 | **ChatGPT and OpenAI Codex**, Julian Roberts | Assisted with generating and refining `verifier.py`, `attacks.py`, `experiment.py`, CLI integration, adversarial and regression tests, integration tests, and supporting documentation. |
| November 21, 2026 (related commits) | **Claude**, Ashton | Assisted with tests for HMAC key generation, loading, and rotation, trusted checkpoint behavior, and Mode D checkpoint logging, including work in `tests/test_keyring.py`, `tests/test_checkpoints.py`, and `tests/test_loggers.py`. |
| November 25, 2026 | **ChatGPT and OpenAI Codex**, Julian Roberts | Supported review and integration of key and checkpoint persistence, targeted corrections involving Windows key writes, checkpoint publication, incomplete writes, and checkpoint parsing, along with regression tests. |
| December 1, 2026 | **ChatGPT and OpenAI Codex**, Julian Roberts | Supported documentation refinement, cleanup of outdated source and test material, and review of the exported experiment reports for this code-only submission. The underlying logging, cryptographic, and verification algorithms were not changed during this review. |

## Review and validation

The team directed the work and was responsible for integrating the components, evaluating the implementation, and accurately explaining its behavior and limitations. AI-assisted code and test development formed part of that process.

Julian ran the final local test suite and the 50-event and 1,000-event experiments. Their recorded results and evidence-review limitations are documented in [Reproduction](reproduction.md). The [Architecture](architecture.md) guide describes the submitted components and their responsibilities.
