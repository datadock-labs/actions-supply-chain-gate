# Changelog

All notable changes to `@datadock-labs/actions-supply-chain-gate` will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Zero-dependency CI/CD supply-chain auditing engine (`src/core/`) covering GitHub Actions workflows (`.github/workflows/*.yml`), `action.yml`/`action.yaml`, GitLab CI (`.gitlab-ci.yml`), and Azure Pipelines (`azure-pipelines.yml`).
- 14 deterministic rules (`GHA-001`..`GHA-014`) including full 40-char SHA pinning (`tj-actions`/`Shai-Hulud`), deprecated `node20`/`node16`/`node12` runner detection, `pull_request_target` pwn-request, script injection, permissions, `persist-credentials: false`, secret leakage/redaction, `curl | bash`, container `:latest`/digest pinning, `timeout-minutes`, self-hosted runner PR exposure, unpinned `npx`/`pip`/`uvx`, artifact poisoning, and OIDC/unsecure commands.
- Deterministic SARIF 2.1.0, RFC 4180 CSV (CWE-1236 protected), SHA-256 JSON envelope, and GitHub Step Summary Markdown reporters.
- GitHub Marketplace Action `node24` entry point (`bin/action-entry.mjs`, `action.yml`) and standalone CLI (`bin/cli.mjs`).
- Comprehensive `node:test` test suite covering all 14 rules, GitLab/Azure pipelines, reporters, CLI/Action E2E, and zero-finding dogfood self-scan hygiene.
