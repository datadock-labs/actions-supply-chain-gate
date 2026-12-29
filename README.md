# GitHub Actions Supply-Chain, SHA-Pin & Node20 Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) that audits **GitHub Actions workflows (`.github/workflows/*.yml`), `action.yml`/`action.yaml`, GitLab CI (`.gitlab-ci.yml`), and Azure Pipelines (`azure-pipelines.yml`)** for supply-chain hijacks (`tj-actions` / `Shai-Hulud`), mutable tags, deprecated `node20`/`node16`/`node12` runners, pwn-request RCE, script injection, and CI billing bombs.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **14 deterministic rules (`GHA-001`..`GHA-014`)** covering full 40-char SHA pinning, `node20` -> `node24` sunset, `pull_request_target` pwn-request, `${{ github.event.* }}` script injection, `permissions`, `persist-credentials: false`, secret leakage/redaction, `curl | bash`, Docker `:latest` / unpinned digests, `timeout-minutes`, `self-hosted` runner exposure, unpinned `npx`/`pip`/`uvx`, artifact poisoning, and OIDC/unsecure commands
- **Deterministic CI outputs**: SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (CWE-1236 protected)

## GitHub Action Usage (`node24`)

```yaml
name: CI Supply-Chain Gate

on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  supply-chain:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - uses: datadock-labs/actions-supply-chain-gate@v1
        with:
          path: .
          fail-on: error
          sarif-file: gha-supply-chain.sarif
          csv-file: gha-supply-chain.csv
          json-file: gha-supply-chain.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: gha-supply-chain.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan relative to workspace root (or absolute path). |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `GHA-006,GHA-010`). |
| `allow-local-actions` | `true` | Allow unpinned local `./` composite/JS actions (`true`/`false`). |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV report. |
| `json-file` | `""` | Output path for deterministic SHA-256 JSON report envelope. |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `unpinned-actions` | Count of unpinned third-party action/include/template findings (`GHA-001`). |
| `deprecated-runners` | Count of deprecated `node20`/`node16`/`node12` runner findings (`GHA-002`). |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `total` | Total findings across all severities. |
| `sarif-file` | Written SARIF 2.1.0 path, if requested. |

## Standalone CLI Usage

```bash
# Scan workflows, action.yml, GitLab CI, and Azure Pipelines
node bin/cli.mjs scan . --sarif gha-supply-chain.sarif --csv gha-supply-chain.csv --json-file gha.json

# Strict mode (fail on warnings too)
node bin/cli.mjs scan . --strict

# List all 14 deterministic rules
node bin/cli.mjs rules --json
```

## Rules (`GHA-001`..`GHA-014`)

| Rule ID | Family | Severity | Description |
| --- | --- | --- | --- |
| `GHA-001` | `sha-pinning` | `error` | Unpinned third-party `uses:` tag/branch instead of full 40-char commit SHA (plus GitLab/Azure unpinned includes/templates). |
| `GHA-002` | `node-runner-sunset` | `error` | Deprecated `node20`/`node16`/`node12` runner in `action.yml` (upgrade to `node24`). |
| `GHA-003` | `pwn-request` | `error` | `pull_request_target` combined with untrusted PR head checkout (`pwn-request` RCE). |
| `GHA-004` | `script-injection` | `error` | Untrusted `${{ github.event.* }}` / Azure PR macro / GitLab MR variable interpolated in shell script. |
| `GHA-005` | `permissions` | `error` / `warning` | `permissions: write-all` (`error`) or missing explicit top-level `permissions:` (`warning`). |
| `GHA-006` | `checkout-credentials` | `warning` | `actions/checkout` omits `persist-credentials: false`. |
| `GHA-007` | `secret-exposure` | `error` | `secrets.*` passed into unpinned action, echoed/dumped via `echo`/`env`, or hardcoded credential (`[REDACTED]`). |
| `GHA-008` | `remote-script-exec` | `error` | Remote script piped to shell (`curl \| bash`, `wget \| sh`, `irm \| iex`). |
| `GHA-009` | `container-pinning` | `error` / `warning` | Mutable Docker `:latest` (`error`) or unpinned `@sha256:` image (`warning`) in containers/services. |
| `GHA-010` | `timeout-guard` | `warning` | Job missing `timeout-minutes:` (360-minute default CI billing bomb risk). |
| `GHA-011` | `self-hosted-runner` | `error` | `runs-on: self-hosted` exposed to public `pull_request` / `pull_request_target` / `issue_comment`. |
| `GHA-012` | `unpinned-cli-install` | `warning` | Unpinned `npx`, `pip install`, `uvx`, or `pipx run` inside workflow steps. |
| `GHA-013` | `artifact-poisoning` | `error` | Secret file uploaded as artifact or `workflow_run` downloading untrusted PR artifacts. |
| `GHA-014` | `oidc-and-commands` | `warning` | `ACTIONS_ALLOW_UNSECURE_COMMANDS: true` or global top-level `id-token: write`. |

## Privacy & Security

This action runs 100% locally inside your GitHub Actions runner with zero outbound network requests, zero API keys, and zero telemetry. Read the full privacy policy at [https://datadock-labs.github.io/privacy/github-actions-supply-chain-gate.html](https://datadock-labs.github.io/privacy/github-actions-supply-chain-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
