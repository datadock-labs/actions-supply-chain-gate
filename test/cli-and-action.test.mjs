import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'cli.mjs');
const ACTION_PATH = path.join(REPO_ROOT, 'bin', 'action-entry.mjs');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeRel(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

function runNode(scriptPath, args = [], env = {}) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: REPO_ROOT,
    env: { ...process.env, ...env },
    encoding: 'utf8',
  });
}

function parseGitHubOutput(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    if (!line) continue;
    const eq = line.indexOf('=');
    if (eq > 0) out[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return out;
}

describe('CLI & GitHub Action E2E (M58)', () => {
  it('CLI: --help, --version, and rules --json expose all 14 GHA rules', () => {
    const help = runNode(CLI_PATH, ['--help']);
    assert.equal(help.status, 0);
    assert.ok(help.stdout.includes('GitHub Actions Supply-Chain, SHA-Pin & Node20 Gate'));

    assert.equal(runNode(CLI_PATH, ['--version']).stdout.trim(), '1.0.0');

    const rules = runNode(CLI_PATH, ['rules', '--json']);
    assert.equal(rules.status, 0);
    const list = JSON.parse(rules.stdout);
    assert.equal(list.length, 14);
    assert.equal(list[0].id, 'GHA-001');
    assert.equal(list[13].id, 'GHA-014');
  });

  it('CLI: scans workspace, writes SARIF/CSV/JSON, supports --strict, --fail-on none, and --disable-rules', () => {
    const tmp = makeTempDir('gha-cli-');
    try {
      writeRel(tmp, 'action.yml', 'name: Legacy\nruns:\n  using: "node20"\n  main: index.js\n');
      const sarif = path.join(tmp, 'out.sarif');
      const csv = path.join(tmp, 'out.csv');
      const jsonFile = path.join(tmp, 'out.json');

      const res = runNode(CLI_PATH, ['scan', tmp, '--sarif', sarif, '--csv', csv, '--json-file', jsonFile]);
      assert.equal(res.status, 1);
      assert.equal(JSON.parse(fs.readFileSync(sarif, 'utf8')).version, '2.1.0');
      assert.ok(fs.readFileSync(csv, 'utf8').includes('GHA-002'));
      assert.equal(JSON.parse(fs.readFileSync(jsonFile, 'utf8')).integrity.algorithm, 'SHA-256');

      assert.equal(runNode(CLI_PATH, ['scan', tmp, '--disable-rules', 'GHA-002']).status, 0);
      assert.equal(runNode(CLI_PATH, ['scan', tmp, '--fail-on', 'none']).status, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI: returns exit code 2 on unknown command, flag, or missing config', () => {
    assert.equal(runNode(CLI_PATH, ['bogus']).status, 2);
    assert.equal(runNode(CLI_PATH, ['--nope']).status, 2);
    assert.equal(runNode(CLI_PATH, ['scan', '.', '--config', 'missing.json']).status, 2);
  });

  it('Action: writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, annotations, SARIF, CSV, and JSON', () => {
    const tmp = makeTempDir('gha-act-');
    try {
      writeRel(tmp, 'action.yml', 'name: Old\nruns:\n  using: "node20"\n  main: dist/index.js\n');
      writeRel(tmp, '.github/workflows/ci.yml', 'on: push\npermissions: { contents: read }\njobs:\n  b:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n');
      const outPath = path.join(tmp, 'gh-out.txt');
      const sumPath = path.join(tmp, 'gh-sum.md');

      const res = runNode(ACTION_PATH, [], {
        GITHUB_WORKSPACE: tmp,
        INPUT_PATH: '.',
        INPUT_SARIF_FILE: 'reports/gha.sarif',
        INPUT_CSV_FILE: 'reports/gha.csv',
        INPUT_JSON_FILE: 'reports/gha.json',
        INPUT_WRITE_SUMMARY: 'true',
        GITHUB_OUTPUT: outPath,
        GITHUB_STEP_SUMMARY: sumPath,
      });

      assert.equal(res.status, 1);
      assert.ok(res.stdout.includes('::error file=action.yml'));
      assert.ok(res.stdout.includes('::error file=.github/workflows/ci.yml'));
      const outputs = parseGitHubOutput(fs.readFileSync(outPath, 'utf8'));
      assert.equal(outputs.status, 'fail');
      assert.equal(outputs['unpinned-actions'], '1');
      assert.equal(outputs['deprecated-runners'], '1');
      assert.equal(outputs['sarif-file'], 'reports/gha.sarif');
      assert.ok(fs.readFileSync(sumPath, 'utf8').includes('SHA-256 Digest'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('Action: passes cleanly (exit 0) when scanning its own hardened repository', () => {
    const tmp = makeTempDir('gha-act-self-');
    try {
      const outPath = path.join(tmp, 'gh-out.txt');
      const res = runNode(ACTION_PATH, [], {
        GITHUB_WORKSPACE: REPO_ROOT,
        INPUT_PATH: '.',
        INPUT_STRICT: 'true',
        GITHUB_OUTPUT: outPath,
      });
      assert.equal(res.status, 0, res.stdout + res.stderr);
      const outputs = parseGitHubOutput(fs.readFileSync(outPath, 'utf8'));
      assert.equal(outputs.status, 'pass');
      assert.equal(outputs.total, '0');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
