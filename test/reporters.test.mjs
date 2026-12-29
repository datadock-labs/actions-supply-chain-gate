import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  SARIF_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  scanContent,
} from '../src/index.js';

describe('Reporters (SARIF, CSV, JSON, Markdown) — M58', () => {
  const sampleReport = scanContent(
    '.github/workflows/release.yml',
    'on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n',
  );

  it('formats valid SARIF 2.1.0 with GHA rules, unpinnedActions property, and zero egress', () => {
    const sarif = JSON.parse(formatSarif(sampleReport));
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].properties.piiCollected, false);
    assert.equal(sarif.runs[0].properties.unpinnedActions, 1);
    assert.equal(sarif.runs[0].tool.driver.rules.length, 14);
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'GHA-001'));
  });

  it('formats deterministic SHA-256 JSON integrity envelope', () => {
    const parsed = JSON.parse(formatJson(sampleReport));
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    const copy = { ...parsed };
    delete copy.integrity;
    const expected = crypto.createHash('sha256').update(JSON.stringify(copy)).digest('hex');
    assert.equal(parsed.integrity.sha256, expected);
  });

  it('formats RFC 4180 CRLF CSV and neutralizes formula injection (CWE-1236)', () => {
    const csv = formatCsv(sampleReport);
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.startsWith('severity,ruleId,family,file,line,message,recommendation\r\n'));

    const safe = formatCsv({
      ...sampleReport,
      findings: [{ ...sampleReport.findings[0], message: '-1+1' }],
    });
    assert.ok(safe.includes("'-1+1"));
  });

  it('formats Markdown Step Summary with SHA-256 digest and findings table', () => {
    const md = formatMarkdown(sampleReport);
    assert.ok(md.includes('GitHub Actions Supply-Chain, SHA-Pin & Node20 Gate'));
    assert.ok(md.includes('**FAIL**'));
    assert.ok(md.includes('SHA-256 Digest'));
    assert.ok(md.includes('GHA-001'));
  });

  it('formats passing Markdown summary when zero findings exist', () => {
    const clean = scanContent('action.yml', 'name: Ok\nruns:\n  using: "node24"\n  main: bin/index.mjs\n');
    assert.equal(clean.status, 'pass');
    assert.ok(formatMarkdown(clean).includes('**PASS**'));
  });
});
