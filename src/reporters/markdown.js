import { escapeMarkdownCell } from '../core/utils.js';

const MAX_TABLE_ROWS = 50;

export function formatMarkdown(report) {
  const passed = report.status === 'pass';
  const badge = passed ? 'PASS' : 'FAIL';
  const icon = passed ? '\u2705' : '\u274c';
  const counts = report.counts || {};
  const lines = [];

  lines.push(`## ${icon} GitHub Actions Supply-Chain, SHA-Pin & Node20 Gate — **${badge}**`);
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Fail Threshold | \`${escapeMarkdownCell(report.failOn || 'error')}\`${report.strict ? ' (strict)' : ''} |`);
  lines.push(`| CI/CD Files Scanned | ${counts.filesScanned ?? 0} |`);
  lines.push(`| Unpinned Actions / Includes | **${counts.unpinnedActions ?? 0}** |`);
  lines.push(`| Deprecated Node Runners | **${counts.deprecatedRunners ?? 0}** |`);
  lines.push(`| Errors | **${counts.errors ?? 0}** |`);
  lines.push(`| Warnings | **${counts.warnings ?? 0}** |`);
  lines.push(`| Total Findings | **${counts.total ?? 0}** |`);
  lines.push(`| External Egress / PII | \`false\` / \`false\` |`);
  lines.push(`| SHA-256 Digest | \`${escapeMarkdownCell(report.summarySha256 || '')}\` |`);
  lines.push(`| Duration | ${report.durationMs ?? 0} ms |`);
  lines.push('');

  const findings = report.findings || [];
  if (findings.length === 0) {
    lines.push('All GitHub Actions, GitLab CI, and Azure Pipelines supply-chain checks passed with zero findings.');
    lines.push('');
    return `${lines.join('\n')}`;
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Location | Message | Recommendation |');
  lines.push('| --- | --- | --- | --- | --- |');

  for (const f of findings.slice(0, MAX_TABLE_ROWS)) {
    const sevBadge =
      f.severity === 'error'
        ? '\ud83d\udd34 error'
        : f.severity === 'note'
          ? '\ud83d\udd35 note'
          : '\ud83d\udfe1 warning';
    lines.push(
      `| ${sevBadge} | \`${escapeMarkdownCell(f.ruleId)}\` | \`${escapeMarkdownCell(f.file)}:${f.line}\` | ${escapeMarkdownCell(f.message)} | ${escapeMarkdownCell(f.recommendation || '-')} |`,
    );
  }

  lines.push('');
  if (findings.length > MAX_TABLE_ROWS) {
    lines.push(
      `_Showing first ${MAX_TABLE_ROWS} of ${findings.length} findings. Use the JSON, CSV, or SARIF report for the full list._`,
    );
    lines.push('');
  }

  return `${lines.join('\n')}`;
}
