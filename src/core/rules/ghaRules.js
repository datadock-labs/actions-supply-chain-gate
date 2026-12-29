import {
  detectSecretInText,
  isSensitiveKeyName,
  looksLikeHardcodedSecretValue,
  redactAllSecrets,
} from '../redactor.js';
import {
  REDACTED,
  createFinding,
  leadingSpaces,
  stripQuotes,
  stripYamlComment,
  truncate,
} from '../utils.js';
import { RULE_MAP } from './catalog.js';

const RULE_SHA_PIN = RULE_MAP.get('GHA-001');
const RULE_NODE_SUNSET = RULE_MAP.get('GHA-002');
const RULE_PWN_REQUEST = RULE_MAP.get('GHA-003');
const RULE_SCRIPT_INJECTION = RULE_MAP.get('GHA-004');
const RULE_PERMISSIONS = RULE_MAP.get('GHA-005');
const RULE_PERSIST_CREDS = RULE_MAP.get('GHA-006');
const RULE_SECRET_EXPOSURE = RULE_MAP.get('GHA-007');
const RULE_REMOTE_EXEC = RULE_MAP.get('GHA-008');
const RULE_CONTAINER_PIN = RULE_MAP.get('GHA-009');
const RULE_TIMEOUT = RULE_MAP.get('GHA-010');
const RULE_SELF_HOSTED = RULE_MAP.get('GHA-011');
const RULE_UNPINNED_CLI = RULE_MAP.get('GHA-012');
const RULE_ARTIFACT = RULE_MAP.get('GHA-013');
const RULE_OIDC_COMMANDS = RULE_MAP.get('GHA-014');

const USES_ACTION_RE =
  /^\s*(?:-\s*)?uses\s*:\s*['"]?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@([^'"\s#]+)['"]?/;
const USES_DOCKER_RE = /^\s*(?:-\s*)?uses\s*:\s*['"]?(docker:\/\/[^'"\s#]+)['"]?/;
const FULL_SHA_RE = /^[0-9a-fA-F]{40}$/;
const SHA256_DIGEST_RE = /@sha256:[0-9a-fA-F]{64}\b/;

const DEPRECATED_NODE_USING_RE = /^\s*using\s*:\s*['"]?(node(?:12|16|20))['"]?(?:\s|$|#)/i;
const OPT_OUT_NODE24_RE = /^\s*FORCE_JAVASCRIPT_ACTIONS_TO_NODE24\s*:\s*['"]?(?:false|0)['"]?(?:\s|$|#)/i;

const PR_TARGET_INLINE_RE =
  /^\s*on\s*:\s*(?:\[[^\]]*\bpull_request_target\b[^\]]*\]|['"]?pull_request_target['"]?)(?:\s|$|#)/;
const PUBLIC_PR_INLINE_RE =
  /^\s*on\s*:\s*(?:\[[^\]]*\b(?:pull_request|pull_request_target|issue_comment)\b[^\]]*\]|['"]?(?:pull_request|pull_request_target|issue_comment)['"]?)(?:\s|$|#)/;
const WORKFLOW_RUN_INLINE_RE =
  /^\s*on\s*:\s*(?:\[[^\]]*\bworkflow_run\b[^\]]*\]|['"]?workflow_run['"]?)(?:\s|$|#)/;

const CHECKOUT_RE = /^\s*(?:-\s*)?uses\s*:\s*['"]?actions\/checkout@[^'"\s#]+['"]?/;
const PR_HEAD_REF_RE =
  /\bref\s*:\s*['"]?\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}['"]?/i;
const PERSIST_CREDS_FALSE_RE = /^\s*persist-credentials\s*:\s*['"]?false['"]?(?:\s|$|#)/i;

const GH_UNTRUSTED_EXPR_RE =
  /\$\{\{\s*(?:github\.event\.(?:pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.full_name)|issue\.(?:title|body)|comment\.body|review\.body|discussion\.(?:title|body)|head_commit\.message|commits\[[^\]]*\]\.message)|github\.head_ref)\s*\}\}/i;
const AZURE_UNTRUSTED_EXPR_RE =
  /\$\((?:System\.PullRequest\.(?:SourceBranch|Title|Description)|Build\.SourceVersionMessage)\)/i;
const GITLAB_UNTRUSTED_VAR_RE =
  /\b(?:eval|sh\s+-c|bash\s+-c)\b[^\n]*\$[{]?(?:CI_MERGE_REQUEST_TITLE|CI_MERGE_REQUEST_DESCRIPTION|CI_COMMIT_TITLE|CI_COMMIT_MESSAGE|CI_COMMIT_REF_NAME)[}]?/i;

const TOP_PERMISSIONS_RE = /^permissions\s*:/;
const WRITE_ALL_RE = /^\s*permissions\s*:\s*['"]?write-all['"]?(?:\s|$|#)/i;

const PIPE_TO_SHELL_RE =
  /(?:\b(?:curl|wget)\b[^|\r\n]*\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:ba|z|da|k)?sh\b|\b(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^|\r\n]*\|\s*(?:iex|Invoke-Expression)\b)/i;

const IMAGE_LINE_RE = /^\s*(?:-\s*)?image\s*:\s*['"]?([^'"#\s]+)['"]?/;
const CONTAINER_INLINE_RE = /^\s*container\s*:\s*['"]?([^'"#\s]+)['"]?/;

const ECHO_SECRET_RE =
  /\b(?:echo|printf|cat|Write-Host|Write-Output)\b[^\n]*(?:\$\{\{\s*secrets\.[^}]+\}\}|\$[{(]?(?:env\.)?[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*[})]?)/i;
const DUMP_ENV_RE = /\b(?:printenv|env|export\s+-p)\s*(?:>|\|\s*(?:tee|cat|curl|wget))/i;

const SELF_HOSTED_RE = /^\s*runs-on\s*:\s*.*\bself-hosted\b/i;

const UPLOAD_SECRET_ARTIFACT_RE =
  /\bpath\s*:\s*['"]?(?:\.env(?:\.[a-z0-9_-]+)?|.*\.(?:pem|key|p12|pfx)|id_rsa|\.npmrc)['"]?/i;
const DOWNLOAD_ARTIFACT_RE = /^\s*(?:-\s*)?uses\s*:\s*['"]?actions\/download-artifact@/i;

const UNSECURE_COMMANDS_RE = /^\s*ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*['"]?(?:true|1)['"]?(?:\s|$|#)/i;
const ID_TOKEN_WRITE_RE = /^\s*id-token\s*:\s*['"]?write['"]?(?:\s|$|#)/i;

const INCLUDE_REMOTE_RE = /^\s*(?:-\s*)?remote\s*:\s*['"]?(https?:\/\/[^'"\s#]+)['"]?/i;
const INCLUDE_REF_RE = /^\s*ref\s*:\s*['"]?([^'"\s#]+)['"]?/i;
const AZURE_TEMPLATE_RE = /^\s*(?:-\s*)?template\s*:\s*['"]?([^'"#\s]+@[^'"#\s]+)['"]?/i;
const AZURE_REPO_REF_RE = /^\s*ref\s*:\s*['"]?refs\/(?:heads|tags)\/[^'"\s#]+['"]?/i;

const YAML_KV_RE = /^\s*(?:-\s*)?([A-Za-z0-9_.-]+)\s*:\s*(.+?)\s*$/;

function isUnpinnedImageRef(rawRef) {
  const ref = stripQuotes(rawRef).trim();
  if (!ref || ref.includes('${{') || ref.startsWith('$') || ref.startsWith('!')) return false;
  if (ref === 'scratch' || /^(?:true|false|null|~)$/i.test(ref)) return false;
  return !SHA256_DIGEST_RE.test(ref);
}

function checkImagePin(relPath, lineNum, imageRef, evidence, findings, label = 'Container image') {
  if (!isUnpinnedImageRef(imageRef)) return;
  const isLatest = /:latest$/i.test(imageRef);
  findings.push(
    createFinding(RULE_CONTAINER_PIN, {
      file: relPath,
      line: lineNum,
      severity: isLatest ? 'error' : 'warning',
      message: `${label} '${imageRef}' ${isLatest ? 'uses mutable :latest tag' : 'is not pinned to an immutable @sha256: digest'}.`,
      evidence: truncate(evidence, 160),
      recommendation: `Pin '${imageRef.replace(/:[^:@/]+$/, '')}' to an immutable '@sha256:<64-hex>' digest.`,
    }),
  );
}

function checkYamlHardcodedSecret(relPath, lineNum, code, findings) {
  const tokenMatch = detectSecretInText(code);
  if (tokenMatch) {
    findings.push(
      createFinding(RULE_SECRET_EXPOSURE, {
        file: relPath,
        line: lineNum,
        message: `Hardcoded ${tokenMatch.kind} detected in CI YAML (${REDACTED}).`,
        evidence: truncate(tokenMatch.redactedSnippet, 160),
        recommendation: 'Rotate and remove the hardcoded credential; reference it via encrypted CI secrets.',
      }),
    );
    return;
  }

  const kv = code.match(YAML_KV_RE);
  if (!kv) return;
  const [, key, val] = kv;
  if (isSensitiveKeyName(key) && looksLikeHardcodedSecretValue(val)) {
    findings.push(
      createFinding(RULE_SECRET_EXPOSURE, {
        file: relPath,
        line: lineNum,
        message: `Hardcoded credential literal assigned to '${key}' (${REDACTED}).`,
        evidence: `${key}: ${REDACTED}`,
        recommendation: 'Store credentials in CI secret stores and reference via ${{ secrets.* }}.',
      }),
    );
  }
}

function checkUnpinnedCliInstall(relPath, lineNum, code, trimmed, findings) {
  // npx [--yes|-y] <pkg> (must have @x.y.z version pin)
  const npxMatch = code.match(/\bnpx\s+(?:(?:-y|--yes|--no-install|-p|--package)\s+)*([@a-zA-Z0-9._/-]+)/);
  if (npxMatch) {
    const pkg = npxMatch[1];
    if (!pkg.startsWith('-') && !pkg.startsWith('.') && !/@\d+\.\d+\.\d+/.test(pkg)) {
      findings.push(
        createFinding(RULE_UNPINNED_CLI, {
          file: relPath,
          line: lineNum,
          message: `Unpinned 'npx ${pkg}' invocation executes mutable latest npm package in CI.`,
          evidence: truncate(trimmed, 160),
          recommendation: `Pin an exact semver version (e.g. 'npx ${pkg}@1.2.3') or run a lockfile-installed local devDependency.`,
        }),
      );
      return;
    }
  }

  // uvx / pipx run <pkg> (must have ==x.y.z)
  const uvxMatch = code.match(/\b(?:uvx|pipx\s+run)\s+(?:--from\s+)?([a-zA-Z0-9._=-]+)/);
  if (uvxMatch) {
    const pkg = uvxMatch[1];
    if (!pkg.startsWith('-') && !/==\d/.test(pkg)) {
      findings.push(
        createFinding(RULE_UNPINNED_CLI, {
          file: relPath,
          line: lineNum,
          message: `Unpinned Python runner package '${pkg}' via uvx/pipx without exact '==' version pin.`,
          evidence: truncate(trimmed, 160),
          recommendation: `Pin exact version (e.g. '${pkg}==1.2.3').`,
        }),
      );
      return;
    }
  }

  // pip install <pkg> (skip -r requirements.txt, -e ., local paths, and exact == pins)
  const pipMatch = code.match(/\bpip3?\s+install\s+(.+)$/);
  if (pipMatch) {
    const args = pipMatch[1].trim();
    if (!/(?:^|\s)(?:-r|--requirement|-e|--editable|\.|\/)/.test(args)) {
      const tokens = args
        .split(/\s+/)
        .filter((t) => t && !t.startsWith('-') && !t.startsWith('&') && !t.startsWith('|') && !t.startsWith(';'));
      const unpinned = tokens.find((t) => /^[a-zA-Z0-9_.-]+(?:[><~^]|$)/.test(t) && !/==\d/.test(t));
      if (unpinned) {
        findings.push(
          createFinding(RULE_UNPINNED_CLI, {
            file: relPath,
            line: lineNum,
            message: `Unpinned 'pip install ${unpinned}' without exact '==' version pin or hash-locked requirements file.`,
            evidence: truncate(trimmed, 160),
            recommendation: `Pin '${unpinned}==<exact-version>' or install via 'pip install --require-hashes -r requirements.txt'.`,
          }),
        );
      }
    }
  }
}

function inspectRunOrScriptLine(relPath, lineNum, code, trimmed, findings, provider = 'github') {
  if (provider === 'github') {
    const ghExpr = code.match(GH_UNTRUSTED_EXPR_RE);
    if (ghExpr) {
      findings.push(
        createFinding(RULE_SCRIPT_INJECTION, {
          file: relPath,
          line: lineNum,
          message: `Untrusted GitHub expression '${ghExpr[0].trim()}' interpolated directly inside run: shell script.`,
          evidence: truncate(trimmed, 160),
        }),
      );
    }
  } else if (provider === 'azure') {
    const azExpr = code.match(AZURE_UNTRUSTED_EXPR_RE);
    if (azExpr) {
      findings.push(
        createFinding(RULE_SCRIPT_INJECTION, {
          file: relPath,
          line: lineNum,
          message: `Untrusted Azure Pipelines expression '${azExpr[0]}' interpolated directly in script step.`,
          evidence: truncate(trimmed, 160),
        }),
      );
    }
  } else if (provider === 'gitlab') {
    if (GITLAB_UNTRUSTED_VAR_RE.test(code)) {
      findings.push(
        createFinding(RULE_SCRIPT_INJECTION, {
          file: relPath,
          line: lineNum,
          message: 'Untrusted GitLab merge-request/commit variable executed via eval or sh -c.',
          evidence: truncate(trimmed, 160),
        }),
      );
    }
  }

  if (PIPE_TO_SHELL_RE.test(code)) {
    findings.push(
      createFinding(RULE_REMOTE_EXEC, {
        file: relPath,
        line: lineNum,
        message: 'Remote script piped directly to a shell interpreter (curl/wget | sh or irm | iex).',
        evidence: truncate(trimmed, 160),
      }),
    );
  }

  if (ECHO_SECRET_RE.test(code)) {
    findings.push(
      createFinding(RULE_SECRET_EXPOSURE, {
        file: relPath,
        line: lineNum,
        message: 'Secret or sensitive token echoed/printed directly to CI logs.',
        evidence: truncate(redactAllSecrets(trimmed), 160),
      }),
    );
  } else if (DUMP_ENV_RE.test(code)) {
    findings.push(
      createFinding(RULE_SECRET_EXPOSURE, {
        file: relPath,
        line: lineNum,
        message: 'CI step dumps environment variables to a file, pipe, or network command.',
        evidence: truncate(redactAllSecrets(trimmed), 160),
      }),
    );
  }

  checkUnpinnedCliInstall(relPath, lineNum, code, trimmed, findings);
}

export function scanGitHubWorkflow(relPath, content, opts = {}) {
  const findings = [];
  const allowLocalActions = opts.allowLocalActions !== false;
  const requirePersistFalse = opts.requirePersistCredentialsFalse !== false;
  const requireJobTimeout = opts.requireJobTimeout !== false;
  const lines = content.split('\n');

  let hasTopPermissions = false;
  let hasPullRequestTarget = false;
  let hasPublicPrTrigger = false;
  let hasWorkflowRun = false;
  let inOnBlock = false;
  let onIndent = -1;
  let inTopPermsBlock = false;

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const code = stripYamlComment(rawLine);
    const trimmed = code.trim();
    if (!trimmed) continue;
    const indent = leadingSpaces(rawLine);

    if (indent === 0) {
      inTopPermsBlock = TOP_PERMISSIONS_RE.test(code);
      if (inTopPermsBlock) hasTopPermissions = true;
    } else if (inTopPermsBlock && ID_TOKEN_WRITE_RE.test(code)) {
      findings.push(
        createFinding(RULE_OIDC_COMMANDS, {
          file: relPath,
          line: i + 1,
          message: "Global top-level 'id-token: write' grants OIDC minting to every job in the workflow.",
          evidence: trimmed,
        }),
      );
    }

    if (PR_TARGET_INLINE_RE.test(code)) {
      hasPullRequestTarget = true;
      hasPublicPrTrigger = true;
    } else if (PUBLIC_PR_INLINE_RE.test(code)) {
      hasPublicPrTrigger = true;
    }
    if (WORKFLOW_RUN_INLINE_RE.test(code)) {
      hasWorkflowRun = true;
    }

    if (/^\s*on\s*:\s*$/.test(code)) {
      inOnBlock = true;
      onIndent = indent;
    } else if (inOnBlock) {
      if (indent <= onIndent) {
        inOnBlock = false;
      } else {
        if (/^\s*pull_request_target\s*:/.test(code)) {
          hasPullRequestTarget = true;
          hasPublicPrTrigger = true;
        }
        if (/^\s*(?:pull_request|issue_comment)\s*:/.test(code)) {
          hasPublicPrTrigger = true;
        }
        if (/^\s*workflow_run\s*:/.test(code)) {
          hasWorkflowRun = true;
        }
      }
    }
  }

  if (!hasTopPermissions) {
    findings.push(
      createFinding(RULE_PERMISSIONS, {
        file: relPath,
        line: 1,
        severity: 'warning',
        message: "Workflow is missing an explicit top-level 'permissions:' block.",
        evidence: 'on: ... (no top-level permissions)',
      }),
    );
  }

  // Track jobs for timeout-minutes (GHA-010)
  const jobs = [];
  let inJobsSection = false;
  let jobsIndent = -1;
  let currentJob = null;

  let inRunBlock = false;
  let runIndent = -1;
  let inContainerBlock = false;
  let containerIndent = -1;
  let inServicesBlock = false;
  let servicesIndent = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const lineNum = i + 1;
    const code = stripYamlComment(rawLine);
    const trimmed = code.trim();
    if (!trimmed) continue;
    const indent = leadingSpaces(rawLine);

    if (inRunBlock && indent <= runIndent) inRunBlock = false;
    if (inContainerBlock && indent <= containerIndent) inContainerBlock = false;
    if (inServicesBlock && indent <= servicesIndent) inServicesBlock = false;

    if (indent === 0 && /^jobs\s*:\s*$/.test(code)) {
      inJobsSection = true;
      jobsIndent = 0;
      currentJob = null;
      continue;
    } else if (indent === 0 && !trimmed.startsWith('-')) {
      inJobsSection = false;
      currentJob = null;
    }

    if (inJobsSection) {
      if (indent === 2 && /^[A-Za-z0-9_-]+\s*:\s*$/.test(trimmed)) {
        currentJob = {
          name: trimmed.slice(0, -1).trim(),
          line: lineNum,
          hasTimeout: false,
          isReusableCall: false,
        };
        jobs.push(currentJob);
      } else if (currentJob && indent === 4) {
        if (/^timeout-minutes\s*:/.test(trimmed)) currentJob.hasTimeout = true;
        if (/^uses\s*:/.test(trimmed)) currentJob.isReusableCall = true;
      }
    }

    let isRunLine = false;
    const runMatch = code.match(/^\s*(?:-\s*)?run\s*:\s*(.*)$/);
    if (runMatch) {
      isRunLine = true;
      const rhs = runMatch[1].trim();
      if (['|', '|-', '|+', '>', '>-', '>+'].includes(rhs)) {
        inRunBlock = true;
        runIndent = indent;
      }
    }

    if (/^\s*container\s*:\s*$/.test(code)) {
      inContainerBlock = true;
      containerIndent = indent;
    } else if (/^\s*services\s*:\s*$/.test(code)) {
      inServicesBlock = true;
      servicesIndent = indent;
    }

    // GHA-002: opt-out of Node 24 runner transition
    if (OPT_OUT_NODE24_RE.test(code)) {
      findings.push(
        createFinding(RULE_NODE_SUNSET, {
          file: relPath,
          line: lineNum,
          message: 'Workflow disables Node 24 action runtime enforcement (FORCE_JAVASCRIPT_ACTIONS_TO_NODE24=false).',
          evidence: trimmed,
        }),
      );
    }

    // GHA-005: permissions: write-all
    if (WRITE_ALL_RE.test(code)) {
      findings.push(
        createFinding(RULE_PERMISSIONS, {
          file: relPath,
          line: lineNum,
          severity: 'error',
          message: "Overly broad 'permissions: write-all' granted in workflow.",
          evidence: trimmed,
        }),
      );
    }

    // GHA-011: self-hosted runner exposed to public pull_request / fork events
    if (hasPublicPrTrigger && SELF_HOSTED_RE.test(code)) {
      findings.push(
        createFinding(RULE_SELF_HOSTED, {
          file: relPath,
          line: lineNum,
          message: 'Self-hosted runner is exposed to untrusted pull_request / pull_request_target / issue_comment events.',
          evidence: trimmed,
        }),
      );
    }

    // GHA-014: ACTIONS_ALLOW_UNSECURE_COMMANDS
    if (UNSECURE_COMMANDS_RE.test(code)) {
      findings.push(
        createFinding(RULE_OIDC_COMMANDS, {
          file: relPath,
          line: lineNum,
          message: 'ACTIONS_ALLOW_UNSECURE_COMMANDS enables deprecated set-env/add-path workflow command injection.',
          evidence: trimmed,
        }),
      );
    }

    // GHA-001 / GHA-007 / GHA-009: uses: action@ref or docker://
    const usesMatch = code.match(USES_ACTION_RE);
    if (usesMatch) {
      const [, actionName, ref] = usesMatch;
      const isLocal = actionName.startsWith('./') || actionName.startsWith('.\\');
      const isUnpinned = !(isLocal && allowLocalActions) && !FULL_SHA_RE.test(ref);

      if (isUnpinned) {
        findings.push(
          createFinding(RULE_SHA_PIN, {
            file: relPath,
            line: lineNum,
            message: `Third-party GitHub Action '${actionName}@${ref}' is not pinned to a full 40-character commit SHA (tj-actions/Shai-Hulud defense).`,
            evidence: trimmed,
            recommendation: `Pin '${actionName}' to a full 40-char commit SHA (e.g. '${actionName}@<40-hex-sha> # ${ref}').`,
          }),
        );

        // GHA-007: check if secrets.* are passed into this unpinned third-party action's with:/env: block
        const stepIndent = indent;
        for (let j = i + 1; j < Math.min(lines.length, i + 20); j += 1) {
          const nextRaw = lines[j];
          const nextCode = stripYamlComment(nextRaw);
          const nextTrimmed = nextCode.trim();
          if (!nextTrimmed) continue;
          const nextIndent = leadingSpaces(nextRaw);
          if (nextIndent <= stepIndent && nextTrimmed.startsWith('-')) break;
          if (nextIndent < stepIndent) break;
          if (/\$\{\{\s*secrets\.[^}]+\}\}/.test(nextCode)) {
            findings.push(
              createFinding(RULE_SECRET_EXPOSURE, {
                file: relPath,
                line: j + 1,
                message: `Secret expression passed into unpinned third-party action '${actionName}@${ref}'.`,
                evidence: truncate(nextTrimmed, 160),
              }),
            );
            break;
          }
        }
      }
    } else {
      const dockerMatch = code.match(USES_DOCKER_RE);
      if (dockerMatch && !SHA256_DIGEST_RE.test(dockerMatch[1])) {
        checkImagePin(relPath, lineNum, dockerMatch[1], trimmed, findings, 'Docker action');
      }
    }

    // GHA-009: container: / services: image:
    const inlineContainer = code.match(CONTAINER_INLINE_RE);
    if (inlineContainer) {
      checkImagePin(relPath, lineNum, inlineContainer[1], trimmed, findings, 'Job container image');
    } else if (inContainerBlock || inServicesBlock) {
      const imgMatch = code.match(IMAGE_LINE_RE);
      if (imgMatch) {
        checkImagePin(
          relPath,
          lineNum,
          imgMatch[1],
          trimmed,
          findings,
          inServicesBlock ? 'Service container image' : 'Job container image',
        );
      }
    }

    // GHA-003 & GHA-006: actions/checkout block
    if (CHECKOUT_RE.test(code)) {
      const checkoutIndent = indent;
      let hasPersistFalse = false;
      let hasPrHeadRef = false;
      let prHeadRefLine = lineNum;
      let prHeadRefEvidence = '';

      for (let j = i + 1; j < Math.min(lines.length, i + 20); j += 1) {
        const nextRaw = lines[j];
        const nextCode = stripYamlComment(nextRaw);
        const nextTrimmed = nextCode.trim();
        if (!nextTrimmed) continue;
        const nextIndent = leadingSpaces(nextRaw);
        if (nextIndent <= checkoutIndent && nextTrimmed.startsWith('-')) break;
        if (nextIndent < checkoutIndent) break;

        if (PERSIST_CREDS_FALSE_RE.test(nextCode)) hasPersistFalse = true;
        if (hasPullRequestTarget && PR_HEAD_REF_RE.test(nextCode)) {
          hasPrHeadRef = true;
          prHeadRefLine = j + 1;
          prHeadRefEvidence = nextTrimmed;
        }
      }

      if (hasPrHeadRef) {
        findings.push(
          createFinding(RULE_PWN_REQUEST, {
            file: relPath,
            line: prHeadRefLine,
            message: "Dangerous 'pull_request_target' workflow checks out untrusted PR head ref (pwn-request RCE risk).",
            evidence: prHeadRefEvidence,
          }),
        );
      }

      if (requirePersistFalse && !hasPersistFalse) {
        findings.push(
          createFinding(RULE_PERSIST_CREDS, {
            file: relPath,
            line: lineNum,
            message: "actions/checkout omits 'persist-credentials: false'; GITHUB_TOKEN stays persisted in .git/config.",
            evidence: trimmed,
          }),
        );
      }
    }

    // GHA-013: workflow_run downloading untrusted artifacts OR uploading secret files
    if (hasWorkflowRun && DOWNLOAD_ARTIFACT_RE.test(code)) {
      findings.push(
        createFinding(RULE_ARTIFACT, {
          file: relPath,
          line: lineNum,
          message: "Privileged 'workflow_run' workflow downloads untrusted PR artifacts (artifact poisoning risk).",
          evidence: trimmed,
        }),
      );
    }
    if (UPLOAD_SECRET_ARTIFACT_RE.test(code)) {
      findings.push(
        createFinding(RULE_ARTIFACT, {
          file: relPath,
          line: lineNum,
          message: 'Artifact upload path includes a sensitive secret or private key file.',
          evidence: trimmed,
        }),
      );
    }

    if (isRunLine || inRunBlock) {
      inspectRunOrScriptLine(relPath, lineNum, code, trimmed, findings, 'github');
    }

    checkYamlHardcodedSecret(relPath, lineNum, code, findings);
  }

  // GHA-010: Missing timeout-minutes on jobs
  if (requireJobTimeout) {
    for (const job of jobs) {
      if (!job.hasTimeout && !job.isReusableCall) {
        findings.push(
          createFinding(RULE_TIMEOUT, {
            file: relPath,
            line: job.line,
            message: `Job '${job.name}' is missing 'timeout-minutes:' (defaults to 360 minutes CI billing bomb risk).`,
            evidence: `${job.name}:`,
          }),
        );
      }
    }
  }

  return findings;
}

export function scanGitHubActionMeta(relPath, content, opts = {}) {
  const findings = [];
  const allowLocalActions = opts.allowLocalActions !== false;
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const lineNum = i + 1;
    const code = stripYamlComment(rawLine);
    const trimmed = code.trim();
    if (!trimmed) continue;

    // GHA-002: Deprecated node20 / node16 / node12 runner in action.yml
    const nodeMatch = code.match(DEPRECATED_NODE_USING_RE);
    if (nodeMatch) {
      findings.push(
        createFinding(RULE_NODE_SUNSET, {
          file: relPath,
          line: lineNum,
          message: `Action uses deprecated '${nodeMatch[1]}' runner in action.yml (upgrade to 'using: "node24"').`,
          evidence: trimmed,
        }),
      );
    }

    const usesMatch = code.match(USES_ACTION_RE);
    if (usesMatch) {
      const [, actionName, ref] = usesMatch;
      const isLocal = actionName.startsWith('./') || actionName.startsWith('.\\');
      if (!(isLocal && allowLocalActions) && !FULL_SHA_RE.test(ref)) {
        findings.push(
          createFinding(RULE_SHA_PIN, {
            file: relPath,
            line: lineNum,
            message: `Composite action reference '${actionName}@${ref}' is not pinned to a 40-character commit SHA.`,
            evidence: trimmed,
          }),
        );
      }
    }

    const dockerMatch = code.match(USES_DOCKER_RE);
    if (dockerMatch && !SHA256_DIGEST_RE.test(dockerMatch[1])) {
      checkImagePin(relPath, lineNum, dockerMatch[1], trimmed, findings, 'Docker action');
    }

    const imgMatch = code.match(IMAGE_LINE_RE);
    if (imgMatch) {
      checkImagePin(relPath, lineNum, imgMatch[1], trimmed, findings, 'Action container image');
    }

    if (PIPE_TO_SHELL_RE.test(code)) {
      findings.push(
        createFinding(RULE_REMOTE_EXEC, {
          file: relPath,
          line: lineNum,
          message: 'Remote script piped directly to shell inside composite action.',
          evidence: truncate(trimmed, 160),
        }),
      );
    }

    checkUnpinnedCliInstall(relPath, lineNum, code, trimmed, findings);
    checkYamlHardcodedSecret(relPath, lineNum, code, findings);
  }

  return findings;
}

export function scanGitLabCi(relPath, content) {
  const findings = [];
  const lines = content.split('\n');
  let inIncludeBlock = false;
  let inIncludeProject = false;
  let includeProjectLine = 1;
  let includeProjectPinned = false;
  let includeProjectEvidence = '';

  const flushIncludeProject = () => {
    if (inIncludeProject && !includeProjectPinned) {
      findings.push(
        createFinding(RULE_SHA_PIN, {
          file: relPath,
          line: includeProjectLine,
          message: "GitLab CI 'include: project' does not pin 'ref:' to a 40-character commit SHA.",
          evidence: includeProjectEvidence,
        }),
      );
    }
    inIncludeProject = false;
    includeProjectPinned = false;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const lineNum = i + 1;
    const code = stripYamlComment(rawLine);
    const trimmed = code.trim();
    if (!trimmed) continue;
    const indent = leadingSpaces(rawLine);

    if (indent === 0 && !trimmed.startsWith('-')) {
      const colon = trimmed.indexOf(':');
      if (colon > 0) {
        flushIncludeProject();
        inIncludeBlock = trimmed.slice(0, colon).trim() === 'include';
      }
    }

    if (inIncludeBlock) {
      const remoteMatch = code.match(INCLUDE_REMOTE_RE);
      if (remoteMatch) {
        const url = remoteMatch[1];
        const hasSha = /(?:\/[0-9a-fA-F]{40}\/|sha256|integrity)/i.test(url);
        if (url.toLowerCase().startsWith('http://') || !hasSha) {
          findings.push(
            createFinding(RULE_SHA_PIN, {
              file: relPath,
              line: lineNum,
              message: "GitLab CI 'include: remote' uses unpinned or insecure remote YAML reference.",
              evidence: trimmed,
            }),
          );
        }
      }
      if (/^\s*(?:-\s*)?project\s*:/i.test(code)) {
        flushIncludeProject();
        inIncludeProject = true;
        includeProjectLine = lineNum;
        includeProjectEvidence = trimmed;
      } else if (inIncludeProject) {
        const refMatch = code.match(INCLUDE_REF_RE);
        if (refMatch && FULL_SHA_RE.test(refMatch[1])) includeProjectPinned = true;
      }
    }

    const imageMatch = code.match(IMAGE_LINE_RE);
    if (imageMatch) {
      checkImagePin(relPath, lineNum, imageMatch[1], trimmed, findings, 'GitLab CI image');
    }

    inspectRunOrScriptLine(relPath, lineNum, code, trimmed, findings, 'gitlab');
    checkYamlHardcodedSecret(relPath, lineNum, code, findings);
  }

  flushIncludeProject();
  return findings;
}

export function scanAzurePipelines(relPath, content) {
  const findings = [];
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const lineNum = i + 1;
    const code = stripYamlComment(rawLine);
    const trimmed = code.trim();
    if (!trimmed) continue;

    const tmplMatch = code.match(AZURE_TEMPLATE_RE);
    if (tmplMatch) {
      const refPart = tmplMatch[1].split('@')[1] || '';
      if (!FULL_SHA_RE.test(refPart) && !/^self$/i.test(refPart)) {
        findings.push(
          createFinding(RULE_SHA_PIN, {
            file: relPath,
            line: lineNum,
            message: `Azure Pipelines template '${tmplMatch[1]}' references an unpinned repository alias.`,
            evidence: trimmed,
          }),
        );
      }
    } else if (AZURE_REPO_REF_RE.test(code)) {
      findings.push(
        createFinding(RULE_SHA_PIN, {
          file: relPath,
          line: lineNum,
          message: "Azure Pipelines repository resource tracks mutable branch/tag ref instead of a 40-char commit SHA.",
          evidence: trimmed,
        }),
      );
    }

    const inlineContainer = code.match(CONTAINER_INLINE_RE);
    if (inlineContainer) {
      checkImagePin(relPath, lineNum, inlineContainer[1], trimmed, findings, 'Azure container image');
    } else {
      const imageMatch = code.match(IMAGE_LINE_RE);
      if (imageMatch) {
        checkImagePin(relPath, lineNum, imageMatch[1], trimmed, findings, 'Azure container image');
      }
    }

    inspectRunOrScriptLine(relPath, lineNum, code, trimmed, findings, 'azure');
    checkYamlHardcodedSecret(relPath, lineNum, code, findings);
  }

  return findings;
}
