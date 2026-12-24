import fs from 'node:fs';
import path from 'node:path';
import { BUILTIN_RULES } from '../rules/index.js';
import { normalizeSafeIgnorePattern } from './ignore.js';
import { assertSafeFilePath } from './path-safety.js';
import { redactText, sanitizeDisplayText } from './redact.js';
import {
  DEFAULT_RULEPACK_PATH,
  RULEPACK_SCHEMA,
  compileRulepack,
  loadRulepackFile
} from './rulepack.js';

export const SEVERITY_RANK = { none: 0, info: 1, warn: 2, error: 3 };
export const MAX_CONFIG_BYTES = 256 * 1024; // 256 KiB

function isSensitiveOrUnsafePath(rawRelPath) {
  if (typeof rawRelPath !== 'string' || !rawRelPath) return false;
  return (
    redactText(rawRelPath) !== rawRelPath ||
    sanitizeDisplayText(rawRelPath, 0) !== rawRelPath
  );
}

export function loadProjectConfig(rootDir, explicitConfigPath) {
  const isExplicit = Boolean(explicitConfigPath);
  const target = isExplicit
    ? path.resolve(explicitConfigPath)
    : rootDir
      ? path.join(rootDir, '.context-preflight.json')
      : null;

  if (!target) {
    return { configPath: null, config: {} };
  }

  let lstat;
  try {
    if (isExplicit) {
      if (rootDir) {
        const checked = assertSafeFilePath(rootDir, target, { requireInsideRoot: false });
        lstat = checked.lstat;
      } else {
        lstat = fs.lstatSync(target);
        if (lstat.isSymbolicLink()) {
          const err = new Error('Refusing to load symlinked configuration file.');
          err.code = 'SYMLINK';
          throw err;
        }
      }
    } else {
      const checked = assertSafeFilePath(rootDir, target, { requireInsideRoot: true });
      lstat = checked.lstat;
    }
  } catch (err) {
    if (!isExplicit && err && err.code === 'ENOENT') {
      return { configPath: null, config: {} };
    }
    throw err;
  }

  if (!lstat.isFile()) {
    throw new Error('Configuration file must be a regular file.');
  }
  if (lstat.size > MAX_CONFIG_BYTES) {
    throw new Error(`Configuration file exceeds maximum size (${MAX_CONFIG_BYTES} bytes).`);
  }

  const raw = fs.readFileSync(target, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('Invalid JSON in configuration file.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Configuration file must contain a JSON object.');
  }
  return { configPath: target, config: parsed };
}

function parseDisableDirective(lineText, directiveName) {
  const idx = lineText.indexOf(directiveName);
  if (idx === -1) return null;
  const rest = lineText.slice(idx + directiveName.length).trim();
  const cleaned = rest.replace(/\*\/|-->$/, '').trim();
  if (!cleaned) return { all: true, ids: new Set() };
  const ids = cleaned
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return { all: false, ids: new Set(ids) };
}

function buildDisableMap(entries) {
  const disabledByLine = new Map();
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const sameLine = parseDisableDirective(entry.text, 'context-preflight-disable-line');
    if (sameLine) {
      disabledByLine.set(entry.line, sameLine);
    }
    const nextLine = parseDisableDirective(entry.text, 'context-preflight-disable-next-line');
    if (nextLine && entries[i + 1]) {
      disabledByLine.set(entries[i + 1].line, nextLine);
    }
  }
  return disabledByLine;
}

function isDisabled(disabledByLine, line, ruleId) {
  const spec = disabledByLine.get(line);
  if (!spec) return false;
  return spec.all || spec.ids.has(ruleId);
}

function resolveRepoRulepackPath(rootDir, packPath) {
  if (!rootDir) {
    throw new Error('Cannot resolve repository rulepack without rootDir.');
  }
  if (typeof packPath !== 'string' || !packPath.trim()) {
    throw new Error('Invalid repository rulepack path.');
  }
  const candidate = path.resolve(rootDir, packPath);
  const checked = assertSafeFilePath(rootDir, candidate, { requireInsideRoot: true });
  if (!checked.lstat.isFile()) {
    throw new Error('Repository rulepack must be a regular file.');
  }
  return checked.realTarget;
}

/**
 * Exit code convention (Claude Code Hook native semantics):
 *   0 = pass (no warn/block findings)
 *   1 = warn / isolation suggested (non-blocking)
 *   2 = high-risk block (severity >= blockOn)
 */
export function computeExitCode(findings, blockOn = 'error') {
  const blockThreshold = SEVERITY_RANK[blockOn] ?? SEVERITY_RANK.error;
  if (blockThreshold === 0) return 0;

  const hasBlock = findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= blockThreshold);
  if (hasBlock) return 2;

  const hasWarn = findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= SEVERITY_RANK.warn);
  if (hasWarn) return 1;

  return 0;
}

export function createScanSession(options = {}) {
  const {
    config = {},
    extraPacks = [],
    includeDeprecated = false,
    blockOn = 'error',
    enforceBuiltinSecrets = false,
    tolerantRepoPacks = false,
    rootDir = process.cwd()
  } = options;

  const loadedPacks = [];
  const rulepackRules = [];
  const configWarnings = [];
  let repoConfigIncomplete = false;

  const defaultPack = loadRulepackFile(DEFAULT_RULEPACK_PATH);
  loadedPacks.push({ pack: defaultPack, trustedSource: 'builtin' });
  rulepackRules.push(
    ...compileRulepack(defaultPack, { includeDeprecated, trustedSource: 'builtin' })
  );

  const repoPackList = Array.isArray(config.rulepacks) ? config.rulepacks : [];
  for (const repoPackPath of repoPackList) {
    try {
      const safePath = resolveRepoRulepackPath(rootDir, repoPackPath);
      const pack = loadRulepackFile(safePath);
      const compiled = compileRulepack(pack, { includeDeprecated, trustedSource: 'repo' });
      loadedPacks.push({ pack, trustedSource: 'repo' });
      rulepackRules.push(...compiled);
    } catch (err) {
      if (!tolerantRepoPacks) {
        throw err;
      }
      repoConfigIncomplete = true;
      configWarnings.push('invalid_repo_rulepack');
    }
  }

  for (const explicitPackPath of extraPacks) {
    const pack = loadRulepackFile(path.resolve(explicitPackPath));
    const compiled = compileRulepack(pack, { includeDeprecated, trustedSource: 'explicit' });
    loadedPacks.push({ pack, trustedSource: 'explicit' });
    rulepackRules.push(...compiled);
  }

  const allRules = [...BUILTIN_RULES, ...rulepackRules];
  const ruleOverrides =
    config.rules && typeof config.rules === 'object' && !Array.isArray(config.rules)
      ? config.rules
      : {};
  const findings = [];
  const ignoreMap = new Map();
  const omittedSensitiveIgnorePaths = new Set();
  let documentsScanned = 0;

  function scanDocument(doc) {
    documentsScanned += 1;
    const isRulepackDefinition = doc.entries.some((e) => e.text.includes(RULEPACK_SCHEMA));
    const enrichedDoc = { ...doc, isRulepackDefinition };
    const disabledByLine = buildDisableMap(doc.entries);
    const docFindings = [];

    for (const rule of allRules) {
      // Never run community rulepack heuristics against rulepack JSON definitions themselves
      if (isRulepackDefinition && String(rule.source ?? '').startsWith('rulepack:')) {
        continue;
      }

      const isBuiltin = rule.source === 'builtin';
      const canEmitBuiltinSecret =
        isBuiltin && (rule.category === 'secret' || rule.id === 'env/unofficial-endpoint-or-proxy');
      const override = ruleOverrides[rule.id];

      if (override === 'off' && !(enforceBuiltinSecrets && canEmitBuiltinSecret)) {
        continue;
      }

      const rawFindings = rule.check(enrichedDoc, { config }) ?? [];
      for (const item of rawFindings) {
        const isEnforcedSecret =
          enforceBuiltinSecrets && isBuiltin && item.category === 'secret';

        // If rule was turned off in repo config, only allow enforced builtin secret findings through
        if (override === 'off' && !isEnforcedSecret) {
          continue;
        }

        // Inline disable directives cannot exempt builtin secret rules when enforceBuiltinSecrets is true
        if (!isEnforcedSecret && isDisabled(disabledByLine, item.line, item.ruleId)) {
          continue;
        }

        let severity = item.severity;
        if (override && ['info', 'warn', 'error'].includes(override)) {
          if (
            !isEnforcedSecret ||
            (SEVERITY_RANK[override] ?? 0) >= (SEVERITY_RANK[item.severity] ?? 0)
          ) {
            severity = override;
          }
        }

        docFindings.push({
          ...item,
          severity,
          sourceType: doc.sourceType
        });
      }
    }

    // Collect all lines in this document that have a secret finding
    const secretLines = new Set(
      docFindings.filter((f) => f.category === 'secret').map((f) => f.line)
    );

    const safeFile = sanitizeDisplayText(doc.displayPath, 200);
    const hasSensitivePath =
      doc.sourceType === 'file' && !doc.isOutsideRoot && doc.rawRelPath
        ? isSensitiveOrUnsafePath(doc.rawRelPath)
        : false;
    const rawIgnoreCandidate =
      doc.sourceType === 'file' && !doc.isOutsideRoot && doc.rawRelPath && !hasSensitivePath
        ? normalizeSafeIgnorePattern(doc.rawRelPath)
        : null;

    for (const f of docFindings) {
      const onSecretLine = secretLines.has(f.line);
      // 仅允许固定占位符，规则返回的片段不能让凭据原文重新进入报告。
      let snippet = f.snippet;
      if (onSecretLine) {
        if (f.category !== 'secret') {
          snippet = '[REDACTED: line contains potential credential]';
        } else if (snippet !== '[REDACTED_CREDENTIALS]' && snippet !== '[REDACTED_PRIVATE_KEY]') {
          snippet = '[REDACTED]';
        }
      } else if (snippet) {
        snippet = sanitizeDisplayText(snippet, 200);
      }

      const sanitizedFinding = {
        ...f,
        file: safeFile,
        title: f.title ? sanitizeDisplayText(f.title, 200) : f.title,
        message: f.message ? sanitizeDisplayText(f.message, 400) : f.message,
        remediation: f.remediation ? sanitizeDisplayText(f.remediation, 300) : f.remediation,
        snippet,
        ...(onSecretLine ? { containsSecretOnLine: true } : {})
      };

      findings.push(sanitizedFinding);

      if (f.suggestIgnore) {
        if (hasSensitivePath) {
          omittedSensitiveIgnorePaths.add(doc.rawRelPath);
        } else if (rawIgnoreCandidate) {
          const existing = ignoreMap.get(rawIgnoreCandidate) ?? new Set();
          existing.add(f.ruleId);
          ignoreMap.set(rawIgnoreCandidate, existing);
        }
      }
    }
  }

  function finalize({ skippedFiles = [], incomplete = false } = {}) {
    findings.sort((a, b) => {
      if (a.file !== b.file) return a.file.localeCompare(b.file);
      if (a.line !== b.line) return a.line - b.line;
      if (SEVERITY_RANK[b.severity] !== SEVERITY_RANK[a.severity]) {
        return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      }
      return a.ruleId.localeCompare(b.ruleId);
    });

    const counts = { error: 0, warn: 0, info: 0 };
    for (const f of findings) {
      counts[f.severity] = (counts[f.severity] ?? 0) + 1;
    }

    const ignoreSuggestions = [...ignoreMap.entries()]
      .map(([pattern, reasons]) => ({ pattern, reasons: [...reasons].sort() }))
      .sort((a, b) => a.pattern.localeCompare(b.pattern));

    const exitCode = computeExitCode(findings, blockOn);
    const isIncomplete = Boolean(incomplete || repoConfigIncomplete || skippedFiles.length > 0);
    const outcome =
      exitCode === 2
        ? 'block'
        : exitCode === 1
          ? 'warn'
          : isIncomplete
            ? 'incomplete'
            : 'pass';

    return {
      schemaVersion: 'context-preflight-report/v1',
      loadedRulepacks: loadedPacks.map(({ pack }) => ({
        packId: pack.packId,
        version: pack.version,
        updatedAt: pack.updatedAt
      })),
      summary: {
        documentsScanned,
        totalFindings: findings.length,
        counts,
        blockOn,
        exitCode,
        incomplete: isIncomplete,
        skippedCount: skippedFiles.length,
        omittedSensitiveIgnoreSuggestions: omittedSensitiveIgnorePaths.size,
        outcome
      },
      findings,
      skippedFiles,
      ignoreSuggestions,
      ...(configWarnings.length > 0 ? { configWarnings } : {})
    };
  }

  return { scanDocument, finalize };
}

export function scanDocuments(documents, options = {}) {
  const session = createScanSession(options);
  for (const doc of documents) {
    session.scanDocument(doc);
  }
  return session.finalize({
    skippedFiles: options.skippedFiles ?? [],
    incomplete: options.incomplete ?? false
  });
}
