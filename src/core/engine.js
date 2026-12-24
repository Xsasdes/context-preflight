import fs from 'node:fs';
import path from 'node:path';
import { BUILTIN_RULES } from '../rules/index.js';
import { normalizeSafeIgnorePattern } from './ignore.js';
import { sanitizeDisplayText } from './redact.js';
import {
  DEFAULT_RULEPACK_PATH,
  RULEPACK_SCHEMA,
  compileRulepack,
  loadRulepackFile
} from './rulepack.js';

export const SEVERITY_RANK = { none: 0, info: 1, warn: 2, error: 3 };

export function loadProjectConfig(rootDir, explicitConfigPath) {
  const target = explicitConfigPath
    ? path.resolve(explicitConfigPath)
    : rootDir
      ? path.join(rootDir, '.context-preflight.json')
      : null;

  if (!target || !fs.existsSync(target)) {
    return { configPath: null, config: {} };
  }
  const raw = fs.readFileSync(target, 'utf8');
  return { configPath: target, config: JSON.parse(raw) };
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
  const realRoot = fs.realpathSync(rootDir);
  const candidate = path.resolve(rootDir, packPath);
  const realPack = fs.realpathSync(candidate);
  if (realPack !== realRoot && !realPack.startsWith(realRoot + path.sep)) {
    throw new Error('Refusing to load repository rulepack outside repository root.');
  }
  return realPack;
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
    rootDir = process.cwd()
  } = options;

  const loadedPacks = [];
  const defaultPack = loadRulepackFile(DEFAULT_RULEPACK_PATH);
  loadedPacks.push({ pack: defaultPack, trustedSource: 'builtin' });

  for (const repoPackPath of config.rulepacks ?? []) {
    const safePath = resolveRepoRulepackPath(rootDir, repoPackPath);
    loadedPacks.push({ pack: loadRulepackFile(safePath), trustedSource: 'repo' });
  }

  for (const explicitPackPath of extraPacks) {
    loadedPacks.push({
      pack: loadRulepackFile(path.resolve(explicitPackPath)),
      trustedSource: 'explicit'
    });
  }

  const rulepackRules = loadedPacks.flatMap(({ pack, trustedSource }) =>
    compileRulepack(pack, { includeDeprecated, trustedSource })
  );

  const allRules = [...BUILTIN_RULES, ...rulepackRules];
  const ruleOverrides = config.rules ?? {};
  const findings = [];
  const ignoreMap = new Map();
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
    const rawIgnoreCandidate =
      doc.sourceType === 'file' && !doc.isOutsideRoot && doc.rawRelPath
        ? normalizeSafeIgnorePattern(doc.rawRelPath)
        : null;

    for (const f of docFindings) {
      const onSecretLine = secretLines.has(f.line);
      const snippet =
        onSecretLine && f.category !== 'secret'
          ? '[REDACTED: line contains potential credential]'
          : f.snippet
            ? sanitizeDisplayText(f.snippet, 200)
            : f.snippet;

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

      if (f.suggestIgnore && rawIgnoreCandidate) {
        const existing = ignoreMap.get(rawIgnoreCandidate) ?? new Set();
        existing.add(f.ruleId);
        ignoreMap.set(rawIgnoreCandidate, existing);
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
    const isIncomplete = Boolean(incomplete || skippedFiles.length > 0);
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
        outcome
      },
      findings,
      skippedFiles,
      ignoreSuggestions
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
