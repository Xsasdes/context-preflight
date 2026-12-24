import fs from 'node:fs';
import path from 'node:path';
import { BUILTIN_RULES } from '../rules/index.js';
import { redactSensitiveText } from './redact.js';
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

export function scanDocuments(documents, options = {}) {
  const {
    config = {},
    extraPacks = [],
    includeDeprecated = false,
    blockOn = 'error'
  } = options;

  const loadedPacks = [];
  const defaultPack = loadRulepackFile(DEFAULT_RULEPACK_PATH);
  loadedPacks.push(defaultPack);

  const packPaths = [...(config.rulepacks ?? []), ...extraPacks];
  for (const packPath of packPaths) {
    loadedPacks.push(loadRulepackFile(path.resolve(packPath)));
  }

  const rulepackRules = loadedPacks.flatMap((pack) =>
    compileRulepack(pack, { includeDeprecated })
  );

  const allRules = [...BUILTIN_RULES, ...rulepackRules];
  const ruleOverrides = config.rules ?? {};
  const findings = [];

  for (const doc of documents) {
    const isRulepackDefinition = doc.entries.some((e) => e.text.includes(RULEPACK_SCHEMA));
    const enrichedDoc = { ...doc, isRulepackDefinition };
    const disabledByLine = buildDisableMap(doc.entries);

    for (const rule of allRules) {
      // Never run community rulepack heuristics against rulepack JSON definitions themselves
      if (isRulepackDefinition && String(rule.source ?? '').startsWith('rulepack:')) {
        continue;
      }

      const override = ruleOverrides[rule.id];
      if (override === 'off') continue;

      const rawFindings = rule.check(enrichedDoc, { config }) ?? [];
      for (const item of rawFindings) {
        if (isDisabled(disabledByLine, item.line, item.ruleId)) continue;
        const severity =
          override && ['info', 'warn', 'error'].includes(override)
            ? override
            : item.severity;

        findings.push({
          ...item,
          message: item.message ? redactSensitiveText(item.message) : item.message,
          snippet: item.snippet ? redactSensitiveText(item.snippet) : item.snippet,
          severity,
          file: doc.displayPath,
          sourceType: doc.sourceType
        });
      }
    }
  }

  findings.sort((a, b) => {
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    if (a.line !== b.line) return a.line - b.line;
    if (SEVERITY_RANK[b.severity] !== SEVERITY_RANK[a.severity]) {
      return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    }
    return a.ruleId.localeCompare(b.ruleId);
  });

  const counts = { error: 0, warn: 0, info: 0 };
  const ignoreMap = new Map();

  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
    if (f.suggestIgnore && f.sourceType === 'file' && f.file && !f.file.startsWith('<')) {
      const existing = ignoreMap.get(f.file) ?? new Set();
      existing.add(f.ruleId);
      ignoreMap.set(f.file, existing);
    }
  }

  const ignoreSuggestions = [...ignoreMap.entries()]
    .map(([pattern, reasons]) => ({ pattern, reasons: [...reasons].sort() }))
    .sort((a, b) => a.pattern.localeCompare(b.pattern));

  const exitCode = computeExitCode(findings, blockOn);

  return {
    schemaVersion: 'context-preflight-report/v1',
    loadedRulepacks: loadedPacks.map((p) => ({
      packId: p.packId,
      version: p.version,
      updatedAt: p.updatedAt
    })),
    summary: {
      documentsScanned: documents.length,
      totalFindings: findings.length,
      counts,
      blockOn,
      exitCode,
      outcome: exitCode === 2 ? 'block' : exitCode === 1 ? 'warn' : 'pass'
    },
    findings,
    ignoreSuggestions
  };
}
