import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { redactLine } from './redact.js';

export const RULEPACK_SCHEMA = 'context-preflight-rulepack/v1';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_RULEPACK_PATH = path.resolve(
  __dirname,
  '../../rulepacks/community-default.json'
);

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function compileTermRegex(term) {
  const escaped = escapeRegex(term);
  const startsWord = /^[A-Za-z0-9_]/.test(term);
  const endsWord = /[A-Za-z0-9_]$/.test(term);
  const prefix = startsWord ? '(?<![A-Za-z0-9_])' : '';
  const suffix = endsWord ? '(?![A-Za-z0-9_])' : '';
  return new RegExp(`${prefix}${escaped}${suffix}`, 'i');
}

export function loadRulepackFile(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in rulepack ${filePath}: ${err.message}`);
  }

  if (parsed.schemaVersion !== RULEPACK_SCHEMA) {
    throw new Error(
      `Unsupported rulepack schemaVersion "${parsed.schemaVersion}" in ${filePath}. Expected "${RULEPACK_SCHEMA}".`
    );
  }
  if (!parsed.packId || !Array.isArray(parsed.rules)) {
    throw new Error(`Rulepack ${filePath} must define "packId" and an array of "rules".`);
  }

  return parsed;
}

function matchesRuleScope(doc, fileRegex, applyToTextSources) {
  if (!fileRegex) return true;
  if (doc.sourceType === 'text') {
    return applyToTextSources !== false;
  }
  return fileRegex.test(doc.displayPath);
}

export function compileRulepack(pack, { includeDeprecated = false } = {}) {
  const compiledRules = [];

  for (const rule of pack.rules) {
    if (!rule.id || !rule.matcher) continue;
    if (rule.status === 'deprecated' && !includeDeprecated) continue;

    const fileRegex = rule.filePattern ? new RegExp(rule.filePattern, 'i') : null;
    const applyToTextSources = rule.applyToTextSources ?? true;
    const sourceTag = `rulepack:${pack.packId}@${pack.version ?? '0.0.0'}`;

    if (rule.matcher.type === 'window-cluster') {
      const groups = (rule.matcher.groups ?? []).map((g) => ({
        name: g.name,
        regexes: (g.terms ?? []).map((t) => ({ term: t, regex: compileTermRegex(t) }))
      }));

      compiledRules.push({
        ...rule,
        source: sourceTag,
        check(doc) {
          if (!matchesRuleScope(doc, fileRegex, applyToTextSources)) {
            return [];
          }

          const windowLines = Number(rule.matcher.windowLines ?? 30);
          const minGroups = Number(rule.matcher.minGroups ?? 3);
          const hits = [];

          for (const entry of doc.entries) {
            for (const group of groups) {
              for (const item of group.regexes) {
                if (item.regex.test(entry.text)) {
                  hits.push({
                    line: entry.line,
                    group: group.name,
                    term: item.term,
                    text: entry.text
                  });
                  break;
                }
              }
            }
          }

          if (hits.length === 0) return [];

          const findings = [];
          let i = 0;
          while (i < hits.length) {
            const startLine = hits[i].line;
            const groupSet = new Set();
            const matchedTerms = new Set();
            let j = i;
            let endLine = startLine;

            while (j < hits.length && hits[j].line - startLine <= windowLines) {
              groupSet.add(hits[j].group);
              matchedTerms.add(hits[j].term);
              endLine = hits[j].line;
              j++;
            }

            if (groupSet.size >= minGroups) {
              findings.push({
                ruleId: rule.id,
                category: rule.category ?? 'classifier',
                severity: rule.severity ?? 'warn',
                source: sourceTag,
                status: rule.status ?? 'active',
                lastObserved: rule.lastObserved ?? null,
                surfaces: rule.surfaces ?? [],
                title: rule.title,
                message: `${rule.rationale} (Matched ${groupSet.size} signal groups across lines ${startLine}-${endLine}: ${[...groupSet].join(', ')})`,
                remediation: rule.remediation,
                suggestIgnore: Boolean(rule.suggestIgnore),
                line: startLine,
                endLine,
                snippet: redactLine(hits[i].text),
                meta: {
                  matchedGroups: [...groupSet],
                  matchedTermCount: matchedTerms.size
                }
              });
              i = j;
            } else {
              i++;
            }
          }

          return findings;
        }
      });
    } else if (rule.matcher.type === 'pattern') {
      const flags = rule.matcher.flags ?? 'i';
      const regex = new RegExp(rule.matcher.pattern, flags);

      compiledRules.push({
        ...rule,
        source: sourceTag,
        check(doc) {
          if (!matchesRuleScope(doc, fileRegex, applyToTextSources)) {
            return [];
          }
          const findings = [];
          for (const entry of doc.entries) {
            if (regex.test(entry.text)) {
              findings.push({
                ruleId: rule.id,
                category: rule.category ?? 'context',
                severity: rule.severity ?? 'warn',
                source: sourceTag,
                status: rule.status ?? 'active',
                lastObserved: rule.lastObserved ?? null,
                surfaces: rule.surfaces ?? [],
                title: rule.title,
                message: rule.rationale,
                remediation: rule.remediation,
                suggestIgnore: Boolean(rule.suggestIgnore),
                line: entry.line,
                snippet: redactLine(entry.text)
              });
            }
          }
          return findings;
        }
      });
    }
  }

  return compiledRules;
}
