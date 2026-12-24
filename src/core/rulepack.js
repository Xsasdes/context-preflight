import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { redactLine } from './redact.js';

export const RULEPACK_SCHEMA = 'context-preflight-rulepack/v1';

export const MAX_RULES_PER_PACK = 100;
export const MAX_GROUPS_PER_RULE = 20;
export const MAX_TERMS_PER_GROUP = 100;
export const MAX_TERM_LENGTH = 128;
export const MAX_WINDOW_LINES = 500;
export const MAX_REGEX_LENGTH = 200;
export const RULE_ID_RE = /^[a-z0-9][a-z0-9._/-]{1,79}$/i;

export function isValidRuleId(id) {
  return (
    typeof id === 'string' &&
    id.length >= 2 &&
    id.length <= 80 &&
    RULE_ID_RE.test(id) &&
    !id.includes('..')
  );
}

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

function hasNestedQuantifiers(pattern) {
  // Scan pattern tracking character classes and parenthesized groups to detect quantified groups containing quantifiers
  const stack = [];
  let inCharClass = false;

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === '\\') {
      i += 1; // skip escaped char
      continue;
    }
    if (inCharClass) {
      if (ch === ']') inCharClass = false;
      continue;
    }
    if (ch === '[') {
      inCharClass = true;
      continue;
    }
    if (ch === '(') {
      stack.push({ hasQuantifier: false, hasAlternation: false });
      continue;
    }
    if (ch === '|') {
      if (stack.length > 0) {
        stack[stack.length - 1].hasAlternation = true;
      }
      continue;
    }
    if (ch === ')') {
      const group = stack.pop();
      if (!group) continue;
      const next = pattern[i + 1];
      const isQuantified = next === '+' || next === '*' || next === '{';
      if (isQuantified && (group.hasQuantifier || group.hasAlternation)) {
        return true;
      }
      if (stack.length > 0 && (group.hasQuantifier || isQuantified)) {
        stack[stack.length - 1].hasQuantifier = true;
      }
      continue;
    }
    if (ch === '+' || ch === '*' || ch === '{') {
      // Reject directly stacked quantifiers like ++, *+, *?, Wait: lazy +? or *? is fine, but ++, *+, **, {1,}+ are not
      const prev = pattern[i - 1];
      if ((ch === '+' || ch === '*') && (prev === '+' || prev === '*' || prev === '}')) {
        return true;
      }
      if (stack.length > 0) {
        stack[stack.length - 1].hasQuantifier = true;
      }
    }
  }
  return false;
}

export function compileSafeRegex(pattern, flags = 'i', label = 'pattern') {
  if (typeof pattern !== 'string' || pattern.length === 0) {
    throw new Error(`Invalid rulepack ${label}: must be a non-empty string.`);
  }
  if (pattern.length > MAX_REGEX_LENGTH) {
    throw new Error(`Rulepack ${label} exceeds maximum length (${MAX_REGEX_LENGTH}).`);
  }
  const flagStr = String(flags ?? '');
  if (/[gy]/.test(flagStr) || /[^imsu]/.test(flagStr)) {
    throw new Error(`Rulepack ${label} contains disallowed regex flags "${flagStr}" (g/y are forbidden).`);
  }
  if (/\\[1-9]/.test(pattern)) {
    throw new Error(`Rulepack ${label} contains disallowed regex backreference.`);
  }
  if (hasNestedQuantifiers(pattern)) {
    throw new Error(`Rulepack ${label} rejected due to potentially unsafe nested quantifiers.`);
  }
  return new RegExp(pattern, flagStr);
}

function compileMatchFiles(matchFiles) {
  if (!matchFiles || typeof matchFiles !== 'object' || Array.isArray(matchFiles)) {
    throw new Error('Rulepack matchFiles must be a plain object.');
  }
  const basenames = new Set(
    (Array.isArray(matchFiles.basenames) ? matchFiles.basenames : [])
      .filter((s) => typeof s === 'string' && s.length > 0 && s.length <= 128)
      .map((s) => s.toLowerCase())
  );
  const nameKeywords = (Array.isArray(matchFiles.nameKeywords) ? matchFiles.nameKeywords : [])
    .filter((s) => typeof s === 'string' && s.length > 0 && s.length <= 64)
    .map((s) => s.toLowerCase());
  const extensions = (Array.isArray(matchFiles.extensions) ? matchFiles.extensions : [])
    .filter((s) => typeof s === 'string' && s.length > 0 && s.length <= 32)
    .map((s) => s.toLowerCase());

  return {
    type: 'declarative',
    test(relPath) {
      const base = path.posix.basename(String(relPath ?? '')).toLowerCase();
      if (!base) return false;
      if (basenames.has(base)) return true;
      if (nameKeywords.length > 0 && extensions.length > 0) {
        const extOk = extensions.some((ext) => base.endsWith(ext));
        if (extOk && nameKeywords.some((kw) => base.includes(kw))) {
          return true;
        }
      }
      return false;
    }
  };
}

function validatePositiveInt(value, fieldName, maxVal) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > maxVal) {
    throw new Error(
      `Invalid rulepack matcher.${fieldName}: must be an integer between 1 and ${maxVal}.`
    );
  }
  return value;
}

export function loadRulepackFile(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`Invalid JSON in rulepack ${path.basename(filePath)}.`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Rulepack ${path.basename(filePath)} must be a JSON object.`);
  }
  if (parsed.schemaVersion !== RULEPACK_SCHEMA) {
    throw new Error(
      `Unsupported rulepack schemaVersion "${parsed.schemaVersion}" in ${path.basename(filePath)}. Expected "${RULEPACK_SCHEMA}".`
    );
  }
  if (!parsed.packId || !Array.isArray(parsed.rules)) {
    throw new Error(`Rulepack ${path.basename(filePath)} must define "packId" and an array of "rules".`);
  }
  if (parsed.rules.length > MAX_RULES_PER_PACK) {
    throw new Error(
      `Rulepack "${parsed.packId}" exceeds maximum of ${MAX_RULES_PER_PACK} rules.`
    );
  }

  for (const rule of parsed.rules) {
    if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
      throw new Error(`Rulepack "${parsed.packId}" contains a non-object rule entry.`);
    }
    if (!isValidRuleId(rule.id)) {
      throw new Error(
        `Rulepack "${parsed.packId}" contains an invalid rule id (must be 2-80 chars matching /^[a-z0-9][a-z0-9._/-]{1,79}$/i without "..").`
      );
    }
  }

  return parsed;
}

function matchesRuleScope(doc, fileMatcher, applyToTextSources) {
  if (doc.sourceType === 'text') {
    return applyToTextSources !== false;
  }
  if (!fileMatcher) return true;
  return fileMatcher.test(doc.rawRelPath ?? doc.displayPath);
}

export function compileRulepack(
  pack,
  { includeDeprecated = false, trustedSource = 'explicit' } = {}
) {
  if (!pack || !Array.isArray(pack.rules)) {
    throw new Error('Invalid rulepack object.');
  }
  if (pack.rules.length > MAX_RULES_PER_PACK) {
    throw new Error(`Rulepack exceeds maximum of ${MAX_RULES_PER_PACK} rules.`);
  }

  const compiledRules = [];

  for (const rule of pack.rules) {
    if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
      throw new Error('Rulepack contains a non-object rule entry.');
    }
    if (!isValidRuleId(rule.id)) {
      throw new Error(
        'Rulepack contains an invalid rule id (must be 2-80 chars matching /^[a-z0-9][a-z0-9._/-]{1,79}$/i without "..").'
      );
    }
    if (!rule.matcher) continue;
    if (rule.status === 'deprecated' && !includeDeprecated) continue;

    if (trustedSource === 'repo') {
      if (rule.filePattern !== undefined) {
        throw new Error(
          `Repo rulepack rule "${rule.id}" cannot use regex "filePattern"; use declarative "matchFiles" instead.`
        );
      }
      if (rule.matcher.type !== 'window-cluster') {
        throw new Error(
          `Repo rulepack rule "${rule.id}" only supports "window-cluster" matchers.`
        );
      }
    }

    let fileMatcher = null;
    if (rule.matchFiles) {
      fileMatcher = compileMatchFiles(rule.matchFiles);
    } else if (rule.filePattern) {
      const regex = compileSafeRegex(rule.filePattern, 'i', `filePattern (${rule.id})`);
      fileMatcher = { type: 'regex', test: (p) => regex.test(String(p ?? '')) };
    }

    const applyToTextSources = rule.applyToTextSources ?? true;
    const sourceTag = `rulepack:${pack.packId}@${pack.version ?? '0.0.0'}`;

    if (rule.matcher.type === 'window-cluster') {
      const windowLines = validatePositiveInt(
        rule.matcher.windowLines ?? 30,
        'windowLines',
        MAX_WINDOW_LINES
      );
      const minGroups = validatePositiveInt(
        rule.matcher.minGroups ?? 3,
        'minGroups',
        MAX_GROUPS_PER_RULE
      );

      if (!Array.isArray(rule.matcher.groups) || rule.matcher.groups.length === 0) {
        throw new Error(`Rule "${rule.id}" window-cluster matcher must define non-empty groups.`);
      }
      if (rule.matcher.groups.length > MAX_GROUPS_PER_RULE) {
        throw new Error(
          `Rule "${rule.id}" exceeds maximum of ${MAX_GROUPS_PER_RULE} matcher groups.`
        );
      }

      const groups = rule.matcher.groups.map((g) => {
        if (!g || typeof g.name !== 'string' || !Array.isArray(g.terms)) {
          throw new Error(`Rule "${rule.id}" contains an invalid matcher group.`);
        }
        if (g.terms.length > MAX_TERMS_PER_GROUP) {
          throw new Error(
            `Rule "${rule.id}" group "${g.name}" exceeds maximum of ${MAX_TERMS_PER_GROUP} terms.`
          );
        }
        const regexes = g.terms.map((t) => {
          if (typeof t !== 'string' || t.length === 0 || t.length > MAX_TERM_LENGTH) {
            throw new Error(
              `Rule "${rule.id}" group "${g.name}" contains a term exceeding ${MAX_TERM_LENGTH} characters.`
            );
          }
          return { term: t, regex: compileTermRegex(t) };
        });
        return { name: g.name, regexes };
      });

      compiledRules.push({
        ...rule,
        source: sourceTag,
        check(doc) {
          if (!matchesRuleScope(doc, fileMatcher, applyToTextSources)) {
            return [];
          }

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

            // Strict '< windowLines' so windowLines=3 spans lines [L, L+1, L+2]
            while (j < hits.length && hits[j].line - startLine < windowLines) {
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
              i = Math.max(j, i + 1);
            } else {
              i++;
            }
          }

          return findings;
        }
      });
    } else if (rule.matcher.type === 'pattern') {
      const regex = compileSafeRegex(
        rule.matcher.pattern,
        rule.matcher.flags ?? 'i',
        `matcher.pattern (${rule.id})`
      );

      compiledRules.push({
        ...rule,
        source: sourceTag,
        check(doc) {
          if (!matchesRuleScope(doc, fileMatcher, applyToTextSources)) {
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
    } else {
      throw new Error(`Unsupported matcher type "${rule.matcher.type}" in rule "${rule.id}".`);
    }
  }

  return compiledRules;
}
