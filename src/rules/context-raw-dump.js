import { redactLine } from '../core/redact.js';

const STREAM_JSON_KEYS = [
  '"type"',
  '"session_id"',
  '"tool_result"',
  '"tool_use"',
  '"assistant"',
  '"parentUuid"',
  '"message"'
];

const DB_DUMP_HEADER_RE =
  /^--\s*(?:PostgreSQL database dump|MySQL dump|MariaDB dump|SQLite dump|Dumped by pg_dump)/i;
const SQL_INSERT_RE = /^(?:INSERT INTO\s+|COPY\s+\S+\s*\([^)]+\)\s+FROM\s+stdin;)/i;

export default {
  id: 'context/raw-stream-or-dump-payload',
  category: 'context',
  severity: 'warn',
  source: 'builtin',
  title: 'Raw agent stream-json transcript or database dump detected',
  remediation:
    'Isolate raw stream-json transcripts and SQL dumps via .claudeignore instead of feeding them into a live session (prevents cascading session poisoning and quota burn).',
  suggestIgnore: true,
  check(doc) {
    const findings = [];

    // 1) Detect Claude / Agent stream-json or JSONL session transcripts
    let streamLineCount = 0;
    let firstStreamEntry = null;
    for (const entry of doc.entries) {
      const trimmed = entry.text.trim();
      if (trimmed.length < 20 || !trimmed.startsWith('{') || !trimmed.endsWith('}')) {
        continue;
      }
      let keyHits = 0;
      for (const k of STREAM_JSON_KEYS) {
        if (trimmed.includes(k)) keyHits++;
      }
      if (keyHits >= 2) {
        streamLineCount++;
        if (!firstStreamEntry) firstStreamEntry = entry;
      }
    }

    if (streamLineCount >= 5 && firstStreamEntry) {
      findings.push({
        ruleId: 'context/raw-stream-or-dump-payload',
        category: 'context',
        severity: 'warn',
        source: 'builtin',
        status: 'active',
        lastObserved: '2026-12',
        title: 'Raw agent stream-json / JSONL session transcript detected',
        message: `Found ${streamLineCount} structured agent stream/transcript JSONL lines. Feeding raw transcripts into an active session risks cascading session poisoning and heavy token waste.`,
        remediation:
          'Exclude raw .jsonl / stream-json dumps via .claudeignore and summarize only the relevant turn.',
        suggestIgnore: true,
        line: firstStreamEntry.line,
        snippet: redactLine(firstStreamEntry.text, [], 120)
      });
    }

    // 2) Detect SQL / database dumps
    let dbHeaderEntry = null;
    let sqlInsertCount = 0;
    let firstSqlInsert = null;

    for (const entry of doc.entries) {
      const trimmed = entry.text.trim();
      if (!dbHeaderEntry && DB_DUMP_HEADER_RE.test(trimmed)) {
        dbHeaderEntry = entry;
      }
      if (SQL_INSERT_RE.test(trimmed)) {
        sqlInsertCount++;
        if (!firstSqlInsert) firstSqlInsert = entry;
      }
    }

    if (dbHeaderEntry || sqlInsertCount >= 15) {
      const anchor = dbHeaderEntry ?? firstSqlInsert;
      findings.push({
        ruleId: 'context/raw-stream-or-dump-payload',
        category: 'context',
        severity: 'warn',
        source: 'builtin',
        status: 'active',
        lastObserved: '2026-12',
        title: 'Raw SQL / database dump detected',
        message: dbHeaderEntry
          ? `Detected database dump header (${sqlInsertCount} bulk insert/copy lines). Raw database dumps may contain sensitive user records and rapidly bloat or poison sessions.`
          : `Detected ${sqlInsertCount} bulk SQL INSERT/COPY rows typical of a raw database dump.`,
        remediation: 'Add SQL dump files to .claudeignore and share only redacted schema DDL if needed.',
        suggestIgnore: true,
        line: anchor.line,
        snippet: redactLine(anchor.text, [], 120)
      });
    }

    return findings;
  }
};
