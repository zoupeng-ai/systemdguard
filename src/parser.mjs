/**
 * Zero-dependency systemd unit (.service / drop-in .conf) INI parser.
 * Supports [Unit], [Service], [Install] (and arbitrary sections),
 * `#` and `;` comments, backslash `\` line continuations, multi-value directives,
 * empty-value reset assignments, and exact 1-based line numbers.
 */

export function parseSystemdUnit(input) {
  const text = String(input ?? '').replace(/\r\n?/g, '\n');
  const rawLines = text.split('\n');

  const sections = {};
  const sectionOrder = [];
  const directives = [];
  const parseWarnings = [];

  let currentSection = null;
  let pendingKey = null;
  let pendingValueParts = [];
  let pendingStartLine = 0;
  let pendingSection = null;

  function ensureSection(name, line) {
    if (!sections[name]) {
      sections[name] = {
        name,
        line,
        entries: [],
        byKey: {},
      };
      sectionOrder.push(name);
    }
    return sections[name];
  }

  function flushPending() {
    if (pendingKey === null || !pendingSection) return;
    const value = pendingValueParts.join(' ').trim();
    const entry = {
      section: pendingSection,
      key: pendingKey,
      value,
      line: pendingStartLine,
    };
    const sec = ensureSection(pendingSection, pendingStartLine);
    sec.entries.push(entry);
    if (!sec.byKey[pendingKey]) {
      sec.byKey[pendingKey] = [];
    }
    sec.byKey[pendingKey].push(entry);
    directives.push(entry);

    pendingKey = null;
    pendingValueParts = [];
    pendingStartLine = 0;
    pendingSection = null;
  }

  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = i + 1;
    const raw = rawLines[i];
    const trimmed = raw.trim();

    // Comments (# or ;) — in systemd.syntax(7), comments inside continuations are ignored
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) {
      if (pendingKey !== null && !trimmed) {
        // Blank line terminates an unterminated continuation safely
        flushPending();
      }
      continue;
    }

    // Continuing a previous `\`-escaped directive value
    if (pendingKey !== null) {
      const hasMore = /\\\s*$/.test(raw);
      const chunk = hasMore ? raw.replace(/\\\s*$/, '').trim() : trimmed;
      if (chunk.length > 0) {
        pendingValueParts.push(chunk);
      }
      if (!hasMore) {
        flushPending();
      }
      continue;
    }

    // Section header: [Unit], [Service], [Install], etc.
    const secMatch = /^\[([A-Za-z0-9_.:-]+)\]$/.exec(trimmed);
    if (secMatch) {
      currentSection = secMatch[1];
      ensureSection(currentSection, lineNo);
      continue;
    }

    // Directive: Key=Value
    const eqIdx = raw.indexOf('=');
    if (eqIdx === -1) {
      parseWarnings.push({
        line: lineNo,
        message: `Unrecognized line outside key=value syntax: ${trimmed.slice(0, 80)}`,
      });
      continue;
    }

    const key = raw.slice(0, eqIdx).trim();
    const afterEq = raw.slice(eqIdx + 1);

    if (!key) {
      parseWarnings.push({ line: lineNo, message: 'Empty directive key before "="' });
      continue;
    }

    const targetSection = currentSection || 'Global';
    if (!currentSection) {
      parseWarnings.push({
        line: lineNo,
        message: `Directive "${key}" appears before any [Section] header`,
      });
    }

    const continues = /\\\s*$/.test(afterEq);
    const firstChunk = continues ? afterEq.replace(/\\\s*$/, '').trim() : afterEq.trim();

    if (continues) {
      pendingKey = key;
      pendingValueParts = firstChunk.length > 0 ? [firstChunk] : [];
      pendingStartLine = lineNo;
      pendingSection = targetSection;
    } else {
      const entry = {
        section: targetSection,
        key,
        value: firstChunk,
        line: lineNo,
      };
      const sec = ensureSection(targetSection, lineNo);
      sec.entries.push(entry);
      if (!sec.byKey[key]) {
        sec.byKey[key] = [];
      }
      sec.byKey[key].push(entry);
      directives.push(entry);
    }
  }

  flushPending();

  return {
    sections,
    sectionOrder,
    directives,
    parseWarnings,
    lineCount: rawLines.length,
  };
}

export function getEntries(parsed, section, key) {
  return parsed.sections?.[section]?.byKey?.[key] || [];
}

export function getLastEntry(parsed, section, key) {
  const list = getEntries(parsed, section, key);
  return list.length > 0 ? list[list.length - 1] : null;
}

export function getLastValue(parsed, section, key) {
  const entry = getLastEntry(parsed, section, key);
  return entry ? entry.value : null;
}

/**
 * Resolves a multi-value systemd list directive where an empty assignment (`Key=`)
 * resets all previous values. Returns { defined, resetToEmpty, tokens, entries }.
 */
export function resolveListDirective(parsed, section, key) {
  const entries = getEntries(parsed, section, key);
  if (entries.length === 0) {
    return { defined: false, resetToEmpty: false, tokens: [], entries: [] };
  }
  let tokens = [];
  let resetToEmpty = false;
  for (const e of entries) {
    if (e.value === '') {
      tokens = [];
      resetToEmpty = true;
    } else {
      resetToEmpty = false;
      const parts = e.value.split(/\s+/).filter(Boolean);
      tokens.push(...parts);
    }
  }
  return { defined: true, resetToEmpty, tokens, entries };
}

export function parseBool(value) {
  if (value === null || value === undefined) return null;
  const v = String(value).trim().toLowerCase();
  if (['yes', 'true', '1', 'on'].includes(v)) return true;
  if (['no', 'false', '0', 'off'].includes(v)) return false;
  return null;
}

/**
 * Parses a systemd time span (e.g., "0", "5", "5s", "2min", "500ms", "infinity")
 * into seconds. Returns Infinity for "infinity", null if unparseable.
 */
export function parseDurationSeconds(value) {
  if (value === null || value === undefined) return null;
  const s = String(value).trim().toLowerCase();
  if (!s) return null;
  if (s === 'infinity') return Infinity;
  if (/^\d+(\.\d+)?$/.test(s)) return Number(s);

  const unitMap = {
    usec: 1e-6, us: 1e-6,
    msec: 1e-3, ms: 1e-3,
    seconds: 1, second: 1, sec: 1, s: 1,
    minutes: 60, minute: 60, min: 60, m: 60,
    hours: 3600, hour: 3600, hr: 3600, h: 3600,
    days: 86400, day: 86400, d: 86400,
    weeks: 604800, week: 604800, w: 604800,
  };

  let total = 0;
  let matchedAny = false;
  const re = /(\d+(?:\.\d+)?)\s*(usec|us|msec|ms|seconds|second|sec|s|minutes|minute|min|m|hours|hour|hr|h|days|day|d|weeks|week|w)/g;
  let m;
  let consumed = '';
  while ((m = re.exec(s)) !== null) {
    matchedAny = true;
    total += Number(m[1]) * unitMap[m[2]];
    consumed += m[0];
  }
  if (!matchedAny) return null;
  if (consumed.replace(/\s+/g, '') !== s.replace(/\s+/g, '')) return null;
  return total;
}
