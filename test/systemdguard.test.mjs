import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  parseSystemdUnit,
  resolveListDirective,
  parseBool,
  parseDurationSeconds,
  analyzeSystemdUnit,
  classifyExposure,
  PROFILES,
  DEMO_VULNERABLE_UNIT,
  generateHardenedConfig,
  formatMarkdownReport,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'systemdguard.mjs');
const HTML_PATH = path.join(ROOT, 'docs', 'index.html');

const BASE_CLEAN_UNIT = generateHardenedConfig('web-api', { name: 'baseline' }).unitFile;

function mutateUnit(base, replaceFn) {
  return replaceFn(base);
}

function hasRule(res, ruleId) {
  return res.findings.some((f) => f.ruleId === ruleId);
}

// --- Parser Tests ---
test('parser: parses sections, # and ; comments, and exact 1-based line numbers', () => {
  const src = `; top comment
[Unit]
# description comment
Description=Demo Service
After=network-online.target

[Service]
User=app
ExecStart=/usr/local/bin/app

[Install]
WantedBy=multi-user.target
`;
  const p = parseSystemdUnit(src);
  assert.deepEqual(p.sectionOrder, ['Unit', 'Service', 'Install']);
  assert.equal(p.sections.Unit.line, 2);
  assert.equal(p.sections.Unit.byKey.Description[0].line, 4);
  assert.equal(p.sections.Service.byKey.User[0].line, 8);
  assert.equal(p.sections.Install.byKey.WantedBy[0].line, 12);
});

test('parser: joins backslash line continuations and preserves start line', () => {
  const src = `[Service]
ExecStart=/usr/local/bin/app \\
  --listen 127.0.0.1:8080 \\
  --workers 4
`;
  const p = parseSystemdUnit(src);
  const entry = p.sections.Service.byKey.ExecStart[0];
  assert.equal(entry.line, 2);
  assert.equal(entry.value, '/usr/local/bin/app --listen 127.0.0.1:8080 --workers 4');
});

test('parser: multi-value list directive honors empty reset semantics', () => {
  const src = `[Service]
CapabilityBoundingSet=CAP_SYS_ADMIN
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
`;
  const p = parseSystemdUnit(src);
  const res = resolveListDirective(p, 'Service', 'CapabilityBoundingSet');
  assert.equal(res.defined, true);
  assert.equal(res.resetToEmpty, false);
  assert.deepEqual(res.tokens, ['CAP_NET_BIND_SERVICE']);
});

test('parser: parseBool and parseDurationSeconds handle systemd formats', () => {
  assert.equal(parseBool('yes'), true);
  assert.equal(parseBool('false'), false);
  assert.equal(parseBool('maybe'), null);
  assert.equal(parseDurationSeconds('0'), 0);
  assert.equal(parseDurationSeconds('500ms'), 0.5);
  assert.equal(parseDurationSeconds('2min 30s'), 150);
  assert.equal(parseDurationSeconds('infinity'), Infinity);
  assert.equal(parseDurationSeconds('nonsense'), null);
});

// --- All 18 Rules SYS001–SYS018 ---
test('SYS001: flags missing User/DynamicUser and explicit User=root', () => {
  const noUser = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/DynamicUser=yes\n/, ''));
  assert.equal(hasRule(analyzeSystemdUnit(noUser), 'SYS001'), true);

  const rootUser = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/DynamicUser=yes/, 'User=root'));
  const res = analyzeSystemdUnit(rootUser);
  assert.equal(hasRule(res, 'SYS001'), true);
  assert.equal(res.findings.find((f) => f.ruleId === 'SYS001').severity, 'critical');
});

test('SYS002: flags missing or false NoNewPrivileges', () => {
  const u = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/NoNewPrivileges=yes/, 'NoNewPrivileges=no'));
  assert.equal(hasRule(analyzeSystemdUnit(u), 'SYS002'), true);
});

test('SYS003: flags missing or weak ProtectSystem=yes (requires strict or full)', () => {
  const u = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/ProtectSystem=strict/, 'ProtectSystem=yes'));
  assert.equal(hasRule(analyzeSystemdUnit(u), 'SYS003'), true);

  const fullU = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/ProtectSystem=strict/, 'ProtectSystem=full'));
  assert.equal(hasRule(analyzeSystemdUnit(fullU), 'SYS003'), false);
});

test('SYS004: flags missing ProtectHome or PrivateTmp', () => {
  const u1 = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/ProtectHome=yes\n/, ''));
  assert.equal(hasRule(analyzeSystemdUnit(u1), 'SYS004'), true);

  const u2 = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/PrivateTmp=yes\n/, ''));
  assert.equal(hasRule(analyzeSystemdUnit(u2), 'SYS004'), true);
});

test('SYS005: flags missing kernel/device/cgroup isolation directives', () => {
  const u = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/ProtectKernelModules=yes\n/, ''));
  const res = analyzeSystemdUnit(u);
  assert.equal(hasRule(res, 'SYS005'), true);
  assert.match(res.findings.find((f) => f.ruleId === 'SYS005').message, /ProtectKernelModules=yes/);
});

test('SYS006: flags missing CapabilityBoundingSet, denylist-only, and dangerous caps', () => {
  const missing = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/CapabilityBoundingSet=\n/, ''));
  assert.equal(hasRule(analyzeSystemdUnit(missing), 'SYS006'), true);

  const danger = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/CapabilityBoundingSet=/, 'CapabilityBoundingSet=CAP_SYS_ADMIN')
  );
  assert.equal(hasRule(analyzeSystemdUnit(danger), 'SYS006'), true);

  const denylist = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/CapabilityBoundingSet=/, 'CapabilityBoundingSet=~CAP_SYS_BOOT')
  );
  assert.equal(hasRule(analyzeSystemdUnit(denylist), 'SYS006'), true);
});

test('SYS007: flags missing SystemCallFilter=@system-service or SystemCallArchitectures=native', () => {
  const noFilter = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/SystemCallFilter=@system-service\n/, '')
  );
  assert.equal(hasRule(analyzeSystemdUnit(noFilter), 'SYS007'), true);

  const noArch = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/SystemCallArchitectures=native\n/, '')
  );
  assert.equal(hasRule(analyzeSystemdUnit(noArch), 'SYS007'), true);
});

test('SYS008: flags missing MemoryDenyWriteExecute / RestrictNamespaces / RestrictRealtime / LockPersonality', () => {
  const u = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/MemoryDenyWriteExecute=yes\n/, ''));
  assert.equal(hasRule(analyzeSystemdUnit(u), 'SYS008'), true);
});

test('SYS009: flags missing RestrictAddressFamilies or AF_PACKET raw socket', () => {
  const missing = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/RestrictAddressFamilies=.*\n/, '')
  );
  assert.equal(hasRule(analyzeSystemdUnit(missing), 'SYS009'), true);

  const rawPkt = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/RestrictAddressFamilies=.*/, 'RestrictAddressFamilies=AF_INET AF_PACKET')
  );
  assert.equal(hasRule(analyzeSystemdUnit(rawPkt), 'SYS009'), true);
});

test('SYS010: flags hardcoded plaintext secrets in Environment=', () => {
  const withSecret = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(
      /LoadCredential=.*/,
      'Environment="DB_PASSWORD=supersecret" "API_TOKEN=tok_123456"'
    )
  );
  const res = analyzeSystemdUnit(withSecret);
  assert.equal(hasRule(res, 'SYS010'), true);
  assert.match(res.findings.find((f) => f.ruleId === 'SYS010').message, /DB_PASSWORD/);
});

test('SYS011: flags relative path, /tmp binary, and sh -c wrapper in ExecStart', () => {
  const rel = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/ExecStart=.*/, 'ExecStart=bin/myapi --port 8080')
  );
  assert.equal(hasRule(analyzeSystemdUnit(rel), 'SYS011'), true);

  const tmp = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/ExecStart=.*/, 'ExecStart=/tmp/myapi --port 8080')
  );
  assert.equal(hasRule(analyzeSystemdUnit(tmp), 'SYS011'), true);

  const shell = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/ExecStart=.*/, 'ExecStart=/bin/sh -c "/usr/local/bin/myapi"')
  );
  assert.equal(hasRule(analyzeSystemdUnit(shell), 'SYS011'), true);
});

test('SYS012: flags missing MemoryMax, TasksMax, or CPUQuota', () => {
  const u = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/MemoryMax=.*\n/, ''));
  assert.equal(hasRule(analyzeSystemdUnit(u), 'SYS012'), true);

  const uCpu = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/CPUQuota=.*\n/, ''));
  assert.equal(hasRule(analyzeSystemdUnit(uCpu), 'SYS012'), true);
});

test('SYS013: flags missing Restart policy and Restart=always + RestartSec=0 restart storm', () => {
  const storm = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/Restart=on-failure\nRestartSec=5s/, 'Restart=always\nRestartSec=0')
  );
  const res = analyzeSystemdUnit(storm);
  assert.equal(hasRule(res, 'SYS013'), true);
  assert.match(res.findings.find((f) => f.ruleId === 'SYS013').message, /restart storm/i);

  const noRestart = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/Restart=on-failure\n/, '')
  );
  assert.equal(hasRule(analyzeSystemdUnit(noRestart), 'SYS013'), true);
});

test('SYS013: flags Type=oneshot combined with Restart=always', () => {
  const oneshot = generateHardenedConfig('timer-oneshot', { name: 'job' }).unitFile;
  const bad = oneshot.replace(/Type=oneshot\n/, 'Type=oneshot\nRestart=always\n');
  assert.equal(hasRule(analyzeSystemdUnit(bad), 'SYS013'), true);
});

test('SYS014: flags missing TimeoutStartSec or TimeoutStopSec', () => {
  const u = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/TimeoutStopSec=.*\n/, ''));
  assert.equal(hasRule(analyzeSystemdUnit(u), 'SYS014'), true);

  const inf = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/TimeoutStartSec=30s/, 'TimeoutStartSec=infinity')
  );
  assert.equal(hasRule(analyzeSystemdUnit(inf), 'SYS014'), true);
});

test('SYS015: flags missing or wide UMask=0022', () => {
  const wide = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/UMask=0077/, 'UMask=0022'));
  assert.equal(hasRule(analyzeSystemdUnit(wide), 'SYS015'), true);

  const ok0027 = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/UMask=0077/, 'UMask=0027'));
  assert.equal(hasRule(analyzeSystemdUnit(ok0027), 'SYS015'), false);
});

test('SYS016: flags network unit missing After/Wants=network-online.target', () => {
  const u = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/After=network-online\.target\nWants=network-online\.target\n/, 'After=network.target\n')
  );
  assert.equal(hasRule(analyzeSystemdUnit(u), 'SYS016'), true);
});

test('SYS017: flags missing SyslogIdentifier or StandardOutput=journal', () => {
  const u1 = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/SyslogIdentifier=.*\n/, ''));
  assert.equal(hasRule(analyzeSystemdUnit(u1), 'SYS017'), true);

  const u2 = mutateUnit(BASE_CLEAN_UNIT, (s) => s.replace(/StandardOutput=journal\n/, ''));
  assert.equal(hasRule(analyzeSystemdUnit(u2), 'SYS017'), true);
});

test('SYS018: flags missing [Install] WantedBy= and trailing background & in Type=simple', () => {
  const noInstall = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/\[Install\]\nWantedBy=multi-user\.target\n?/, '')
  );
  assert.equal(hasRule(analyzeSystemdUnit(noInstall), 'SYS018'), true);

  const bgFork = mutateUnit(BASE_CLEAN_UNIT, (s) =>
    s.replace(/ExecStart=(.*)/, 'ExecStart=$1 &')
  );
  assert.equal(hasRule(analyzeSystemdUnit(bgFork), 'SYS018'), true);
});

// --- Exposure Scoring & Vulnerable Demo ---
test('exposure classification thresholds match SAFE / OK / EXPOSED / UNSAFE', () => {
  assert.equal(classifyExposure(0.6), 'SAFE');
  assert.equal(classifyExposure(2.0), 'SAFE');
  assert.equal(classifyExposure(2.1), 'OK');
  assert.equal(classifyExposure(5.0), 'OK');
  assert.equal(classifyExposure(5.1), 'EXPOSED');
  assert.equal(classifyExposure(7.5), 'EXPOSED');
  assert.equal(classifyExposure(7.6), 'UNSAFE');
  assert.equal(classifyExposure(10.0), 'UNSAFE');
});

test('DEMO_VULNERABLE_UNIT scores 0/100 Grade F and UNSAFE exposure across all 18 rules', () => {
  const res = analyzeSystemdUnit(DEMO_VULNERABLE_UNIT, { name: 'legacy-payment-api.service' });
  assert.equal(res.score, 0);
  assert.equal(res.grade, 'F');
  assert.equal(res.exposureLabel, 'UNSAFE');
  assert.ok(res.exposureScore >= 9.0, `Expected exposure >= 9.0, got ${res.exposureScore}`);
  assert.equal(res.totalFindings, 18);
});

// --- All 4 Hardening Profiles Round-Trip 100/100 Grade A+ (0 Findings, Exposure <= 1.0 SAFE) ---
for (const profileId of Object.keys(PROFILES)) {
  test(`tuner profile "${profileId}" round-trips at 100/100 Grade A+ (Exposure <= 1.0 SAFE, 0 findings)`, () => {
    const gen = generateHardenedConfig(profileId, { name: `svc-${profileId}` });
    assert.equal(gen.dropInPath, `/etc/systemd/system/svc-${profileId}.service.d/99-hardened.conf`);
    assert.ok(gen.dropInContent.includes('[Service]'));
    const res = analyzeSystemdUnit(gen.unitFile, { name: gen.serviceName });
    assert.equal(res.totalFindings, 0, `Unexpected findings: ${JSON.stringify(res.findings)}`);
    assert.equal(res.score, 100);
    assert.equal(res.grade, 'A+');
    assert.equal(res.exposureLabel, 'SAFE');
    assert.ok(res.exposureScore <= 1.0, `Expected exposure <= 1.0, got ${res.exposureScore}`);
  });
}

test('tuner rejects unknown profile names cleanly', () => {
  assert.throws(() => generateHardenedConfig('unknown-profile'), /Unknown profile/);
});

test('formatMarkdownReport produces structured markdown table', () => {
  const res = analyzeSystemdUnit(DEMO_VULNERABLE_UNIT, { name: 'demo.service' });
  const md = formatMarkdownReport(res);
  assert.match(md, /# SystemdGuard Audit Report/);
  assert.match(md, /\| `SYS001` \|/);
  assert.match(md, /UNSAFE/);
});

// --- CLI Tests ---
test('CLI demo runs and exits 0 with score/exposure output', () => {
  const r = spawnSync(process.execPath, [CLI_PATH, 'demo'], { encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Score: 0\/100 \(Grade F\)/);
  assert.match(r.stdout, /Exposure: 10\.0\/10\.0 \(UNSAFE\)/);
});

test('CLI audit --fail-on high exits 2 on vulnerable stdin and 0 on hardened stdin', () => {
  const vuln = spawnSync(process.execPath, [CLI_PATH, 'audit', '-', '--fail-on', 'high', '--json'], {
    input: DEMO_VULNERABLE_UNIT,
    encoding: 'utf8',
  });
  assert.equal(vuln.status, 2);
  const vulnJson = JSON.parse(vuln.stdout);
  assert.equal(vulnJson.totalFindings, 18);

  const clean = spawnSync(process.execPath, [CLI_PATH, 'audit', '-', '--fail-on', 'low', '--json'], {
    input: BASE_CLEAN_UNIT,
    encoding: 'utf8',
  });
  assert.equal(clean.status, 0);
  const cleanJson = JSON.parse(clean.stdout);
  assert.equal(cleanJson.score, 100);
  assert.equal(cleanJson.totalFindings, 0);
});

test('CLI harden --profile net-bind-lowport --drop-in prints valid 99-hardened.conf', () => {
  const r = spawnSync(
    process.execPath,
    [CLI_PATH, 'harden', '--profile', 'net-bind-lowport', '--name', 'edgegw', '--drop-in'],
    { encoding: 'utf8' }
  );
  assert.equal(r.status, 0);
  assert.match(r.stdout, /99-hardened\.conf/);
  assert.match(r.stdout, /CapabilityBoundingSet=CAP_NET_BIND_SERVICE/);
  assert.match(r.stdout, /AmbientCapabilities=CAP_NET_BIND_SERVICE/);
});

// --- docs/index.html Static Zero-CDN / Zero-fetch / Inline ESM Syntax Verification ---
test('docs/index.html has zero external CDNs, zero fetch(), EN/ZH toggle, SVG gauge, and valid inline ESM', () => {
  const html = fs.readFileSync(HTML_PATH, 'utf8');
  assert.equal(/https?:\/\//i.test(html), false, 'HTML must contain zero external URLs/CDNs');
  assert.equal(/\bfetch\s*\(/i.test(html), false, 'HTML must contain zero fetch() calls');
  assert.match(html, /id="exposureGauge"/);
  assert.match(html, /99-hardened\.conf/);
  assert.match(html, /hardened-cis/);
  assert.match(html, /SystemdGuard 沙箱审计台/);

  const scriptMatch = /<script type="module">([\s\S]*?)<\/script>/.exec(html);
  assert.ok(scriptMatch, 'Expected inline <script type="module"> block');
  // Verify syntax cleanly via vm.Script (zero external imports)
  assert.doesNotThrow(() => new vm.Script(scriptMatch[1], { filename: 'docs/index.html' }));
});
