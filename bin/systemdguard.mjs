#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  analyzeSystemdUnit,
  generateHardenedConfig,
  PROFILES,
  DEMO_VULNERABLE_UNIT,
  formatMarkdownReport,
  formatTextReport,
} from '../src/index.mjs';

const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

function printHelp() {
  console.log(`SystemdGuard v1.0.0 — Zero-Dependency Linux systemd Sandbox & Reliability Auditor

Usage:
  systemdguard audit <file|-> [--json] [--md] [--fail-on critical|high|medium|low]
  systemdguard harden [--profile web-api|worker-daemon|timer-oneshot|net-bind-lowport] [--name myapi] [--drop-in] [--json]
  systemdguard demo [--json] [--md]

Options:
  --json              Emit structured JSON report
  --md                Emit Markdown table report
  --fail-on <sev>     Exit code 2 if any finding meets/exceeds severity (critical|high|medium|low)
  --profile <id>      Hardening profile (default: web-api)
  --name <svc>        Service name for generated unit/drop-in
  --drop-in           Print 99-hardened.conf drop-in instead of full .service file
  -h, --help          Show this help
`);
}

function shouldFail(result, failOn) {
  if (!failOn) return false;
  const threshold = SEVERITY_RANK[String(failOn).toLowerCase()];
  if (!threshold) {
    throw new Error(`Invalid --fail-on severity "${failOn}". Expected critical|high|medium|low.`);
  }
  return result.findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= threshold);
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    printHelp();
    process.exit(0);
  }

  const cmd = args[0];
  let json = false;
  let md = false;
  let dropIn = false;
  let failOn = null;
  let profile = 'web-api';
  let name = '';
  const positional = [];

  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (a === '--json') json = true;
    else if (a === '--md') md = true;
    else if (a === '--drop-in') dropIn = true;
    else if (a === '--fail-on') failOn = args[++i];
    else if (a.startsWith('--fail-on=')) failOn = a.slice('--fail-on='.length);
    else if (a === '--profile') profile = args[++i];
    else if (a.startsWith('--profile=')) profile = a.slice('--profile='.length);
    else if (a === '--name') name = args[++i];
    else if (a.startsWith('--name=')) name = a.slice('--name='.length);
    else positional.push(a);
  }

  if (cmd === 'demo') {
    const result = analyzeSystemdUnit(DEMO_VULNERABLE_UNIT, { name: 'legacy-payment-api.service' });
    if (json) console.log(JSON.stringify(result, null, 2));
    else if (md) console.log(formatMarkdownReport(result));
    else console.log(formatTextReport(result));
    process.exit(shouldFail(result, failOn) ? 2 : 0);
  }

  if (cmd === 'audit') {
    const target = positional[0];
    if (!target) {
      console.error('Error: missing <file|-> argument for audit.');
      process.exit(1);
    }
    const content = target === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(target, 'utf8');
    const unitName = name || (target === '-' ? 'stdin.service' : path.basename(target));
    const result = analyzeSystemdUnit(content, { name: unitName });
    if (json) console.log(JSON.stringify(result, null, 2));
    else if (md) console.log(formatMarkdownReport(result));
    else console.log(formatTextReport(result));
    process.exit(shouldFail(result, failOn) ? 2 : 0);
  }

  if (cmd === 'harden') {
    if (!PROFILES[profile]) {
      console.error(`Error: unknown profile "${profile}". Valid: ${Object.keys(PROFILES).join(', ')}`);
      process.exit(1);
    }
    const out = generateHardenedConfig(profile, { name });
    if (json) {
      console.log(JSON.stringify(out, null, 2));
    } else if (dropIn) {
      console.log(out.dropInContent);
    } else {
      console.log(out.unitFile);
    }
    process.exit(0);
  }

  console.error(`Unknown command "${cmd}". Run "systemdguard --help" for usage.`);
  process.exit(1);
}

try {
  main();
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
