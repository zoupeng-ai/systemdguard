# SystemdGuard

**Zero-dependency Linux `systemd` `.service` sandbox isolation, `systemd-analyze security` exposure (0.0–10.0), and reliability hardening auditor.**

Audit any `.service` unit file locally in your terminal, CI pipeline, or 100% offline browser workbench — zero uploads, zero telemetry, zero external npm packages.

## Key Capabilities

- **Zero-Dependency systemd Unit Parser (`src/parser.mjs`)**: Parses `[Unit]`, `[Service]`, `[Install]` sections with `#`/`;` comments, backslash `\` line continuations, multi-value reset semantics (`CapabilityBoundingSet=`), and exact 1-based line numbers.
- **18 Real Security & Reliability Rules (`SYS001–SYS018`)**:
  - **Identity & Privileges**: `SYS001` (root execution), `SYS002` (`NoNewPrivileges=yes`), `SYS006` (`CapabilityBoundingSet=` / `AmbientCapabilities=`), `SYS015` (`UMask=0077`/`0027`).
  - **Filesystem, Kernel & Syscalls**: `SYS003` (`ProtectSystem=strict|full`), `SYS004` (`ProtectHome=yes` + `PrivateTmp=yes`), `SYS005` (`PrivateDevices` / `ProtectKernelTunables` / `ProtectKernelModules` / `ProtectControlGroups`), `SYS007` (`SystemCallFilter=@system-service` + `SystemCallArchitectures=native`), `SYS008` (`MemoryDenyWriteExecute` / `RestrictNamespaces` / `RestrictRealtime` / `LockPersonality`), `SYS009` (`RestrictAddressFamilies=`).
  - **Secrets & Execution**: `SYS010` (plaintext secrets in `Environment=` -> migrate to `LoadCredential=`), `SYS011` (relative paths, `/tmp/` binaries, `sh -c` injection).
  - **Reliability & Ops**: `SYS012` (`MemoryMax=` / `TasksMax=` / `CPUQuota=`), `SYS013` (`Restart=` & `RestartSec=0` restart-storm guard), `SYS014` (`TimeoutStartSec=` / `TimeoutStopSec=`), `SYS016` (`network-online.target`), `SYS017` (`SyslogIdentifier=` & `StandardOutput=journal`), `SYS018` (`[Install] WantedBy=` & background `&` in `Type=simple`).
- **Dual Scoring Engine**: Outputs **0–100 Security Score (Grade A+ to F)** alongside a `systemd-analyze security`-style **0.0–10.0 Exposure Score** (`<= 2.0 SAFE`, `2.1–5.0 OK`, `5.1–7.5 EXPOSED`, `> 7.5 UNSAFE`).
- **4 Scenario-Aware Hardening Profiles (`src/tuner.mjs`)**: `web-api`, `worker-daemon`, `timer-oneshot`, and `net-bind-lowport` generate both complete `.service` files and `/etc/systemd/system/<name>.service.d/99-hardened.conf` drop-ins — all 4 verified to score **100/100 Grade A+ (Exposure <= 1.0 SAFE, 0 findings)**.
- **Zero-CDN Bilingual Browser Workbench (`docs/index.html`)**: Instant EN/ZH UI with 4 presets, inline SVG Exposure 0.0–10.0 gauge, one-click `99-hardened.conf` copy, and Markdown/JSON export.

## Quick Start (CLI)

```bash
# Run built-in vulnerable demo audit
node bin/systemdguard.mjs demo

# Audit a service unit and fail CI on high/critical findings (exit code 2)
node bin/systemdguard.mjs audit /etc/systemd/system/myapi.service --fail-on high

# Output Markdown or JSON
node bin/systemdguard.mjs audit ./myapi.service --md
node bin/systemdguard.mjs audit ./myapi.service --json

# Generate a hardened .service unit or 99-hardened.conf drop-in
node bin/systemdguard.mjs harden --profile web-api --name myapi
node bin/systemdguard.mjs harden --profile net-bind-lowport --name edge --drop-in
```

## Programmatic API

```js
import { analyzeSystemdUnit, generateHardenedConfig } from './src/index.mjs';

const hardened = generateHardenedConfig('web-api', { name: 'payments' });
const report = analyzeSystemdUnit(hardened.unitFile);
console.log(report.score, report.grade, report.exposureScore, report.exposureLabel);
// 100 'A+' 0.6 'SAFE'
```

## Testing

```bash
node --test
```

## License

MIT — see [LICENSE](./LICENSE).
