import {
  parseSystemdUnit,
  getEntries,
  getLastEntry,
  getLastValue,
  resolveListDirective,
  parseBool,
  parseDurationSeconds,
} from './parser.mjs';

export const RULES = {
  SYS001: {
    id: 'SYS001',
    severity: 'critical',
    category: 'sandbox',
    exposureWeight: 1.2,
    title: 'Service runs as root',
    cis: 'systemd-analyze User= / DynamicUser=yes',
  },
  SYS002: {
    id: 'SYS002',
    severity: 'critical',
    category: 'sandbox',
    exposureWeight: 0.9,
    title: 'Missing NoNewPrivileges=yes',
    cis: 'PR_SET_NO_NEW_PRIVS',
  },
  SYS003: {
    id: 'SYS003',
    severity: 'high',
    category: 'sandbox',
    exposureWeight: 0.9,
    title: 'Root filesystem is not read-only sandboxed',
    cis: 'ProtectSystem=strict|full',
  },
  SYS004: {
    id: 'SYS004',
    severity: 'high',
    category: 'sandbox',
    exposureWeight: 0.7,
    title: 'Host home or /tmp directories exposed',
    cis: 'ProtectHome=yes + PrivateTmp=yes',
  },
  SYS005: {
    id: 'SYS005',
    severity: 'high',
    category: 'sandbox',
    exposureWeight: 0.9,
    title: 'Kernel, devices, or cgroups not isolated',
    cis: 'PrivateDevices + ProtectKernel* + ProtectControlGroups',
  },
  SYS006: {
    id: 'SYS006',
    severity: 'high',
    category: 'sandbox',
    exposureWeight: 0.9,
    title: 'Linux capabilities unrestricted or over-privileged',
    cis: 'CapabilityBoundingSet= / AmbientCapabilities=',
  },
  SYS007: {
    id: 'SYS007',
    severity: 'high',
    category: 'sandbox',
    exposureWeight: 0.9,
    title: 'Missing seccomp syscall allowlist or native architecture lock',
    cis: 'SystemCallFilter=@system-service + SystemCallArchitectures=native',
  },
  SYS008: {
    id: 'SYS008',
    severity: 'medium',
    category: 'sandbox',
    exposureWeight: 0.7,
    title: 'Missing W^X memory, namespace, realtime, or personality lock',
    cis: 'MemoryDenyWriteExecute + RestrictNamespaces + RestrictRealtime + LockPersonality',
  },
  SYS009: {
    id: 'SYS009',
    severity: 'medium',
    category: 'sandbox',
    exposureWeight: 0.6,
    title: 'Network address families unrestricted',
    cis: 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX',
  },
  SYS010: {
    id: 'SYS010',
    severity: 'critical',
    category: 'secrets',
    exposureWeight: 0.8,
    title: 'Plaintext secret hardcoded in Environment=',
    cis: 'LoadCredential= / 0600 EnvironmentFile=',
  },
  SYS011: {
    id: 'SYS011',
    severity: 'critical',
    category: 'secrets',
    exposureWeight: 0.6,
    title: 'Unsafe ExecStart path or shell injection vector',
    cis: 'Absolute binary path without /tmp or sh -c',
  },
  SYS012: {
    id: 'SYS012',
    severity: 'medium',
    category: 'reliability',
    exposureWeight: 0.3,
    title: 'Missing OOM memory, task, or CPU resource circuit breakers',
    cis: 'MemoryMax= + TasksMax= + CPUQuota=',
  },
  SYS013: {
    id: 'SYS013',
    severity: 'high',
    category: 'reliability',
    exposureWeight: 0.2,
    title: 'Missing reliable Restart policy or restart-storm hazard',
    cis: 'Restart=on-failure + RestartSec>=1s',
  },
  SYS014: {
    id: 'SYS014',
    severity: 'medium',
    category: 'reliability',
    exposureWeight: 0.1,
    title: 'Missing TimeoutStartSec= or TimeoutStopSec= protection',
    cis: 'TimeoutStartSec= + TimeoutStopSec=',
  },
  SYS015: {
    id: 'SYS015',
    severity: 'medium',
    category: 'sandbox',
    exposureWeight: 0.2,
    title: 'Overly permissive UMask (world-readable files)',
    cis: 'UMask=0077 or 0027',
  },
  SYS016: {
    id: 'SYS016',
    severity: 'low',
    category: 'reliability',
    exposureWeight: 0.05,
    title: 'Network service missing network-online.target ordering',
    cis: 'After=network-online.target + Wants=network-online.target',
  },
  SYS017: {
    id: 'SYS017',
    severity: 'low',
    category: 'reliability',
    exposureWeight: 0.05,
    title: 'Missing SyslogIdentifier= or journal StandardOutput binding',
    cis: 'SyslogIdentifier= + StandardOutput=journal',
  },
  SYS018: {
    id: 'SYS018',
    severity: 'medium',
    category: 'reliability',
    exposureWeight: 0.1,
    title: 'Missing [Install] WantedBy= or background & fork in Type=simple',
    cis: '[Install] WantedBy=multi-user.target & clean ExecStart',
  },
};

const SEVERITY_DEDUCTION = {
  critical: 18,
  high: 11,
  medium: 6,
  low: 3,
};

const DANGEROUS_CAPS = new Set([
  'CAP_SYS_ADMIN',
  'CAP_SYS_PTRACE',
  'CAP_SYS_MODULE',
  'CAP_SYS_RAWIO',
  'CAP_DAC_OVERRIDE',
  'CAP_DAC_READ_SEARCH',
  'CAP_SETUID',
  'CAP_SETGID',
  'CAP_NET_ADMIN',
  'CAP_SYS_BOOT',
  'CAP_BPF',
  'CAP_PERFMON',
  'ALL',
]);

const DANGEROUS_SYSCALL_GROUPS = new Set([
  '@privileged',
  '@mount',
  '@module',
  '@raw-io',
  '@reboot',
  '@swap',
  '@debug',
  '@obsolete',
]);

const SECRET_KEY_RE = /(?:^|_)(?:PASS|PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?KEY|DATABASE_URL|DB_PASS|DB_PASSWORD|JWT_SECRET|SIGNING_KEY|ENCRYPTION_KEY|CREDENTIAL|CLIENT_SECRET|WEBHOOK_SECRET|DSN)(?:$|_)/i;
const SECRET_VALUE_RE = /(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|[a-z]+:\/\/[^:\s/]+:[^@\s/]+@)/;

function parseEnvAssignments(value) {
  const results = [];
  // Matches KEY="value with spaces", KEY='value', or KEY=value
  const re = /([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|'([^']*)'|([^\s]*))/g;
  let m;
  while ((m = re.exec(value)) !== null) {
    results.push({
      key: m[1],
      val: m[2] ?? m[3] ?? m[4] ?? '',
    });
  }
  return results;
}

function stripExecPrefixes(cmd) {
  // systemd allows prefix characters: -, @, +, !, !!, :
  return cmd.trim().replace(/^[-@+!:]+/, '').trim();
}

export function classifyExposure(exposure) {
  if (exposure <= 2.0) return 'SAFE';
  if (exposure <= 5.0) return 'OK';
  if (exposure <= 7.5) return 'EXPOSED';
  return 'UNSAFE';
}

export function scoreToGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

export function analyzeSystemdUnit(input, options = {}) {
  const parsed = parseSystemdUnit(input);
  const findings = [];

  const serviceSec = parsed.sections.Service;
  const unitSec = parsed.sections.Unit;
  const installSec = parsed.sections.Install;
  const serviceLine = serviceSec?.line || 1;
  const unitLine = unitSec?.line || 1;
  const installLine = installSec?.line || parsed.lineCount || 1;

  function addFinding(ruleId, line, message, recommendation, evidence = '') {
    const meta = RULES[ruleId];
    findings.push({
      ruleId,
      severity: meta.severity,
      category: meta.category,
      exposureWeight: meta.exposureWeight,
      title: meta.title,
      cis: meta.cis,
      line: line || serviceLine,
      message,
      recommendation,
      evidence,
    });
  }

  const serviceType = (getLastValue(parsed, 'Service', 'Type') || 'simple').trim().toLowerCase();

  // SYS001: Running as root
  const userEntry = getLastEntry(parsed, 'Service', 'User');
  const dynUserEntry = getLastEntry(parsed, 'Service', 'DynamicUser');
  const isDynamicUser = parseBool(dynUserEntry?.value) === true;
  const userVal = userEntry?.value?.trim() || '';
  if (!isDynamicUser) {
    if (!userVal) {
      addFinding(
        'SYS001',
        serviceLine,
        'No User= or DynamicUser=yes specified; systemd runs the process as UID 0 (root).',
        'Set DynamicUser=yes or a dedicated unprivileged account (e.g., User=appuser and Group=appuser).'
      );
    } else if (userVal === 'root' || userVal === '0') {
      addFinding(
        'SYS001',
        userEntry.line,
        `Service explicitly executes as privileged user "${userVal}".`,
        'Replace User=root with a dedicated unprivileged user or DynamicUser=yes, and use AmbientCapabilities=CAP_NET_BIND_SERVICE if binding low ports.',
        `User=${userVal}`
      );
    }
  }

  // SYS002: NoNewPrivileges=yes
  const nnpEntry = getLastEntry(parsed, 'Service', 'NoNewPrivileges');
  if (parseBool(nnpEntry?.value) !== true) {
    addFinding(
      'SYS002',
      nnpEntry?.line || serviceLine,
      nnpEntry
        ? `NoNewPrivileges=${nnpEntry.value} disables PR_SET_NO_NEW_PRIVS, allowing privilege escalation via setuid/file capabilities.`
        : 'Missing NoNewPrivileges=yes; child processes may escalate privileges via setuid binaries or file capabilities.',
      'Add NoNewPrivileges=yes under [Service].',
      nnpEntry ? `NoNewPrivileges=${nnpEntry.value}` : ''
    );
  }

  // SYS003: ProtectSystem=strict|full
  const psEntry = getLastEntry(parsed, 'Service', 'ProtectSystem');
  const psVal = (psEntry?.value || '').trim().toLowerCase();
  if (psVal !== 'strict' && psVal !== 'full') {
    addFinding(
      'SYS003',
      psEntry?.line || serviceLine,
      psEntry
        ? `ProtectSystem=${psEntry.value} leaves critical filesystem paths writable (use "strict" or "full").`
        : 'Missing ProtectSystem=strict (or full); service can modify /etc, /usr, and host filesystem paths.',
      'Set ProtectSystem=strict under [Service] and grant explicit write paths via StateDirectory= or ReadWritePaths=.',
      psEntry ? `ProtectSystem=${psEntry.value}` : ''
    );
  }

  // SYS004: ProtectHome=yes & PrivateTmp=yes
  const phEntry = getLastEntry(parsed, 'Service', 'ProtectHome');
  const ptEntry = getLastEntry(parsed, 'Service', 'PrivateTmp');
  const phVal = (phEntry?.value || '').trim().toLowerCase();
  const phOk = ['yes', 'true', '1', 'read-only', 'tmpfs'].includes(phVal);
  const ptOk = parseBool(ptEntry?.value) === true;
  if (!phOk || !ptOk) {
    const missing = [];
    if (!phOk) missing.push('ProtectHome=yes');
    if (!ptOk) missing.push('PrivateTmp=yes');
    addFinding(
      'SYS004',
      (!phOk && phEntry?.line) || (!ptOk && ptEntry?.line) || serviceLine,
      `Host user home directories or shared /tmp are exposed (missing/weak: ${missing.join(', ')}).`,
      `Add ${missing.join(' and ')} under [Service].`
    );
  }

  // SYS005: PrivateDevices, ProtectKernelTunables, ProtectKernelModules, ProtectControlGroups
  const kernelDirectives = [
    'PrivateDevices',
    'ProtectKernelTunables',
    'ProtectKernelModules',
    'ProtectControlGroups',
  ];
  const missingKernel = [];
  let kernelLine = serviceLine;
  for (const dir of kernelDirectives) {
    const entry = getLastEntry(parsed, 'Service', dir);
    if (parseBool(entry?.value) !== true) {
      missingKernel.push(`${dir}=yes`);
      if (entry?.line && kernelLine === serviceLine) kernelLine = entry.line;
    }
  }
  if (missingKernel.length > 0) {
    addFinding(
      'SYS005',
      kernelLine,
      `Kernel, device nodes, or cgroup hierarchy are not isolated (missing: ${missingKernel.join(', ')}).`,
      `Set ${missingKernel.join(', ')} under [Service].`
    );
  }

  // SYS006: CapabilityBoundingSet & AmbientCapabilities
  const capBound = resolveListDirective(parsed, 'Service', 'CapabilityBoundingSet');
  const ambCaps = resolveListDirective(parsed, 'Service', 'AmbientCapabilities');
  const badBoundCaps = capBound.tokens.filter(
    (t) => !t.startsWith('~') && DANGEROUS_CAPS.has(t.toUpperCase())
  );
  const onlyBlacklist =
    capBound.defined &&
    !capBound.resetToEmpty &&
    capBound.tokens.length > 0 &&
    capBound.tokens.every((t) => t.startsWith('~'));
  const badAmbientCaps = ambCaps.tokens.filter((t) => DANGEROUS_CAPS.has(t.toUpperCase()));

  if (!capBound.defined) {
    addFinding(
      'SYS006',
      serviceLine,
      'Missing CapabilityBoundingSet=; process retains the full Linux capability bounding set.',
      'Set CapabilityBoundingSet= (empty to drop all capabilities) or an explicit minimal allowlist such as CapabilityBoundingSet=CAP_NET_BIND_SERVICE.'
    );
  } else if (onlyBlacklist) {
    addFinding(
      'SYS006',
      capBound.entries[capBound.entries.length - 1].line,
      `CapabilityBoundingSet uses a denylist (${capBound.tokens.join(' ')}) instead of an explicit allowlist or empty drop-all.`,
      'Switch to an allowlist (e.g., CapabilityBoundingSet= or CapabilityBoundingSet=CAP_NET_BIND_SERVICE).',
      `CapabilityBoundingSet=${capBound.tokens.join(' ')}`
    );
  } else if (badBoundCaps.length > 0 || badAmbientCaps.length > 0) {
    const bad = [...new Set([...badBoundCaps, ...badAmbientCaps])];
    addFinding(
      'SYS006',
      (capBound.entries[0] || ambCaps.entries[0])?.line || serviceLine,
      `Over-privileged Linux capabilities granted: ${bad.join(', ')}.`,
      'Remove root-equivalent capabilities and restrict CapabilityBoundingSet=/AmbientCapabilities= to strictly required least-privilege capabilities.',
      bad.join(' ')
    );
  }

  // SYS007: SystemCallFilter=@system-service + SystemCallArchitectures=native
  const scFilter = resolveListDirective(parsed, 'Service', 'SystemCallFilter');
  const scArchEntry = getLastEntry(parsed, 'Service', 'SystemCallArchitectures');
  const hasSystemService = scFilter.tokens.some(
    (t) => t === '@system-service' || t === '@basic-io' || t === '@file-system'
  );
  const badScGroups = scFilter.tokens.filter(
    (t) => !t.startsWith('~') && DANGEROUS_SYSCALL_GROUPS.has(t.toLowerCase())
  );
  const archNative = (scArchEntry?.value || '').trim().toLowerCase() === 'native';

  if (!scFilter.defined || !hasSystemService || badScGroups.length > 0 || !archNative) {
    const issues = [];
    if (!scFilter.defined || !hasSystemService) issues.push('missing SystemCallFilter=@system-service');
    if (badScGroups.length > 0) issues.push(`dangerous syscall groups (${badScGroups.join(', ')})`);
    if (!archNative) issues.push('missing SystemCallArchitectures=native');
    addFinding(
      'SYS007',
      scFilter.entries[0]?.line || scArchEntry?.line || serviceLine,
      `Seccomp syscall filtering is incomplete: ${issues.join('; ')}.`,
      'Add SystemCallFilter=@system-service (and ~@privileged @resources) plus SystemCallArchitectures=native under [Service].'
    );
  }

  // SYS008: MemoryDenyWriteExecute, RestrictNamespaces, RestrictRealtime, LockPersonality
  const memDirectives = [
    'MemoryDenyWriteExecute',
    'RestrictNamespaces',
    'RestrictRealtime',
    'LockPersonality',
  ];
  const missingMem = [];
  let memLine = serviceLine;
  for (const dir of memDirectives) {
    const entry = getLastEntry(parsed, 'Service', dir);
    if (parseBool(entry?.value) !== true) {
      missingMem.push(`${dir}=yes`);
      if (entry?.line && memLine === serviceLine) memLine = entry.line;
    }
  }
  if (missingMem.length > 0) {
    addFinding(
      'SYS008',
      memLine,
      `Memory/namespace hardening directives missing: ${missingMem.join(', ')}.`,
      `Add ${missingMem.join(', ')} under [Service] to block W^X JIT/shellcode injection, unprivileged user namespaces, realtime DoS, and ABI personality switches.`
    );
  }

  // SYS009: RestrictAddressFamilies
  const raf = resolveListDirective(parsed, 'Service', 'RestrictAddressFamilies');
  const privateNet = parseBool(getLastValue(parsed, 'Service', 'PrivateNetwork')) === true;
  const hasRawPacket = raf.tokens.some((t) => t.toUpperCase() === 'AF_PACKET');
  const rafOk =
    raf.defined &&
    !hasRawPacket &&
    (raf.resetToEmpty ||
      raf.tokens.some((t) => t.toLowerCase() === 'none') ||
      (raf.tokens.length > 0 && !raf.tokens.every((t) => t.startsWith('~'))));

  if (!rafOk) {
    addFinding(
      'SYS009',
      raf.entries[0]?.line || serviceLine,
      hasRawPacket
        ? 'RestrictAddressFamilies includes AF_PACKET, allowing raw Layer-2 packet sniffing/injection.'
        : 'Missing RestrictAddressFamilies=; service can open arbitrary kernel socket families (AF_PACKET, AF_NETLINK, AF_CAN, etc.).',
      privateNet
        ? 'Set RestrictAddressFamilies=none alongside PrivateNetwork=yes.'
        : 'Set RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX under [Service].'
    );
  }

  // SYS010: Plaintext secrets in Environment=
  const envEntries = getEntries(parsed, 'Service', 'Environment');
  const secretHits = [];
  for (const e of envEntries) {
    const pairs = parseEnvAssignments(e.value);
    for (const { key, val } of pairs) {
      if (SECRET_KEY_RE.test(key) || SECRET_VALUE_RE.test(val)) {
        secretHits.push({ line: e.line, key });
      }
    }
  }
  if (secretHits.length > 0) {
    const keys = [...new Set(secretHits.map((h) => h.key))];
    addFinding(
      'SYS010',
      secretHits[0].line,
      `Plaintext secret(s) hardcoded in Environment= (${keys.join(', ')}); unit files are world-readable in /etc/systemd/system and exposed via systemctl show.`,
      'Move secrets to systemd LoadCredential=/LoadCredentialEncrypted= or a root-owned 0600 EnvironmentFile=.',
      keys.join(', ')
    );
  }

  // SYS011: ExecStart path & shell injection risk
  const execEntries = [
    ...getEntries(parsed, 'Service', 'ExecStart'),
    ...getEntries(parsed, 'Service', 'ExecStartPre'),
    ...getEntries(parsed, 'Service', 'ExecStartPost'),
  ];
  const execStartEntries = getEntries(parsed, 'Service', 'ExecStart').filter((e) => e.value !== '');
  if (execStartEntries.length === 0) {
    addFinding(
      'SYS011',
      serviceLine,
      'Missing ExecStart= directive in [Service].',
      'Provide an explicit absolute executable path in ExecStart=/usr/local/bin/<service>.'
    );
  } else {
    for (const e of execEntries) {
      if (!e.value) continue;
      const cleaned = stripExecPrefixes(e.value);
      const bin = cleaned.split(/\s+/)[0] || '';
      const isRelative = bin && !bin.startsWith('/');
      const isTmp = /^\/(?:tmp|var\/tmp|dev\/shm)\//.test(bin);
      const isShellExec = /^(?:\/(?:usr\/)?bin\/)?(?:sh|bash|dash|zsh)\s+-c\b/.test(cleaned);
      if (isRelative || isTmp || isShellExec) {
        const reason = isTmp
          ? `${e.key} executes binary from world-writable temp path "${bin}"`
          : isRelative
          ? `${e.key} uses relative executable path "${bin}"`
          : `${e.key} invokes shell wrapper "${bin} -c", expanding command-injection surface and breaking clean signal delivery`;
        addFinding(
          'SYS011',
          e.line,
          `${reason}.`,
          'Invoke the compiled binary directly using an immutable absolute path (e.g., /usr/local/bin/app) without sh -c or /tmp paths.',
          `${e.key}=${e.value}`
        );
        break;
      }
    }
  }

  // SYS012: OOM memory, tasks & CPU limits
  const memMax = getLastEntry(parsed, 'Service', 'MemoryMax');
  const tasksMax = getLastEntry(parsed, 'Service', 'TasksMax');
  const cpuQuota = getLastEntry(parsed, 'Service', 'CPUQuota');
  const missingLimits = [];
  if (!memMax || memMax.value.toLowerCase() === 'infinity') missingLimits.push('MemoryMax=');
  if (!tasksMax || tasksMax.value.toLowerCase() === 'infinity') missingLimits.push('TasksMax=');
  if (!cpuQuota || cpuQuota.value.toLowerCase() === 'infinity') missingLimits.push('CPUQuota=');
  if (missingLimits.length > 0) {
    addFinding(
      'SYS012',
      memMax?.line || tasksMax?.line || cpuQuota?.line || serviceLine,
      `Missing cgroup resource circuit breakers (${missingLimits.join(', ')}); runaway memory, fork bombs, or CPU loops can take down the host.`,
      'Set bounded cgroup limits under [Service], e.g., MemoryMax=512M, TasksMax=128, CPUQuota=100%.'
    );
  }

  // SYS013: Restart policy & restart-storm guard
  const restartEntry = getLastEntry(parsed, 'Service', 'Restart');
  const restartVal = (restartEntry?.value || '').trim().toLowerCase();
  const restartSecEntry = getLastEntry(parsed, 'Service', 'RestartSec');
  const restartSec = parseDurationSeconds(restartSecEntry?.value);
  if (serviceType === 'oneshot') {
    if (restartVal === 'always') {
      addFinding(
        'SYS013',
        restartEntry.line,
        'Type=oneshot combined with Restart=always is invalid and causes systemd unit failure/restart loops.',
        'Remove Restart=always on Type=oneshot units (use Restart=no or Restart=on-failure with RestartSec=10s).',
        'Restart=always'
      );
    } else if (restartVal && restartVal !== 'no' && (restartSec === null || restartSec < 1)) {
      addFinding(
        'SYS013',
        restartSecEntry?.line || restartEntry.line,
        `Type=oneshot with Restart=${restartVal} has missing or sub-second RestartSec, risking tight retry storms.`,
        'Set RestartSec=5s (or higher) alongside StartLimitBurst=3.'
      );
    }
  } else {
    const validRestart = ['on-failure', 'always', 'on-abnormal', 'on-watchdog', 'on-abort'].includes(
      restartVal
    );
    if (!validRestart) {
      addFinding(
        'SYS013',
        restartEntry?.line || serviceLine,
        restartEntry
          ? `Restart=${restartEntry.value} does not auto-recover crashed long-running daemons.`
          : 'Missing Restart=on-failure (or always) for long-running daemon; unexpected crashes leave the service permanently down.',
        'Configure Restart=on-failure, RestartSec=5s, and [Unit] StartLimitIntervalSec=60s / StartLimitBurst=5.'
      );
    } else if (restartSec === null || restartSec < 1) {
      addFinding(
        'SYS013',
        restartSecEntry?.line || restartEntry.line,
        restartSec === 0
          ? `Restart=${restartVal} with RestartSec=0 triggers a 100% CPU restart storm on persistent crash loops.`
          : `Restart=${restartVal} without RestartSec>=1s defaults to 100ms, risking tight restart storms.`,
        'Set RestartSec=5s (at least 1s) and configure StartLimitBurst=5 / StartLimitIntervalSec=60s.'
      );
    }
  }

  // SYS014: TimeoutStartSec & TimeoutStopSec
  const tStartEntry = getLastEntry(parsed, 'Service', 'TimeoutStartSec');
  const tStopEntry = getLastEntry(parsed, 'Service', 'TimeoutStopSec');
  const tSecEntry = getLastEntry(parsed, 'Service', 'TimeoutSec');
  const startSec = parseDurationSeconds(tStartEntry?.value ?? tSecEntry?.value);
  const stopSec = parseDurationSeconds(tStopEntry?.value ?? tSecEntry?.value);
  const startOk = startSec !== null && Number.isFinite(startSec) && startSec > 0;
  const stopOk = stopSec !== null && Number.isFinite(stopSec) && stopSec > 0;
  if (!startOk || !stopOk) {
    const missingT = [];
    if (!startOk) missingT.push('TimeoutStartSec=');
    if (!stopOk) missingT.push('TimeoutStopSec=');
    addFinding(
      'SYS014',
      tStartEntry?.line || tStopEntry?.line || serviceLine,
      `Missing or unbounded startup/shutdown timeouts (${missingT.join(', ')}); hung services can block deployments and host reboots.`,
      'Set explicit finite timeouts such as TimeoutStartSec=30s and TimeoutStopSec=30s under [Service].'
    );
  }

  // SYS015: UMask
  const umaskEntry = getLastEntry(parsed, 'Service', 'UMask');
  const umaskVal = (umaskEntry?.value || '').trim();
  const safeUmasks = new Set(['0077', '077', '0027', '027', '0066', '066', '0076', '076']);
  if (!umaskVal || !safeUmasks.has(umaskVal)) {
    addFinding(
      'SYS015',
      umaskEntry?.line || serviceLine,
      umaskVal
        ? `UMask=${umaskVal} creates files readable/writable by other local users.`
        : 'Missing UMask= (systemd defaults to 0022, making generated files world-readable).',
      'Set UMask=0077 (or 0027 if group read is required) under [Service].',
      umaskVal ? `UMask=${umaskVal}` : ''
    );
  }

  // SYS016: Network readiness ordering (After=network-online.target + Wants=network-online.target)
  const isOfflineUnit =
    privateNet ||
    (raf.defined && (raf.resetToEmpty || raf.tokens.every((t) => t.toLowerCase() === 'none')));
  if (!isOfflineUnit) {
    const afterTokens = resolveListDirective(parsed, 'Unit', 'After').tokens;
    const wantsTokens = [
      ...resolveListDirective(parsed, 'Unit', 'Wants').tokens,
      ...resolveListDirective(parsed, 'Unit', 'Requires').tokens,
    ];
    const hasAfterOnline = afterTokens.includes('network-online.target');
    const hasWantsOnline = wantsTokens.includes('network-online.target');
    if (!hasAfterOnline || !hasWantsOnline) {
      const missNet = [];
      if (!hasAfterOnline) missNet.push('After=network-online.target');
      if (!hasWantsOnline) missNet.push('Wants=network-online.target');
      addFinding(
        'SYS016',
        unitLine,
        `Network-capable unit lacks deterministic network readiness ordering (${missNet.join(', ')}).`,
        'Add After=network-online.target and Wants=network-online.target under [Unit] (or set PrivateNetwork=yes if offline).'
      );
    }
  }

  // SYS017: SyslogIdentifier & StandardOutput=journal
  const syslogEntry = getLastEntry(parsed, 'Service', 'SyslogIdentifier');
  const stdoutEntry = getLastEntry(parsed, 'Service', 'StandardOutput');
  const stdoutVal = (stdoutEntry?.value || '').trim().toLowerCase();
  const stdoutOk = stdoutVal === 'journal' || stdoutVal === 'journal+console';
  if (!syslogEntry?.value || !stdoutOk) {
    const missLog = [];
    if (!syslogEntry?.value) missLog.push('SyslogIdentifier=');
    if (!stdoutOk) missLog.push('StandardOutput=journal');
    addFinding(
      'SYS017',
      syslogEntry?.line || stdoutEntry?.line || serviceLine,
      `Missing structured journal logging bindings (${missLog.join(', ')}).`,
      'Set SyslogIdentifier=<service-name>, StandardOutput=journal, and StandardError=journal under [Service].'
    );
  }

  // SYS018: [Install] WantedBy= & no background '&' in Type=simple
  const wantedBy = resolveListDirective(parsed, 'Install', 'WantedBy');
  const requiredBy = resolveListDirective(parsed, 'Install', 'RequiredBy');
  const hasInstallTarget =
    (wantedBy.defined && wantedBy.tokens.length > 0) ||
    (requiredBy.defined && requiredBy.tokens.length > 0);
  const bgAmpersandEntry =
    serviceType === 'simple'
      ? execStartEntries.find((e) => /(?:^|[^&])&\s*$/.test(e.value))
      : null;

  if (!hasInstallTarget || bgAmpersandEntry) {
    const parts = [];
    if (!hasInstallTarget) parts.push('missing [Install] WantedBy= target (unit cannot be enabled at boot)');
    if (bgAmpersandEntry) {
      parts.push('Type=simple ExecStart trails with background "&" (orphans process from systemd supervision)');
    }
    addFinding(
      'SYS018',
      bgAmpersandEntry?.line || installLine,
      `Unit lifecycle supervision defect: ${parts.join('; ')}.`,
      'Add [Install] WantedBy=multi-user.target and run the daemon in the foreground without trailing "&".'
    );
  }

  // Compute security score (0-100) and 3D dimension scores
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  let totalDeduction = 0;
  let exposureAdded = 0;

  const dimDeductions = { sandbox: 0, secrets: 0, reliability: 0 };
  for (const f of findings) {
    counts[f.severity]++;
    const ded = SEVERITY_DEDUCTION[f.severity] || 0;
    totalDeduction += ded;
    exposureAdded += f.exposureWeight;
    dimDeductions[f.category] = (dimDeductions[f.category] || 0) + ded;
  }

  const score = Math.max(0, 100 - totalDeduction);
  const grade = scoreToGrade(score);

  // Base residual exposure reflects real systemd-analyze security (0.4 offline, 0.6 network, +0.1 if lowport cap)
  let baseExposure = isOfflineUnit ? 0.4 : 0.6;
  if (capBound.tokens.some((t) => t.toUpperCase() === 'CAP_NET_BIND_SERVICE')) {
    baseExposure += 0.1;
  }
  const exposureScore = Number(Math.min(10.0, baseExposure + exposureAdded).toFixed(1));
  const exposureLabel = classifyExposure(exposureScore);

  const dimensions = {
    sandbox: Math.max(0, Math.round(100 - (dimDeductions.sandbox / 98) * 100)),
    secrets: Math.max(0, Math.round(100 - (dimDeductions.secrets / 36) * 100)),
    reliability: Math.max(0, Math.round(100 - (dimDeductions.reliability / 39) * 100)),
  };

  return {
    name: options.name || getLastValue(parsed, 'Service', 'SyslogIdentifier') || 'unnamed.service',
    serviceType,
    score,
    grade,
    exposureScore,
    exposureLabel,
    dimensions,
    counts,
    totalFindings: findings.length,
    findings,
    parseWarnings: parsed.parseWarnings,
    sectionOrder: parsed.sectionOrder,
    directiveCount: parsed.directives.length,
  };
}
