# SystemdGuard Launch Kit

## Positioning
- **One-liner:** Zero-dependency Linux `systemd` `.service` sandbox isolation, `systemd-analyze security` exposure (0.0–10.0), and reliability auditor with instant `99-hardened.conf` drop-in generator.
- **Target Audience:** Linux SREs, DevOps engineers, VPS self-hosters, security engineers hardening Ubuntu/Debian/RHEL production services without running root-privileged agents or uploading private unit files.

## Key Differentiators
1. **Works Before Deployment (macOS/Linux/CI):** Unlike `systemd-analyze security`, which requires a live booted systemd host and an already-installed service, SystemdGuard statically audits `.service` files right in PRs and local editors.
2. **18 Actionable Rules (`SYS001–SYS018`):** Covers both security sandboxing (`DynamicUser`, `ProtectSystem=strict`, `SystemCallFilter=@system-service`, `LoadCredential=`) and SRE reliability pitfalls (`RestartSec=0` restart storms, missing `MemoryMax`/`TasksMax`/`CPUQuota`, missing `TimeoutStopSec`).
3. **4 Verified Drop-in Profiles:** `web-api`, `worker-daemon`, `timer-oneshot`, and `net-bind-lowport` all round-trip at `100/100 Grade A+` and `Exposure <= 0.7 SAFE`.

## Short Launch Post (HN / Reddit r/linuxadmin / r/selfhosted)
> **Show HN: SystemdGuard – Offline systemd .service sandbox & exposure (0.0–10.0) auditor**
>
> Most production Linux services still ship with `User=root`, plaintext secrets in `Environment=`, zero `MemoryMax=` limits, and `Restart=always` + `RestartSec=0`. `systemd-analyze security` is great, but you can only run it after deploying onto a live systemd host.
>
> I built **SystemdGuard** — a zero-dependency Node.js CLI + 100% offline browser workbench that statically parses `.service` files, computes a `0.0–10.0` Exposure score across 18 sandbox & reliability rules (`SYS001–SYS018`), and generates ready-to-apply `99-hardened.conf` drop-ins for `web-api`, `worker-daemon`, `timer-oneshot`, and `net-bind-lowport`.
