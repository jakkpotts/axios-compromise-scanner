# axios Supply Chain Compromise Scanner

A bash script that scans your system for indicators of compromise (IOCs) from the **axios npm supply chain attack** discovered on March 30, 2026.

## Background

Compromised versions **axios@1.14.1** and **axios@0.30.4** were published to npm containing a Remote Access Trojan (RAT) delivered via a malicious dependency called `plain-crypto-js@4.2.1`. The poisoned packages were live for approximately 3 hours on March 30, 2026 (~7pm–10pm UTC) before being pulled.

If you ran `npm install` during that window and your project depends on axios with an unpinned version range, you may be affected.

**Reference:** [Cybernews — axios npm critical supply chain compromise](https://cybernews.com/security/axios-npm-critical-supply-chain-compromise/)

## What It Scans

| # | Check | Description |
|---|-------|-------------|
| 1 | **Malicious package** | `plain-crypto-js` directory in any `node_modules` |
| 2 | **Lockfiles** | Compromised axios versions in `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` |
| 3 | **Installed versions** | axios `package.json` version field in `node_modules` |
| 4 | **Global installs** | `npm ls -g axios` for compromised versions |
| 5 | **npm cache** | Cached tarballs of compromised packages |
| 6 | **macOS RAT** | `com.apple.act.mond` binary in common persistence paths |
| 7 | **Windows RAT** | `wt.exe` in unexpected locations (WSL/Git Bash) |
| 8 | **Linux RAT** | `/tmp/ld-py` payload |
| 9 | **C2 connections** | Active network connections to `sfrclak[.]com` |
| 10 | **Persistence** | LaunchAgents/Daemons (macOS), crontab & systemd (Linux) |
| 11 | **npm logs** | Install activity during the compromise window |
| 12 | **Processes** | Running processes matching known IOC strings |
| 13 | **Version ranges** | `package.json` files with unpinned axios ranges that could resolve to bad versions |
| 14 | **Sensitive dirs** | Recently modified credential directories (`.ssh`, `.aws`, `.env`, etc.) |

## Supported Platforms

- **macOS** (full support including LaunchAgent checks)
- **Linux** (full support including systemd/cron checks)
- **Windows** via WSL or Git Bash (partial — RAT binary checks adapted for Windows paths)

## Quick Start

```bash
curl -O https://raw.githubusercontent.com/jakkpotts/axios-compromise-scanner/main/axios-compromise-scanner.sh
chmod +x axios-compromise-scanner.sh
./axios-compromise-scanner.sh
```

### Scan a specific directory

```bash
./axios-compromise-scanner.sh /path/to/your/projects
```

By default the script scans from `$HOME`.

## Output

The scanner produces color-coded output:

- 🟢 **CLEAN** — check passed, no IOC found
- 🔴 **COMPROMISED** — indicator of compromise detected
- 🟡 **WARNING** — potential concern that warrants review
- 🔵 **INFO** — informational (e.g., listing installed versions)

A final summary reports the total compromise indicators and warnings found.

## If You Are Compromised

**Take these steps immediately:**

1. **Disconnect the system from the network**
2. **Do NOT run `npm install`** on the affected system
3. **Rotate ALL credentials:**
   - npm tokens (`npm token revoke`)
   - SSH keys (`~/.ssh/`)
   - AWS / GCP / Azure credentials
   - CI/CD secrets and API tokens
   - Any values stored in `.env` files
4. **Rebuild the system from a known good state**
5. **Audit CI/CD pipelines** for unauthorized access
6. **Review git history** for unexpected commits

## Remediation for Non-Compromised Systems

- **Pin axios** to a known safe version (any version except `1.14.1` and `0.30.4`)
- **Do not run** `npm update axios` until the axios team confirms full resolution
- **Clean npm cache** if artifacts were found: `npm cache clean --force`
- **Use lockfiles** and review diffs on dependency updates

## Known IOCs

| Indicator | Type |
|-----------|------|
| `plain-crypto-js@4.2.1` | Malicious npm package |
| `axios@1.14.1` | Compromised npm package |
| `axios@0.30.4` | Compromised npm package |
| `com.apple.act.mond` | macOS RAT binary |
| `wt.exe` (unexpected locations) | Windows RAT binary |
| `/tmp/ld-py` | Linux RAT payload |
| `sfrclak[.]com` | C2 domain |

## Requirements

- Bash 4+ (ships with macOS, Linux, Git Bash)
- Standard Unix utilities (`find`, `grep`, `ps`, `lsof`/`ss`/`netstat`)
- `npm` (optional — global install and cache checks are skipped if not present)
- `dig` (optional — used for C2 domain DNS resolution check)

## License

MIT

## Contributing

Issues and pull requests welcome at [github.com/jakkpotts/axios-compromise-scanner](https://github.com/jakkpotts/axios-compromise-scanner).
