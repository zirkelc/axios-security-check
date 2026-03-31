# axios-security-check

An agent skill that scans your system for exposure to the [axios npm supply chain attack](https://snyk.io/blog/axios-npm-package-compromised-supply-chain-attack-delivers-cross-platform/) (March 31, 2026) and audits your package manager security settings.

## What it does

- **Vulnerability scan** — searches project files, lockfiles, and global caches for malicious axios versions (`1.14.1`, `0.30.4`)
- **Malware artifact check** — looks for platform-specific RAT artifacts and active C2 connections
- **Package manager audit** — reviews npm, pnpm, bun, and yarn security settings (script blocking, release age gates, subdependency restrictions, allowlists)
- **Recommendations** — tailored to your specific findings and installed package managers

## Install

```bash
npx skills add zirkelc/axios-security-check
```

## Usage

Once installed, invoke the skill by running:

```
/axios-security-check
```

Or describe what you want in natural language — the agent will detect the intent and invoke the skill automatically.

## Background

On March 31, 2026, two malicious versions of the [axios](https://github.com/axios/axios) npm package were published via a compromised maintainer account:

- `axios@1.14.1`
- `axios@0.30.4`

Both contained a hidden dependency (`plain-crypto-js@4.2.1`) that executed a postinstall script deploying a cross-platform Remote Access Trojan (RAT) targeting macOS, Windows, and Linux. The versions were removed from npm within ~3 hours, but may remain in local caches or lockfiles.

**References:**
- [StepSecurity analysis](https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan)
- [Snyk analysis](https://snyk.io/blog/axios-npm-package-compromised-supply-chain-attack-delivers-cross-platform/)

## License

MIT
