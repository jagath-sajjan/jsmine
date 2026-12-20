# Security Policy

## Supported Versions

`jsmine` is currently in pre-release development. Security fixes are applied to the latest commit on `main` and, once tagged, to the latest minor release.

| Version | Supported |
| ------- | --------- |
| `main` (pre-release) | Yes |
| Older snapshots | No |

## Reporting a Vulnerability

Please do **not** open a public issue for suspected security vulnerabilities.

Report vulnerabilities privately using GitHub Private Vulnerability Reporting:

https://github.com/jagath-sajjan/jsmine/security/advisories/new

When submitting a report, please include:

- A clear description of the vulnerability and its impact.
- Steps to reproduce (minimal proof-of-concept command, rule, or synthetic fixture).
- The version or commit hash of `jsmine` and your OS/Go version.
- Any suggested remediation, if you have one.

## Response Timeline

As a maintainer-run open-source project, we aim to follow these targets on a best-effort basis:

- **Initial acknowledgement:** within 5 business days.
- **Triage & severity assessment:** within 10 business days.
- **Fix & coordinated disclosure:** based on severity, targeting 30 days for critical/high issues and 90 days for moderate/low issues.

We will keep you updated through the private GitHub security advisory thread.

## Scope

Examples of issues that **are** in scope as vulnerabilities in `jsmine`:

- **Path traversal / arbitrary file write** (for example, in source map recovery, snapshot storage, or output file handling, including symlink escapes and absolute/`..` paths).
- **SSRF or scope-gate bypass** (outbound requests or redirects reaching hosts outside the configured scope, or bypassing rate/size limits).
- **Parser or rule-engine denial of service** (unbounded recursion, excessive memory allocation, decompression bombs, or CPU hangs when processing hostile JavaScript, source maps, or YAML rules).
- **Unintended execution of fetched JavaScript** (all analysis must remain strictly static).
- **Secret leakage in default output** (full secret values printed without `--no-redact`, or sensitive values leaking into logs/errors/crash output).
- **Injection flaws** in output formatters or notification handlers.

Examples of issues generally **out of scope**:

- False positives or false negatives in detection heuristics (please file a regular issue or rule request).
- Findings discovered by running `jsmine` against third-party websites or applications (report those to the respective target owner).
- Issues requiring `--no-redact` or explicitly disabled safety controls when behaving as documented.

## Responsible Use

`jsmine` is built strictly for **authorized security testing**, defensive research, and educational use on systems you own or have explicit written permission to test.

- Never run `jsmine` against targets without authorization.
- `jsmine` does not validate discovered secrets against live provider APIs and will not ship live credential validation.
- Do not submit real third-party credentials, private source code, or real target data in issues, pull requests, or test fixtures.
