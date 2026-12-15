<div align="center">
  <h1>🔒 Docker Image Security Scanner</h1>
  <p><strong>A build-time security gate for container images: CVEs, hardcoded secrets,<br>Dockerfile misconfigurations and SBOMs, behind one policy that fails closed.</strong></p>

  [![Build Status](https://github.com/Vaibhav27072004/Automated-Docker-Image-Security-Scanner/actions/workflows/security-scan.yml/badge.svg)](https://github.com/Vaibhav27072004/Automated-Docker-Image-Security-Scanner/actions/workflows/security-scan.yml)
  [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
  [![Coverage](https://img.shields.io/badge/coverage%20gate-85%25-brightgreen)](tests/)
  [![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://python.org)
  [![Trivy](https://img.shields.io/badge/Powered%20by-Trivy-blue)](https://trivy.dev)
  [![Hadolint](https://img.shields.io/badge/Linted%20by-Hadolint-orange)](https://github.com/hadolint/hadolint)
  [![Gitleaks](https://img.shields.io/badge/Secrets-Gitleaks-red)](https://gitleaks.io)

</div>

---

<div align="center">
  <img src="docs/images/html-report.png"
       alt="HTML report for examples/vulnerable-app: verdict FAILED, violation '5 hardcoded secrets detected', and counts of 0 critical, 3 high, 167 medium and 7 low CVEs, 5 lint issues and 5 secrets"
       width="900">
  <p><em>The HTML report for <code>examples/vulnerable-app</code> — a real run on
  2026-12-15. The gate blocked it on hardcoded secrets, not on CVE count.</em></p>
</div>

---

## 🎯 Executive Summary

### The problem

Container images routinely ship with known CVEs and hardcoded credentials, and
the fix is well understood: scan at build time and block the bad build. Most
teams add a scanner to CI and move on.

The failure mode nobody tests is what the gate reports **when the scanner
itself cannot run.** A scanner that fails to start finds nothing — and "found
nothing" is the same zero as "found no problems." A gate that reads only that
number cannot tell a broken scanner from a clean image, so it shows a green
check mark for both.

That is the problem this project solves, and it is not theoretical: **this
scanner had that bug, and we caught it reporting `✅ PASSED` on an image
carrying 22 CRITICAL CVEs and 5 hardcoded credentials** — with zero scans
having run. Three ordinary mistakes reached that path, including following this
project's own setup documentation. See
[**The Real-World Problem This Solves**](#-the-real-world-problem-this-solves)
for the full case study, the root cause, and the fix.

### What this scanner does

Four checks over an image and its build context, in one pass:

✓ **Trivy CVE scanning** → OS and language-package CVEs with CVSS scores
✓ **Hadolint analysis** → Dockerfile misconfiguration and anti-pattern linting
✓ **Gitleaks detection** → hardcoded secrets in the build context
✓ **SBOM generation** → CycloneDX and SPDX component inventories

### What makes it a gate you can trust

**One verdict, computed once.** A single `PolicyDecision` is produced *before*
any report is written, and the console output, all three report formats and the
process exit code read that same object. They cannot disagree — which they
previously did, three different ways, in a single run.

**It fails closed.** A scanner that could not run is a policy violation that
names the tool and the reason, never a quiet zero:

```console
❌ Security policy: FAILED
  • scanner did not run (Trivy CVE scan: Required tool 'trivy' not found...)

Note: zero findings from a scanner that failed to run is not evidence of a
clean image.
```

**The policy decides, not the raw counts.** A LOW CVE in a base image does not
fail your build unless you say so. `FAIL_ON_SEVERITY` and the thresholds are
the only thing that sets the verdict, and a separate `is_clean` flag carries the
stricter "nothing at all was found" fact so the two never get confused.

### Verified results

Both bundled examples, scanned with the shipped defaults.

> Snapshot from **2026-12-15**, Trivy **0.75.0**, vulnerability DB built
> **2026-12-15 07:15 UTC**. CVE counts move as advisories land and as the
> `ubuntu:latest` base is rebuilt, so re-run it rather than trusting these
> numbers; the commands are in [Reproduce this](#reproduce-this).

| | `examples/vulnerable-app` | `examples/secure-app` |
|---|---|---|
| CRITICAL CVEs | 0 | 0 |
| HIGH CVEs | 3 | 59 |
| MEDIUM / LOW CVEs | 167 / 7 | 126 / 93 |
| Fixable CVEs | 55 of 183 | 105 of 297 |
| Hardcoded secrets | **5** | 0 |
| Dockerfile findings | 5 (0 error-level) | **0** |
| SBOM components | 158 (CycloneDX) / 159 (SPDX) | 90 / 91 |
| Exit code | `1` | `1` |
| Verdict | ❌ **FAILED** — 5 hardcoded secrets detected | ❌ **FAILED** — 59 HIGH CVEs (threshold: 10) |

**Both fail, for opposite reasons, and that is the point.**

The vulnerable app fails on secrets: AWS keys and GitHub tokens committed into
`app.py`, the `Dockerfile` and `.env.example`. Its CVE count is low today only
because `ubuntu:latest` was rebuilt recently — in an October 2026 run the same
image carried 22 CRITICAL and 379 HIGH. That volatility is exactly why the gate
reads a policy rather than a fixed number.

The secure app fails on CVEs it does not control. Its Dockerfile is clean —
digest-pinned base image, non-root user, multi-stage build, no secrets, zero
Hadolint findings — but the `python:3.12-slim` base it pins contributes 59 HIGH
CVEs, over the default threshold of 10. **Nothing in the Dockerfile can fix
that**; the options are to re-pin to a patched base, accept the risk by raising
`HIGH_THRESHOLD`, or move to a smaller base. Separating "your Dockerfile is
wrong" from "your base image is old" is the triage split the scanner exists to
make visible, and hiding the second behind a green check would defeat it.

---

## ⚡ Start Here — 3 Minutes to First Scan

**What you'll have after 3 minutes:**
- ✅ A working security scanner running locally
- ✅ A real vulnerability report for the bundled demo image
- ✅ An HTML dashboard, a JSON report and a Markdown PR summary
- ✅ An exit code your CI can gate on

**Requirements:** Docker + Python 3.10+ (3.9 is end-of-life and unsupported)

### 1. Installation

```bash
git clone https://github.com/Vaibhav27072004/Automated-Docker-Image-Security-Scanner.git && \
  cd Automated-Docker-Image-Security-Scanner && \
  pip install -r requirements.txt && \
  pip install -e .
```

*(Ensure you have `trivy`, `hadolint`, and `gitleaks` installed. See [Installation](#-installation) for details or Docker alternative).*

### 2. Three Progressive Examples

Scan a public image:

```bash
docker-scan image nginx:1.25
```

Full scan of an image plus its Dockerfile and source:

```bash
docker build -t vuln-app:latest examples/vulnerable-app/ && docker-scan image vuln-app:latest --dockerfile examples/vulnerable-app/Dockerfile --scan-path examples/vulnerable-app/
```

Tighten the policy so any MEDIUM CVE also fails the build:

```bash
docker-scan image vuln-app:latest --fail-on-severity CRITICAL,HIGH,MEDIUM
```

### 3. Expected Output

Scanning `alpine:3.19` with the shipped defaults — `FAIL_ON_SEVERITY=CRITICAL,HIGH`,
`CRITICAL_THRESHOLD=0`, `HIGH_THRESHOLD=10`, so any CRITICAL fails and more
than 10 HIGH fails:

```
──────────────────── 🔒 Docker Security Scanner ────────────────────
Scanning image: alpine:3.19

Step 1/4: Running Trivy CVE scan...
    CVE Summary
╭──────────┬───────╮
│ Severity │ Count │
├──────────┼───────┤
│ CRITICAL │     0 │
│ HIGH     │     2 │
│ MEDIUM   │     5 │
│ LOW      │     3 │
╰──────────┴───────╯

Step 2/4: Skipping Hadolint (no Dockerfile specified).

Step 3/4: Running Gitleaks secret scan on .
  Gitleaks: ✓ PASSED - Secrets: 0

Step 4/4: Generating SBOM...
  ✓ CYCLONEDX SBOM: reports/sbom_alpine_3.19_cyclonedx.json
  ✓ SPDX SBOM: reports/sbom_alpine_3.19_spdx.json

Generating reports...
  ✓ HTML report: reports/security_report.html
  ✓ JSON report: reports/security_report.json
  ✓ MARKDOWN report: reports/security_report.md

✅ Security policy: PASSED
```

Ten CVEs were found and the scan still passed, because the configured policy
allows them — 0 CRITICAL, and 2 HIGH is under the threshold of 10. Exit code `0`.

Scanning `examples/vulnerable-app` the same day fails, and says exactly why:

```
❌ Security policy: FAILED
  • 5 hardcoded secrets detected
```

Exit code `1`. That image had **no** CRITICAL CVEs that day and only 3 HIGH, so
the CVE thresholds were satisfied — it is blocked purely on the AWS keys and
GitHub tokens committed into its source. The full report for that run is in
[`docs/sample-reports/`](docs/sample-reports/).

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | A verdict was reached and the policy passed. |
| `1` | A verdict was reached and the policy was violated — findings over threshold, hardcoded secrets, Dockerfile errors, or a scanner that failed to run. |
| `2` | No verdict could be reached — invalid configuration, or, for `docker-scan dockerfile`, Hadolint itself could not run. |

The distinction is whether a verdict exists, not whether a tool failed. For
`docker-scan image`, a missing Trivy is recorded against that scanner and
becomes a policy violation, so it exits `1`: the gate fails closed and the
reports explain why. For `docker-scan dockerfile` there is only one tool, so if
Hadolint cannot run there is nothing to decide and it exits `2`.

---

## 🛡️ Security Checks

### CVE Scanning — Trivy Integration

Scans both OS-level and application dependencies for known vulnerabilities:

- **Trivy's vulnerability database** — advisories from NVD, Red Hat, Debian,
  Ubuntu, Alpine and language ecosystems
- **CVSS v3 scoring** with severity classification (CRITICAL → LOW), read from
  the NVD, Red Hat or GHSA entry, whichever Trivy supplies first
- **Fix availability** — each finding records whether a fixed version exists,
  surfaced as a `fixable` count so you can tell actionable from unactionable
- **Target attribution** — each CVE records the Trivy target (OS package set or
  language manifest) it was found in
- **Findings sorted by severity, then CVSS**, so the worst items are first in
  every report

**Real example** — the top findings for `examples/vulnerable-app`
(`FROM ubuntu:latest`), sorted severity-first then by CVSS:

```text
HIGH    CVE-2026-136270  libc-bin               2.43-2ubuntu2.7     -> 2.43-2ubuntu2.8   CVSS 7.8
HIGH    CVE-2026-136270  libc6                  2.43-2ubuntu2.7     -> 2.43-2ubuntu2.8   CVSS 7.8
MEDIUM  CVE-2026-19445   libpython3.14-minimal  3.14.4-1ubuntu0.2   -> (no fix)          CVSS 8.1
MEDIUM  CVE-2026-78408   util-linux             2.41.3-3ubuntu2.2   -> 2.41.3-3ubuntu2.4 CVSS 7.9
```

Note the third row: a CVSS of 8.1 but a severity of MEDIUM, and no fix
available. Severity comes from the distribution's own assessment, not from the
CVSS number, which is why the scanner reports both and sorts on severity first.

Counts change as upstream advisories land. In an October 2026 run the same
image reported 22 CRITICAL and 379 HIGH; on 2026-12-15 it reported 0 and 3,
because the base image had been rebuilt. Run the scan to get current numbers.

### Dockerfile Linting — Hadolint Integration

Applies Hadolint's Dockerfile rule set, which overlaps with — but is not an
implementation of — the CIS Docker Benchmark:

- **Hadolint `DL*` rules plus ShellCheck `SC*` rules** for `RUN` script bodies
- **Levels mapped to severities** — `error` → HIGH, `warning` → MEDIUM,
  `info`/`style` → LOW
- **Only error-level findings gate the build** by default
  (`FAIL_ON_DOCKERFILE_ERRORS`); warnings are reported, not blocking
- **Rules categorised** by prefix (Base Image, Package Management, Permissions,
  Shell Script, …) and linked to the Hadolint wiki
- **A rule set of interest flagged** as security-critical: `DL3002`, `DL3007`,
  `DL4006`, `SC2035`

**Examples caught** in `examples/vulnerable-app`:
```text
DL3007   warning  line 10  Using latest is prone to errors; pin the version
DL3008   warning  line 14  Pin versions in apt-get install
DL3042   warning  line 33  Avoid use of cache directory with pip
DL3025   warning  line 40  Use arguments JSON notation for CMD and ENTRYPOINT
DL3015   info     line 14  Avoid additional packages by specifying --no-install-recommends
```

> **Scope note.** Hadolint reads the Dockerfile as text. It does not detect
> secrets hardcoded in `ENV` instructions — that is what the Gitleaks step is
> for, and it does flag them.

### Secret Detection — Gitleaks Integration

Prevents hardcoded credentials in image layers:

- **Gitleaks' built-in rule set** — cloud keys, private keys, provider tokens
- **Shannon entropy** recorded per finding, and used to rank an unrecognised
  high-entropy match as HIGH rather than MEDIUM
- **Severity by rule family** — a match on an AWS/GCP/Azure/private-key/
  provider-token rule is treated as CRITICAL
- **Filesystem scanning** (`--no-git`), so it works on a build context with no
  git history
- **Secret values are never written to a report** — every finding is emitted
  through a fixed-width mask that reveals neither the plaintext nor its length

**Detects** (Gitleaks' default rule set — structured, recognisable credentials):
- Cloud provider keys, e.g. AWS access keys
- Provider tokens with a known prefix or shape, e.g. GitHub tokens
- Private key blocks (`-----BEGIN ... PRIVATE KEY-----`)
- Long high-entropy strings that match its generic rules

**Does not reliably detect**:
- A plain password in a variable, e.g. `DB_PASSWORD = "supersecretpassword123!"`
- A password embedded in a connection string, e.g. a `DATABASE_URL`
- API endpoints and hostnames — these are not credentials and Gitleaks does not
  flag them

> **Detection is rule-based, not exhaustive.** On the bundled vulnerable app it
> finds 5 of the planted secrets — the three AWS keys and two GitHub tokens —
> and misses the plain `DB_PASSWORD` and the example Slack webhook. Treat it as
> a strong net for structured credentials, not a guarantee, and keep using a
> secrets manager.

### SBOM Generation

Generates a machine-readable component inventory in the two formats most
commonly requested for supply-chain review:

- **CycloneDX JSON** and **SPDX JSON**, both produced by Trivy
- **License extraction** — declared licenses per component, plus a deduplicated
  list across the image (`NOASSERTION` is correctly recorded as *no* license)
- **Component versions and PURLs** — every package with its exact version and
  package URL
- **Component type grouping** — library/application/OS counts in the summary

An SBOM in these formats is a prerequisite for most supply-chain policies
(including the inventory requirements referenced by U.S. Executive Order 14028),
but generating one is not by itself a compliance attestation.

**Example output** — a real component from
`sbom_demo-vulnerable_latest_cyclonedx.json`, produced by the run recorded in
[Verified results](#verified-results):

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "components": [
    {
      "type": "library",
      "name": "apt",
      "version": "3.2.1ubuntu0.1",
      "purl": "pkg:deb/ubuntu/apt@3.2.1ubuntu0.1?arch=amd64&distro=ubuntu-26.04",
      "licenses": [
        { "license": { "id": "GPL-2.0-or-later" } },
        { "license": { "id": "BSD-3-Clause" } },
        { "license": { "id": "MIT" } }
      ]
    }
  ]
}
```

That run produced 158 components for the vulnerable image. The most common
declared licenses across them were GPL-2.0-only (85), GPL-2.0-or-later (68),
BSD-3-Clause (54), GPL-3.0-only (46) and MIT (40); a component can declare more
than one, so these do not sum to the component count.

---

## 🏗️ Architecture & Workflow

### Pipeline Stages

**Stage 1: Inputs**
```text
image reference        (required)  e.g. demo-vulnerable:latest
--dockerfile <path>    (optional)  linted by Hadolint; must exist
--scan-path <dir>      (optional)  searched for secrets; must exist
```

The scanner does not inspect the image itself at this stage. It checks that the
Dockerfile and scan paths exist (raising `DockerfileNotFoundError` or
`ScanPathNotFoundError` if not) and hands the image reference to Trivy as a
string. Pulling, layer walking and OS detection are all Trivy's job.

**Stage 2: Security scanning (sequential)**

The three tools run one after another, in this order. There is no threading or
multiprocessing anywhere in the codebase, which is why the console output is
numbered `Step 1/4` through `Step 4/4`.

```text
Trivy CVE scan  ->  Hadolint lint  ->  Gitleaks secrets  ->  SBOM  ->  aggregate
```

Each step is independent: if one fails, the others still run, and the failure is
recorded against that tool rather than aborting the pipeline.

**Stage 3: Policy decision**

One `PolicyDecision`, produced by `SecurityScanner.evaluate_policy()`. With the
defaults shipped in the code:

```text
Aggregated results
        |
        +-- any scanner failed to run?            -> FAIL   (FAIL_ON_SCANNER_ERROR=true)
        +-- CRITICAL CVEs  >  0                   -> FAIL   (CRITICAL_THRESHOLD=0)
        +-- HIGH CVEs      > 10                   -> FAIL   (HIGH_THRESHOLD=10)
        +-- any hardcoded secret                  -> FAIL
        +-- any Hadolint error-level finding      -> FAIL   (FAIL_ON_DOCKERFILE_ERRORS=true)
        |
        +-- otherwise                             -> PASS
```

MEDIUM and LOW CVEs do not fail the build unless you add them to
`FAIL_ON_SEVERITY`. Setting `HIGH_THRESHOLD=0` disables the HIGH check
altogether rather than making it stricter.

**Stage 4: Report Generation**
```text
HTML Dashboard  ← For security teams to review
JSON Structured ← For CI/CD integration
Markdown Summary ← For GitHub PR comments
SBOM Artifacts ← For compliance & procurement
```

### Key Design Decisions

**Why these three tools?**
- **Trivy** — open source, scans both OS packages and language dependencies,
  and also emits CycloneDX and SPDX SBOMs. One tool covers two jobs here, which
  is why there is no separate SBOM tool in this project.
- **Hadolint** — a widely used Dockerfile linter. Its rules overlap with the
  CIS Docker Benchmark but do not implement it.
- **Gitleaks** — an open-source, rule-based secret scanner that can scan a
  plain directory with no git history (`--no-git`), which is what a build
  context usually is.

**Why orchestrate them?**
- One run instead of three, over the same image and build context.
- One verdict, from one policy, instead of three exit codes to combine by hand.
- One set of reports covering all three tools, in HTML, JSON and Markdown.
- Each tool's result is kept separate, so a failure is attributable to the tool
  that produced it.

**Why generate SBOMs**
- U.S. Executive Order 14028 drove SBOM requirements for software sold to the
  US government, and those requirements have since spread to other buyers.
- Log4Shell showed the practical value: the first question was "do we ship this
  library, and at what version?", which an inventory answers in seconds.
- Generating an SBOM is not a compliance attestation. It produces an artifact an
  assessor will ask for; it does not by itself make you compliant with anything.

### The actual flow

`SecurityScanner.scan_image()` in
[`src/docker_security_scanner/scanner.py`](src/docker_security_scanner/scanner.py)
runs these steps in order. The scanner does not compute CVSS scores or
exploitability; it reads what Trivy reports and applies the configured policy.

```text
SecurityScanner.scan_image(image, dockerfile_path, scan_path, output_dir)
  1. TrivyScanner.scan(image)          -> TrivyScanResult  (CVEs; CVSS read from Trivy)
  2. HadolintScanner.scan(dockerfile)  -> HadolintResult   (skipped if no --dockerfile)
  3. GitleaksScanner.scan(scan_path)   -> GitleaksResult
  4. SBOMGenerator.generate_all(image) -> list[SBOMResult] (skipped with --no-sbom)
  5. SecurityScanner.evaluate_policy() -> PolicyDecision   <- the only verdict
  6. ReportGenerator.generate_all()    -> html / json / markdown
```

Each of steps 1-4 is wrapped so that a tool which cannot run records an `error`
and sets `ran = False`, rather than aborting the pipeline. Step 5 then treats
any such error as a policy violation. Step 5 runs **before** step 6, so every
report and the process exit code read the same `PolicyDecision`.

---

## 📦 Installation

### Option 1: Docker (no local tool install)

The image bundles pinned builds of Trivy, Hadolint and Gitleaks and runs as a
non-root user (uid 10001). Build it from the repository root -- the build
context must include `src/`:

```bash
docker build -t security-scanner -f docker/Dockerfile .
```

**Scanning an image from a registry** needs no Docker socket at all:

```bash
docker run --rm -v "$(pwd)/reports:/reports" security-scanner image nginx:1.25
```

**Scanning an image that exists only in your local Docker daemon** needs access
to the socket. Because the container runs as a non-root user, it must also join
the group that owns the socket, or Trivy cannot inspect the image:

```bash
docker run --rm --group-add "$(stat -c '%g' /var/run/docker.sock)" -v /var/run/docker.sock:/var/run/docker.sock -v "$(pwd)/reports:/reports" security-scanner image myapp:latest
```

Without `--group-add`, Trivy reports `permission denied while trying to connect
to the Docker API`, and the scan **fails** instead of reporting a clean image.
If you would rather not expose the socket, push the image to a registry and
scan it by reference.

To lint a Dockerfile or scan a source tree, mount it read-only:

```bash
docker run --rm -v "$(pwd):/scan-target:ro" -v "$(pwd)/reports:/reports" security-scanner dockerfile /scan-target/Dockerfile
```

### Option 2: Manual Installation (Full Control)

**Step 1: install the three tools**

These are the exact versions pinned in [`docker/Dockerfile`](docker/Dockerfile)
and installed by CI, so a local run matches a CI run.

macOS:

```bash
brew install trivy hadolint gitleaks
```

Linux (x86_64) — pinned release binaries:

```bash
TRIVY_VERSION=0.75.0 HADOLINT_VERSION=2.12.0 GITLEAKS_VERSION=8.18.4; \
curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
  | sudo tar -xz -C /usr/local/bin trivy && \
sudo curl -fsSL -o /usr/local/bin/hadolint \
  "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-Linux-x86_64" && \
sudo chmod +x /usr/local/bin/hadolint && \
curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
  | tar -xz gitleaks && sudo mv gitleaks /usr/local/bin/
```

> `apt-get install trivy` does **not** work on a stock Ubuntu — Trivy is not in
> the default archives. Use the pinned binary above, or add Aqua Security's
> repository first:
>
> ```bash
> sudo apt-get install -y wget gnupg
> wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key \
>   | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
> echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
>   | sudo tee /etc/apt/sources.list.d/trivy.list
> sudo apt-get update && sudo apt-get install -y trivy
> ```
>
> That repository tracks the latest release rather than the pinned one, so the
> version you get will drift from CI.

**Step 2: install the scanner**

```bash
git clone https://github.com/Vaibhav27072004/Automated-Docker-Image-Security-Scanner.git
cd Automated-Docker-Image-Security-Scanner
pip install -e .
```

`pip install -e .` already installs the five runtime dependencies; a separate
`pip install -r requirements.txt` is not needed. For the test and lint tooling
as well, use `pip install -e ".[dev]"`.

**Step 3: Verify installation**
```bash
docker-scan --help
docker-scan image nginx:1.25 --no-sbom
```

### Environment Configuration

Create a `.env` file to customize behavior:

```bash
# Severity levels that fail the pipeline
FAIL_ON_SEVERITY=CRITICAL,HIGH

# 0 = any critical CVE fails; 10 = up to 10 allowed
CRITICAL_THRESHOLD=0

# Report formats (comma-separated)
REPORT_FORMATS=html,json,markdown

# SBOM standards
SBOM_FORMATS=cyclonedx,spdx

# Output directory
REPORT_OUTPUT_DIR=./reports
```

See [Configuration Guide](docs/configuration.md) for all available options.

---

## 💻 Usage Patterns

### Pattern 1: Local Development — Scan Before Committing

Catch vulnerabilities before they reach your team:

```bash
# Scan the image you just built
docker build -t myapp:dev .
docker-scan image myapp:dev

# If CRITICAL CVEs found:
# ❌ Exit code 1, scan fails
# Fix the Dockerfile, rebuild, rescan
```

**When to use**: Daily development, pre-commit checks

---

### Pattern 2: Production Gates — CI/CD Integration

Every merge to main must pass security gates:

```bash
# In your CI/CD (GitHub Actions, GitLab CI, Jenkins, etc.)
docker build -t myapp:${GITHUB_SHA} .
docker-scan image myapp:${GITHUB_SHA}

# If this fails:
# - The step exits 1, so the job fails and deployment is blocked
# - On a same-repo pull request, the workflow posts the Markdown report
#   as a PR comment (see .github/workflows/security-scan.yml)
# - The HTML/JSON/Markdown reports upload as build artifacts
```

**When to use**: Production pipelines, enterprise deployments

---

### Pattern 3: Compliance Scanning — Generate SBOMs for Procurement

Many enterprises require SBOMs before using third-party software:

```bash
# Generate SBOMs for procurement teams.
# An empty --fail-on-severity disables the CVE thresholds, so no CVE count
# fails the run. Hardcoded secrets and Dockerfile errors still fail, and so
# does a scanner that could not run -- the gate never opens on no evidence.
docker-scan image vendorlib:1.0 \
  --output-dir ./compliance \
  --fail-on-severity ""

# Outputs (one file per configured SBOM format):
# - compliance/sbom_vendorlib_1.0_cyclonedx.json
# - compliance/sbom_vendorlib_1.0_spdx.json
# Each lists every component with its version, PURL and declared license.
# 
# Hand these to procurement → they verify against their blocklist
# ✅ Approved or ❌ Rejected before integration
```

**When to use**: Third-party dependencies, vendor assessment, compliance audits

---

### Pattern 4: Hardening Optimization — Find the "Low Fruit"

Understand which packages are actually vulnerable:

```bash
docker-scan image myapp:latest \
  --output-dir ./reports

# Which findings are both severe and actually fixable?
jq '.trivy.vulnerabilities[]
    | select(.severity=="HIGH" and .is_fixable==true)
    | {id, package_name, installed_version, fixed_version}' \
  reports/security_report.json

# Shows you exactly which packages to upgrade first
# Instead of upgrading everything (breaking changes), 
# upgrade only what matters for security
```

**When to use**: Optimization phase, budget-constrained patching

---

### Pattern 5: Automated Reporting — Executive Dashboard

Generate reports for non-technical stakeholders:

```bash
# Scan suite of microservices
for service in api auth db cache; do
  docker-scan image myapp-$service:latest \
    --output-dir reports/$service
done

# All reports → reports/<service>/
# Each directory holds security_report.{html,json,md} plus the SBOMs
```

**When to use**: Executive reports, organizational security posture

---

## 🚀 GitHub Actions Integration — Automated Security Gates

Pushes to `main`, `develop` and `release/**`, and pull requests targeting
`main` or `develop`, run the full scan automatically.

### Quick Integration (Copy-Paste)

Add to `.github/workflows/security-scan.yml`:

```yaml
name: 🔒 Security Scan

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "0 2 * * 0" # Weekly audit

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
      pull-requests: write
    steps:
      # Pin third-party actions to a commit SHA, not a mutable tag.
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4

      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5
        with:
          python-version: "3.11"
          cache: pip

      # Pin every tool version: a scanner whose own inputs drift is not a
      # reproducible gate.
      - name: Install tools
        env:
          TRIVY_VERSION: "0.75.0"
          HADOLINT_VERSION: "2.12.0"
          GITLEAKS_VERSION: "8.18.4"
        run: |
          curl -fsSL -o /tmp/trivy.tar.gz \
            "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
          sudo tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy
          sudo curl -fsSL -o /usr/local/bin/hadolint \
            "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-Linux-x86_64"
          sudo chmod +x /usr/local/bin/hadolint
          curl -fsSL \
            "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
            | tar -xz gitleaks
          sudo mv gitleaks /usr/local/bin/

      - name: Run security scan
        id: scan
        # continue-on-error so the reports below still upload on a failure.
        # The gate is re-asserted in the final step.
        continue-on-error: true
        env:
          # Cache the Trivy DB between runs: it dominates the wall clock.
          TRIVY_CACHE_DIR: ${{ runner.temp }}/trivy-cache
        run: |
          pip install -e .
          docker build -t myapp:latest .
          docker-scan image myapp:latest \
            --dockerfile ./Dockerfile \
            --scan-path . \
            --output-dir reports/

      - name: Upload artifacts
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
        with:
          name: security-reports
          path: reports/
          if-no-files-found: warn

      # Same-repo PRs only: a pull_request from a fork gets a read-only token
      # regardless of the permissions block, so this would 403 otherwise.
      - name: Comment PR
        if: >-
          github.event_name == 'pull_request' &&
          github.event.pull_request.head.repo.full_name == github.repository
        continue-on-error: true
        uses: actions/github-script@f28e40c7f34bde8b3046d885e986cb6290c5673b # v7
        with:
          script: |
            const fs = require('fs');
            if (!fs.existsSync('reports/security_report.md')) return;
            await github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: fs.readFileSync('reports/security_report.md', 'utf8'),
            });

      - name: Enforce policy
        if: steps.scan.outcome != 'success'
        run: |
          echo "::error::Security policy failed - see the uploaded report."
          exit 1
```

The scanner exits `0` on a pass, `1` on a policy violation (including a scanner
that could not run) and `2` on a configuration error, so `steps.scan.outcome`
is all the gate needs.

### GitHub PR Comment Example

When a PR is opened, developers immediately see what to fix:

```markdown
## 🔒 Docker Security Scan — ❌ FAILED

**Image:** `demo-vulnerable:latest`

### 📊 Summary

| Check | Status | Findings |
|-------|--------|----------|
| CVE Scan (Trivy) | ❌ | CRITICAL: 22, HIGH: 379, MEDIUM: 5267, LOW: 518 |
| Dockerfile Lint (Hadolint) | ❌ | 5 issues (0 error-level) |
| Secret Detection (Gitleaks) | ❌ | 5 secrets found |

### ❌ Policy Violations

- 22 CRITICAL CVEs (threshold: 0)
- 379 HIGH CVEs (threshold: 10)
- 5 hardcoded secrets detected

Action Required:
1. Update base image
2. Remove hardcoded credentials
3. Re-push to trigger new scan

[View Full Report]
```

### Advanced: Scheduled Full Repository Scan

Adding the `schedule` trigger to the workflow (as shown above) catches retroactive CVEs. This catches when:
- Operating systems release new security updates.
- OpenSSL has a retroactive CVE (0-day becomes known).
- Rebuilding forces these updates and the weekly scan will fail, alerting the team.

---

## 📈 The Real-World Problem This Solves

### Everyone adds a scanner. Almost nobody checks that it still works.

Adding a vulnerability scanner to CI is a solved problem — one step in a YAML
file. The part nobody checks is the failure mode: **what does the gate report
when the scanner itself cannot run?**

A scanner that fails to start finds nothing. "Found nothing" and "found no
problems" are the same number — zero. If the gate reads only that number, a
broken scanner and a clean image are indistinguishable, and the pipeline shows
a green check mark either way.

That green check mark is worse than having no scanner at all. No scanner leaves
you *aware* that container security is unverified. A scanner that fails open
leaves you confidently wrong, with an artifact trail that says you checked.

### The bug we found in this project

This repository's own scanner had exactly that bug. Finding it, proving it, and
fixing it is the engineering story here.

The original policy check counted findings and nothing else:

```python
# Only ever looked at counts.
if sev == "CRITICAL" and result.trivy.critical_count > self.config.critical_threshold:
    violations.append(...)
```

`result.trivy.error` was never read. So we pointed the scanner at
`demo-vulnerable:latest` — an image we had already confirmed carries **22
CRITICAL CVEs and 5 hardcoded AWS/GitHub credentials** — with the scanning
tools unavailable:

```console
$ docker-scan image demo-vulnerable:latest --scan-path examples/vulnerable-app

Step 1/4: Running Trivy CVE scan...
  ERROR  Trivy scan failed: Required tool 'trivy' not found.
Step 3/4: Running Gitleaks secret scan...
  ERROR  Gitleaks scan failed: Required tool 'gitleaks' not found.

✅ Security policy: PASSED
```

**Zero scans ran. The gate passed.** On an image with 22 critical
vulnerabilities and five live-looking credentials in it.

### Why this was not a hypothetical

Three separate, ordinary mistakes all reached that same fail-open path — none
of them requiring an unlucky edge case:

| Trigger | What a user did | What happened |
|---|---|---|
| **The project's own setup docs** | `cp .env.example .env`, as `docs/getting-started.md` instructed | That `.env` set `GITLEAKS_CONFIG=.gitleaks.toml` and `HADOLINT_CONFIG=.hadolint.yaml` — **neither file exists in the repo**. Gitleaks exits fatally on an unreadable config. Secret scanning silently stopped running. |
| **The project's own Docker quickstart** | Ran the `docker run` command from the README | The container runs as uid 10001 but `WORKDIR` was root-owned, so Trivy could not create its relative cache dir: `mkdir .trivy-cache: permission denied`. CVE scanning never started. |
| **Running on Windows at all** | Installed the tools and ran a scan | Both scanners wrote their JSON to `--output /dev/stdout`, a path that **does not exist on Windows**. Both produced no output on every run. |

Each one produced a confident `✅ PASSED`. The last is the most instructive: the
scanner was non-functional on an entire operating system, and nothing in the
output said so.

### Three more defects in the same decision path

Once we were looking at the verdict logic, the rest followed:

- **The verdict contradicted itself three ways in a single run.** Scanning
  `alpine:3.19` under a CRITICAL-only policy with zero criticals present: the
  console printed `✅ PASSED`, the JSON report recorded `"passed": false`, and
  the process exited `1`. Three different answers, three different consumers.
- **The configured thresholds were decorative.** The exit code came from
  "zero findings of any severity," so three LOW CVEs in a base image failed the
  build regardless of `FAIL_ON_SEVERITY` or `CRITICAL_THRESHOLD`. No real image
  could ever exit `0`, which makes a CI gate permanently red — and a
  permanently red gate gets switched off.
- **Dockerfile findings could never fail anything.** Hadolint's results were
  collected, rendered into all three reports, and then excluded from the policy
  entirely. A Dockerfile with a hard error-level violation passed.

### What we changed

**One verdict, computed once, before anything reads it.** `evaluate_policy()`
returns a single `PolicyDecision`, attached to the result *before* any report is
written. The console, the HTML/JSON/Markdown reports and the exit code all read
that one object, so they cannot disagree. An unevaluated decision is never a
pass, so a crash between scanning and reporting cannot read as success.

**The gate fails closed.** Every per-tool result now carries both an `error`
string and a `ran` flag. Any scanner that did not run is a policy violation that
names the tool and the reason:

```console
❌ Security policy: FAILED
  • scanner did not run (Trivy CVE scan: Required tool 'trivy' not found...)
  • scanner did not run (Gitleaks secret scan: Required tool 'gitleaks' not found...)

Note: zero findings from a scanner that failed to run is not evidence of a
clean image.
```

**The policy decides, not the raw counts.** `passed` reflects only the
configured thresholds, so LOW CVEs in a base image no longer fail a build unless
you ask them to. A separate `is_clean` flag carries the stricter "nothing at all
was found" fact, so the two questions stop being confused for each other.

**And the three triggers are gone at the source:** scanners write to temp files
instead of `/dev/stdout`, the container sets an absolute writable
`TRIVY_CACHE_DIR` owned by the runtime user, and `.env.example` no longer points
at files that do not exist.

### Verify the fix yourself

The regression is pinned by tests that fail if the gate ever opens on no
evidence again — `tests/test_scanner.py::TestFailClosedPolicy` and
`tests/test_cli.py::test_image_missing_tool_exits_one_not_zero`:

```bash
docker build -t security-scanner -f docker/Dockerfile . && docker run --rm -e TRIVY_PATH=/nonexistent security-scanner image alpine:3.19 --no-sbom; echo "exit=$?"
```

Before: `✅ Security policy: PASSED`, exit `1` (for an unrelated reason).
After: `❌ Security policy: FAILED`, exit `1`, naming the tool that did not run.

### Measured outcomes

Every number below is reproducible from a clean clone:

| | Before | After |
|---|---|---|
| Scan with all tools broken | `✅ PASSED` | `❌ FAILED`, names each tool |
| Verdict consistency | console / report / exit code disagreed | one `PolicyDecision`, all three agree |
| Can a real image pass? | **No** — any single LOW CVE failed the build | Yes, per the configured policy |
| Dockerfile errors gate the build | No | Yes |
| Works on Windows | No — `/dev/stdout`, plus a `UnicodeEncodeError` crash | Yes |
| CI quality gates passing | **0 of 5** (pipeline had never been green) | **5 of 5** |
| Tests / coverage | 44 passing, 1 failing, 63% | **272 passing, 96.5%** |
| `examples/secure-app` | **did not build** (missing `requirements.txt`) | builds; 0 CRITICAL, 0 lint issues, 0 secrets |
| JSON report (6,186-CVE image) | 8.7 MB, unbounded | 1.6 MB, capped, summary still complete |
| Docker build context | 237 MB | **380 KB** |
| Runtime dependencies | 24 (incl. pytest, black, mypy, pylint) | **5** |
| Secret redaction | `mask_secret("abc")` → `abc[REDACTED]` | fixed-width mask, no plaintext, length hidden |

### The transferable lesson

> **A security control that fails open is not a weak control. It is a liability,
> because it manufactures evidence that the check was performed.**

This is why the gate now treats "the scanner could not run" as a failure rather
than a quiet zero, why the verdict is computed exactly once, and why
`FAIL_ON_SCANNER_ERROR` defaults to `true` and has to be switched off
deliberately. It is the kind of bug that does not announce itself: everything
is green, the reports render, the artifacts upload, and nothing was ever
checked.

### How this compares to the alternatives

Honest trade-offs, on properties you can verify rather than vendor pricing:

| | This scanner | Hand-rolled CI steps | Hosted scanning platform |
|---|---|---|---|
| **Checks** | CVEs, secrets, Dockerfile lint, SBOM in one pass | whatever you wire up | CVEs + SBOM; secrets vary |
| **Verdict** | one policy, fails closed, exit code `0`/`1`/`2` | per-step exit codes you must combine yourself | platform policy engine |
| **Behaviour when a scan breaks** | **fails closed and names the tool** | typically fails open — the usual bug | platform-dependent |
| **Where findings live** | HTML + JSON + Markdown next to the build | step logs | the vendor's dashboard |
| **Runs offline / air-gapped** | yes (`TRIVY_SKIP_UPDATE=true`) | yes | no |
| **Cost** | free; runs on existing CI | free | licensed |
| **You own the policy** | yes, in `.env` / flags | yes | within what the vendor exposes |

Use a hosted platform if you need fleet-wide dashboards, drift tracking and
someone to call. Use this if you want a build-time gate you can read end to
end, run offline, and reason about — including what it does when it breaks.

## Reproduce this

> All output on this page is from a real run on **2026-12-15** with Trivy
> **0.75.0** and a vulnerability DB built **2026-12-15 07:15 UTC**, against
> the images built from `examples/`. CVE counts move as advisories land and
> as `ubuntu:latest` is rebuilt, so re-run it rather than trusting the
> numbers.

Everything above can be regenerated from a clean clone. The scanner image
bundles the three tools, so nothing but Docker is required.

```bash
# 1. Build the scanner and both example images
docker build -t security-scanner -f docker/Dockerfile .
docker build -t demo-vulnerable:latest examples/vulnerable-app
docker build -t demo-secure:latest examples/secure-app

# 2. Scan the vulnerable example (expect exit 1)
docker run --rm --group-add "$(stat -c '%g' /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd)/examples:/scan-target:ro" \
  -v "$(pwd)/reports:/reports" \
  security-scanner image demo-vulnerable:latest \
    --dockerfile /scan-target/vulnerable-app/Dockerfile \
    --scan-path /scan-target/vulnerable-app \
    --output-dir /reports
echo "exit=$?"
```

`--group-add` is needed because the container runs as uid 10001 and the Docker
socket is root-owned; without it Trivy cannot inspect a local image. Scanning an
image from a registry needs no socket at all.

### What that run produced

```text
Step 1/4: Running Trivy CVE scan...
    CVE Summary
╭──────────┬───────╮
│ Severity │ Count │
├──────────┼───────┤
│ CRITICAL │     0 │
│ HIGH     │     3 │
│ MEDIUM   │   167 │
│ LOW      │     7 │
╰──────────┴───────╯

Step 2/4: Running Hadolint Dockerfile lint...
  Hadolint: ✓ PASSED - Errors: 0, Warnings: 4

Step 3/4: Running Gitleaks secret scan on /scan-target/vulnerable-app...
  Gitleaks: ✗ FAILED - Secrets: 5

Step 4/4: Generating SBOM...
  ✓ CYCLONEDX SBOM: /reports/sbom_demo-vulnerable_latest_cyclonedx.json
  ✓ SPDX SBOM: /reports/sbom_demo-vulnerable_latest_spdx.json

❌ Security policy: FAILED
  • 5 hardcoded secrets detected
```

Exit code `1`. Hadolint reports "PASSED" with 4 warnings because only
error-level findings gate the build by default; the warnings are still in the
reports.

### The secrets it found

Values are never written to a report — every finding is masked to a fixed width
that reveals neither the plaintext nor its length.

| Rule | Severity | Location | Reported value |
|------|----------|----------|----------------|
| `aws-access-token` | CRITICAL | `app.py:15` | `************ [REDACTED]` |
| `aws-access-token` | CRITICAL | `Dockerfile:28` | `************ [REDACTED]` |
| `aws-access-token` | CRITICAL | `.env.example:9` | `************ [REDACTED]` |
| `generic-api-key` | HIGH | `app.py:19` | `************ [REDACTED]` |
| `generic-api-key` | HIGH | `.env.example:11` | `************ [REDACTED]` |

It did **not** find the plain `DB_PASSWORD` or the example Slack webhook that
are also planted in that app — see [Limitations](#limitations).

### The Dockerfile issues it found

| Code | Level | Line | Issue |
|------|-------|------|-------|
| [DL3007](https://github.com/hadolint/hadolint/wiki/DL3007) | warning | 10 | Using `latest` is prone to errors; pin the version |
| [DL3008](https://github.com/hadolint/hadolint/wiki/DL3008) | warning | 14 | Pin versions in `apt-get install` |
| [DL3042](https://github.com/hadolint/hadolint/wiki/DL3042) | warning | 33 | Avoid the pip cache directory; use `--no-cache-dir` |
| [DL3025](https://github.com/hadolint/hadolint/wiki/DL3025) | warning | 40 | Use JSON notation for `CMD` and `ENTRYPOINT` |
| [DL3015](https://github.com/hadolint/hadolint/wiki/DL3015) | info | 14 | Specify `--no-install-recommends` |

### Proof that it fails closed

The gate is only worth anything if it fails when the scanner itself cannot run.
Point `TRIVY_PATH` at nothing and the same scan reports a failure that names the
tool, instead of a clean pass over zero findings:

```console
$ docker run --rm -e TRIVY_PATH=/nonexistent/trivy \
    -v "$(pwd)/examples:/scan-target:ro" \
    security-scanner image demo-vulnerable:latest \
      --scan-path /scan-target/secure-app --no-sbom --output-dir /reports

❌ Security policy: FAILED
  • scanner did not run (Trivy CVE scan: Required tool 'trivy' not found. Please
install it and ensure it is on your PATH.)

Note: zero findings from a scanner that failed to run is not evidence of a clean
image.

$ echo $?
1
```

Pinned by `tests/test_scanner.py::TestFailClosedPolicy` and
`tests/test_cli.py::TestCli::test_image_missing_tool_exits_one_not_zero`.

### Sample reports

The full output of the vulnerable-app run is committed, so you can read it
without running anything:

- [`docs/sample-reports/vulnerable-app-report.md`](docs/sample-reports/vulnerable-app-report.md)
  — the Markdown summary posted to pull requests
- [`docs/sample-reports/vulnerable-app-report.json`](docs/sample-reports/vulnerable-app-report.json)
  — the structured report CI reads, including the `policy` block

---

## Limitations

Known and deliberate. None of these are bugs; they are the edges of what the
tool can honestly claim.

**Gitleaks is rule-based, so it misses unstructured secrets.** It matches
recognisable credential shapes — cloud keys, prefixed provider tokens, private
key blocks. On the bundled vulnerable app it finds 5 of the planted secrets and
misses two: the plain `DB_PASSWORD = "supersecretpassword123!"` and the example
Slack webhook. A password in a variable looks like any other string. Keep using
a secrets manager; this is a net, not a guarantee.

**Hadolint only reads the Dockerfile as text.** It never builds or runs
anything, so it cannot know whether a `RUN` command actually does what it
appears to, and it does not detect secrets hardcoded in `ENV` instructions —
Gitleaks covers that. Its rules overlap with the CIS Docker Benchmark but do not
implement it.

**CVE counts are a moving target.** They change as advisories are published and
as base images are rebuilt, with no commit to this repository. The same
`examples/vulnerable-app` reported 22 CRITICAL in October 2026 and 0 on
2026-12-15. Treat any number on this page as a dated snapshot, and treat a
passing scan as "passing against today's database".

**Severity is the distribution's opinion, not the CVSS score.** A finding can
carry CVSS 8.1 and still be MEDIUM because the vendor assessed it that way in
their distribution. The policy gates on severity, so it inherits that judgement.

**Scanning a local image needs Docker socket access.** The container runs as uid
10001, so it must join the socket's group (`--group-add`) or Trivy cannot
inspect an image that exists only in your local daemon. Images pulled from a
registry need no socket at all.

**The scanners run sequentially**, so wall-clock time is roughly the sum of the
three plus SBOM generation. Trivy's database download dominates a cold run.

**This is a build-time gate, not runtime security.** It says nothing about what
a container does once it is running.

---

## See it in CI

The same checks run on every push to `main`, `develop` and `release/**`, and on
every pull request targeting `main` or `develop`
([`.github/workflows/security-scan.yml`](.github/workflows/security-scan.yml)):

| Job | What it proves |
|-----|----------------|
| `lint` | `black`, `isort`, `flake8` and `mypy` all pass, using the settings in `pyproject.toml` / `.flake8` |
| `test` | The suite passes on Python 3.10, 3.11 and 3.12, with coverage at or above 85% |
| `build-scanner-image` | `docker/Dockerfile` builds, all three tools run inside it, the container is non-root, and the Trivy cache directory is writable by that user |
| `security-scan` | Both example images are built and scanned end to end |
| `summary` | Fails the workflow if any job above did not succeed |

**The gate is asserted, not assumed.** The `security-scan` job records
`docker-scan`'s exit code and fails if it is not what that image is supposed to
produce. For `examples/vulnerable-app` the expected code is `1`: if a
deliberately vulnerable image ever exits `0`, the gate has stopped working and
CI goes red even though the scan "succeeded". It also asserts, from the JSON
report, that every scanner ran, that the vulnerable app yields secrets and
Dockerfile findings, and that the secure app yields neither.

Base-image CVE counts are deliberately **not** asserted — they change with
upstream advisories rather than with this repository, so gating on them would
turn CI red for reasons no commit here could fix.

---

## 📁 Repository Structure

```text
docker-security-scanner/
│
├── 🎯 src/docker_security_scanner/   # Core scanning engine (importable package)
│   ├── scanner.py                    # Orchestrator, policy engine + CLI
│   ├── trivy_scanner.py              # CVE detection (Trivy wrapper)
│   ├── hadolint_scanner.py           # Dockerfile linting (Hadolint wrapper)
│   ├── gitleaks_scanner.py           # Secret detection (Gitleaks wrapper)
│   ├── sbom_generator.py             # CycloneDX / SPDX SBOM generation
│   ├── report_generator.py           # HTML, JSON and Markdown reports
│   ├── utils.py                      # Config, logging, severity, redaction
│   └── templates/
│       └── security_report.html.j2   # HTML dashboard (autoescaped)
│
├── ✅ tests/                         # 269 tests, 96% coverage (85% enforced)
│   ├── conftest.py                   # Fixtures and realistic tool output
│   ├── test_scanner.py               # Policy engine, incl. fail-closed tests
│   ├── test_cli.py                   # Pipeline wiring and exit codes
│   ├── test_trivy.py                 # CVE parsing
│   ├── test_dockerfile_validation.py # Hadolint parsing
│   ├── test_gitleaks.py              # Secret detection and redaction
│   ├── test_sbom.py                  # SBOM parsing
│   ├── test_reports.py               # Report escaping and verdict agreement
│   └── test_utils.py                 # Image refs, config, masking
│
├── 📚 examples/                      # Demo targets for the scanner
│   ├── vulnerable-app/               # Intentionally insecure
│   │   ├── Dockerfile                # ⚠️  Security issues (intentional)
│   │   ├── app.py                    # ⚠️  Hardcoded credentials & flaws
│   │   └── requirements.txt
│   └── secure-app/                   # Hardened version
│       ├── Dockerfile                # ✅ Digest-pinned, non-root, multi-stage
│       ├── app.py                    # ✅ Stdlib only, config from env
│       └── requirements.txt          # ✅ Intentionally empty
│
├── 🐳 docker/                        # Self-contained scanner image
│   └── Dockerfile                    # Bundles pinned Trivy/Hadolint/Gitleaks
│
├── 🚀 .github/
│   ├── workflows/
│   │   ├── security-scan.yml         # Lint, test, image build, scan
│   │   └── badge-update.yml          # Reports the latest scan conclusion
│   └── dependabot.yml                # Keeps the pinned action SHAs current
│
├── 📖 docs/
│   ├── getting-started.md            # Step-by-step walkthrough
│   ├── configuration.md             # All settings and environment variables
│   ├── output-formats.md             # Report schemas, JSON structure
│   └── troubleshooting.md            # Common issues and fixes
│
├── ⚙️  pyproject.toml                # black, isort, mypy, pytest, coverage
├── ⚙️  .flake8                       # flake8 (cannot read pyproject.toml)
├── ⚙️  .dockerignore                 # Keeps the build context small
├── 📦 requirements.txt               # 5 runtime dependencies
├── 📦 requirements-dev.txt           # Test and lint tooling
├── 📋 ARCHITECTURE.md                # System design, component interactions
├── 🔐 SECURITY.md                    # Security policy, disclosure
├── 🤝 CONTRIBUTING.md                # Development guide, PR process
└── 📄 README.md                      # This file
```

---

## 🏛️ Compliance & Standards

### Regulatory Alignment

| Standard | What It Requires | How Scanner Helps |
|----------|-----------------|------------------|
| **EO 14028** (U.S. Gov) | Software Bill of Materials | ✅ Generates CycloneDX & SPDX SBOM |
| **NIST SP 800-190** | Vulnerability scanning | ✅ Trivy + Hadolint integrated |
| **CIS Docker Benchmark** | Configuration security | ⚠️ Partial — Hadolint's rules overlap but are not a full implementation |
| **OWASP Top 10 for Docker**| CVE detection + secrets | ✅ Trivy + Gitleaks coverage |
| **SOC 2 Type II** | Evidence of controls | ✅ Automated reports with timestamps |
| **ISO 27001** | Info security management | ✅ Audit trail via GitHub Actions |

> **What this column means.** Each row describes evidence this scanner can
> *contribute* to an assessment, not a certification it confers. Running the
> tool does not make you compliant with any of these standards; it produces
> artifacts an assessor will ask for.

### Enterprise Audit Readiness

Auditors typically ask:
- Q: "How do you prevent vulnerable images from reaching production?"
- A: **[Show CI/CD workflow blocking CRITICAL CVEs]** ✅
- Q: "Can you prove which packages are in your images?"
- A: **[Show generated SBOM artifacts]** ✅
- Q: "How do you detect hardcoded secrets?"
- A: **[Show Gitleaks scan integration]** ✅

All answers backed by automated, auditable evidence.

---

## 🤝 Contributing

We welcome contributions from everyone — security engineers, DevOps practitioners, open source enthusiasts.

### Quick Contribution Path

```bash
# 1. Fork & clone, then create feature branch
git checkout -b feat/new-integration

# 2. Make changes + run tests locally
pytest tests/ --cov --cov-fail-under=85

# 3. Format & lint
black src/ tests/
flake8 src/ tests/

# 4. Commit and push PR
git commit -m "feat: Add new scanner integration"
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for full guidelines, code quality standards, and ideas for contribution.

---

## 📊 Project Metrics

### Quality Metrics

| Metric | Status | Enforced by |
|--------|--------|-------------|
| **Test coverage** | 96.61% (278 tests), minimum 85% | `fail_under` in `pyproject.toml`, and `--cov-fail-under=85` in CI |
| **Formatting** | clean | `black --check` |
| **Import order** | clean | `isort --check-only` |
| **Lint** | clean | `flake8` |
| **Type check** | clean | `mypy src/` |

Every row is a CI step that fails the build, and all five read their settings
from `pyproject.toml` / `.flake8`, so a local run and a CI run cannot disagree.

### Performance

Wall-clock time is dominated by Trivy's vulnerability-database download on a
cold cache and by image size, not by this scanner. For reference, on a warm
cache:

```text
alpine:3.19  (1 layer,  10 CVEs)    ~25 s  including DB check
ubuntu-based (5 layers, 6186 CVEs)  ~70 s  including both SBOMs
```

Set `TRIVY_CACHE_DIR` to a persistent, writable path and cache it between CI
runs — that is the single biggest win. `TRIVY_SKIP_UPDATE=true` skips the
database refresh entirely for air-gapped runs.

---

## 🚀 Get Started Now

### Option 1: Integrate Into Your Pipeline
See [GitHub Actions Integration](#-github-actions-integration--automated-security-gates) above.

### Option 2: Learn From Examples
```bash
git clone https://github.com/Vaibhav27072004/Automated-Docker-Image-Security-Scanner.git
cd Automated-Docker-Image-Security-Scanner/examples
# See what bad looks like
docker build -t vuln-app:latest vulnerable-app/
docker-scan image vuln-app:latest
```

---

## 📚 Learn More

| Want to... | Go to... |
|-----------|----------|
| **Use the scanner** | [Getting Started](docs/getting-started.md) |
| **Configure policies** | [Configuration Guide](docs/configuration.md) |
| **Understand architecture** | [ARCHITECTURE.md](ARCHITECTURE.md) |
| **Contribute code** | [CONTRIBUTING.md](CONTRIBUTING.md) |
| **Report security issue** | [SECURITY.md](SECURITY.md) |

---

## 🌟 Acknowledgments

This project is a thin orchestration layer over other people's work:
- **[Trivy](https://github.com/aquasecurity/trivy)** — vulnerability scanner and
  SBOM generator, by Aqua Security (Apache-2.0)
- **[Hadolint](https://github.com/hadolint/hadolint)** — Dockerfile linter,
  which embeds ShellCheck for `RUN` bodies (GPL-3.0)
- **[Gitleaks](https://github.com/gitleaks/gitleaks)** — secret scanner, by
  Zachary Rice (MIT)
- **[CycloneDX](https://cyclonedx.org/)** and
  **[SPDX](https://spdx.dev/)** — the two SBOM formats emitted here

All detection logic belongs to those tools. This project contributes the
orchestration, the policy decision and the reporting.


<div align="center">

**Building better software security, one image at a time.**

Made for learning of DevSecOps by Vaibhav Kumar Sahu


</div>
