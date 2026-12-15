# Usage patterns

Longer-form recipes. The two most common ones — scanning locally before you
commit, and gating a CI pipeline — are in the
[README](../README.md#usage-patterns).

All of these assume `docker-scan` is on your PATH; see
[Installation](../README.md#installation-and-configuration).

---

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
