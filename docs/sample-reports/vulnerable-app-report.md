## 🔒 Docker Security Scan — ❌ FAILED

**Image:** `demo-vulnerable:latest`  
**Scanned:** 2026-12-15T10:37:00.210929+00:00

### 📊 Summary

| Check | Status | Findings |
|-------|--------|----------|
| CVE Scan (Trivy) | ❌ | CRITICAL: 0, HIGH: 3, MEDIUM: 167, LOW: 7 |
| Dockerfile Lint (Hadolint) | ✅ | 5 issues (0 error-level) |
| Secret Detection (Gitleaks) | ❌ | 5 secrets found |

### ❌ Policy Violations

- 5 hardcoded secrets detected

### 🔑 Secrets Detected

| Rule | File | Line | Severity |
|------|------|------|----------|
| aws-access-token | `/scan-target/vulnerable-app/.env.example` | 9 | CRITICAL |
| aws-access-token | `/scan-target/vulnerable-app/Dockerfile` | 28 | CRITICAL |
| aws-access-token | `/scan-target/vulnerable-app/app.py` | 15 | CRITICAL |
| generic-api-key | `/scan-target/vulnerable-app/.env.example` | 11 | HIGH |
| generic-api-key | `/scan-target/vulnerable-app/app.py` | 19 | HIGH |
