# SOP: Secret Detection with Gitleaks and Secret Management with Azure Key Vault

| Field | Value |
|---|---|
| SOP ID | SEC-DEVOPS-001 |
| Title | Secret detection (Gitleaks) and secret management (Azure Key Vault) for the inventory-api repository |
| Version | 1.0 |
| Effective date | 2026-12-10 |
| Owner | DevSecOps / Platform Engineering |
| Applies to | Developers, DevOps engineers and release managers working in Azure DevOps |
| Review cycle | Every 12 months, or when Gitleaks or Azure DevOps change materially |

> **WARNING:** This repository is **deliberately insecure**. All credentials in it are fake and were made up for this procedure. Do not deploy the application to a reachable network, and do not reuse its patterns in real code.

---

## 1. Purpose

This SOP sets out how to:

1. Find hard-coded secrets in a Git repository with **Gitleaks**, on a Linux server and in **Azure Pipelines**.
2. Stop a pipeline at its first stage when Gitleaks finds a secret.
3. Move secrets out of source code into **Azure Key Vault**, and inject them at deploy time.
4. Deal with secrets that are still in Git history after the code is fixed.

## 2. Scope

- **In scope:** The `inventory-api` repository, a Linux scanning server, an Azure DevOps project (Repos and Pipelines), and one Azure Key Vault.
- **Out of scope:** Code flaws that are not secrets, such as SQL injection or debug mode. Gitleaks does not detect these. They need SAST/DAST tooling (see Section 6.3).

## 3. Roles and responsibilities

| Role | Responsibility |
|---|---|
| Developer | Keeps secrets out of commits, runs a local scan before pushing, and fixes findings. |
| DevOps engineer | Looks after the Linux scanning server, the pipeline, the service connection and branch policies. |
| Key Vault administrator | Creates the vault, sets its access (RBAC) and stores and rotates secrets. |
| Security / release manager | Approves baselines and history rewrites, and confirms that leaked secrets were rotated. |

## 4. Definitions

| Term | Meaning |
|---|---|
| Secret | Any credential that grants access: a password, API key, token, private key or connection string. |
| Finding | One secret that Gitleaks detected, shown with its rule ID, file, line and commit. |
| `gitleaks dir` | Scans the files on disk as they are now. Ignores Git history. |
| `gitleaks git` | Scans every commit in Git history. Use this mode in CI. |
| Baseline | A saved Gitleaks report of accepted (already rotated) findings. Scans skip these findings, but they still catch new ones. |
| Rotation | Revoking a leaked credential at its provider and issuing a new one. **Removing the credential from code is not rotation.** |

## 5. Prerequisites

| Item | Requirement |
|---|---|
| Linux server | Ubuntu 20.04+ or RHEL 8+ with `git`, `curl`, `tar` and `sha256sum`. `jq` is optional but recommended. The server needs outbound HTTPS access to github.com. |
| Source repository | An empty repository on GitHub or Azure Repos (see the note in 7.1). |
| Azure DevOps | A project with Repos and Pipelines turned on, and a Microsoft-hosted parallel job (or a self-hosted Linux agent). |
| Azure subscription | Rights to create a resource group and a Key Vault, and to assign RBAC roles (Owner or User Access Administrator on the resource group). |
| Workstation tools | Git and Azure CLI (`az`) 2.50 or later. |
| Gitleaks version | **8.30.1** (pinned in `scripts/install-gitleaks.sh` and `azure-pipelines.yml`). |

## 6. Repository contents

### 6.1 File layout

```
inventory-api/
├── app/
│   ├── app.py               Flask API (contains non-secret vulnerabilities as well)
│   ├── config.py            Hard-coded secrets (vulnerable)
│   └── requirements.txt
├── deploy/id_rsa            Committed private key (vulnerable)
├── .env                     Committed environment file (vulnerable)
├── remediation/
│   ├── config.py            Secure config: environment variables or Azure Key Vault
│   └── requirements.txt
├── scripts/install-gitleaks.sh   Pinned, checksum-verified installer
├── .gitleaks.toml           Default rules plus 2 custom rules
├── .gitattributes           Forces LF line endings (needed for the shell script)
└── azure-pipelines.yml      3 stages: SecretScan → Build → Deploy (Key Vault)
```

### 6.2 Planted secrets and expected detections (verified with Gitleaks 8.30.1)

| # | File | Line | Secret | Gitleaks rule |
|---|---|---|---|---|
| 1 | `app/config.py` | 11 | Password inside a PostgreSQL URL | `database-url-password` (custom) |
| 2 | `app/config.py` | 14 | AWS access key ID | `aws-access-token` |
| 3 | `app/config.py` | 15 | AWS secret access key | `generic-api-key` |
| 4 | `app/config.py` | 18 | Stripe live key | `stripe-access-token` |
| 5 | `app/config.py` | 21 | GitHub personal access token | `github-pat` |
| 6 | `app/config.py` | 24 | Slack webhook URL | `slack-webhook-url` |
| 7 | `app/config.py` | 27 | JWT signing key | `generic-api-key` |
| 8 | `app/config.py` | 28 | Signed JWT (admin token) | `jwt` |
| 9 | `.env` | 3 | SendGrid API key | `sendgrid-api-token` |
| 10 | `.env` | 5 | Entra ID (Azure AD) client secret | `azure-ad-client-secret` |
| 11 | `.env` | 6 | Azure Storage account key | `generic-api-key` |
| 12 | `deploy/id_rsa` | 1 | RSA private key | `private-key` |

**Expected total: 12 findings, exit code 1.**

**Known detection gap:** `DB_PASSWORD = "Pr0d#Inv3ntory!2026"` (`app/config.py`, line 10) is **not** detected. Gitleaks matches patterns and entropy, so it can miss short passwords that look like plain words. Code review and custom rules are still needed alongside it.

### 6.3 Non-secret vulnerabilities (Gitleaks does not detect these)

| Location | Issue | Tool class that detects it |
|---|---|---|
| `app.py` → `/debug/config` | Returns every credential in the HTTP response | SAST / DAST |
| `app.py` → `/items/search` | SQL injection through an f-string | SAST (for example Bandit, Semgrep, CodeQL) |
| `app.py` → `app.run(...)` | `debug=True` on `0.0.0.0` opens the Werkzeug remote console | SAST |

---

## 7. Procedure

### 7.1 Publish the application to the source repository

**Performed by:** Developer, on a workstation.

1. Create an empty repository named `inventory-api` with no README and no `.gitignore`.
2. Push the code:

   ```bash
   cd inventory-api
   git init -b main
   git add .
   git commit -m "Initial commit: inventory-api"
   git remote add origin <REPOSITORY_URL>
   git push -u origin main
   ```

> **NOTE (GitHub):** GitHub push protection may reject the push with `GH013: Repository rule violations`, because it recognises the GitHub token, Stripe key and Slack webhook formats. If that happens, do one of the following:
> (a) open each URL in the error message and allow the secret ("used in tests"), or
> (b) use Azure Repos as the source repository. Azure Repos does not block pushes unless GitHub Advanced Security for Azure DevOps is turned on.
>
> A rejected push shows that provider-side protection is working. Gitleaks gives the same protection on platforms that do not have it.

### 7.2 Clone the repository on the Linux server

**Performed by:** DevOps engineer, on the Linux server.

```bash
sudo apt-get update && sudo apt-get install -y git curl jq     # RHEL: sudo dnf install -y git curl jq
git clone <REPOSITORY_URL>
cd inventory-api
git log --oneline
```

For a private repository, sign in with a personal access token (PAT) when Git prompts for a password.

### 7.3 Install Gitleaks

**Performed by:** DevOps engineer, on the Linux server.

```bash
sudo bash scripts/install-gitleaks.sh
gitleaks version
```

**Expected result:** The script prints `Verifying checksum ...`, then `gitleaks_8.30.1_linux_x64.tar.gz: OK`, then `Installed: 8.30.1 -> /usr/local/bin/gitleaks`.

To install without root: `INSTALL_DIR="$HOME/.local/bin" bash scripts/install-gitleaks.sh`. Check that `$HOME/.local/bin` is on `PATH`.

### 7.4 Scan the repository

**Performed by:** DevOps engineer, on the Linux server, from the repository root.

`.gitleaks.toml` in the repository root is picked up automatically. Pass `--config` to make this explicit.

1. **Scan the files on disk:**

   ```bash
   gitleaks dir . --config .gitleaks.toml --verbose
   echo "Exit code: $?"
   ```

2. **Scan the full Git history.** Use this mode for audits and CI:

   ```bash
   gitleaks git . --config .gitleaks.toml --verbose
   echo "Exit code: $?"
   ```

3. **Write a redacted report for distribution:**

   ```bash
   gitleaks git . --config .gitleaks.toml --redact \
     --report-format json --report-path gitleaks-report.json
   jq -r '.[] | [.RuleID, .File, .StartLine, .Commit[0:8]] | @tsv' gitleaks-report.json | column -t
   ```

**Expected result:** `WRN leaks found: 12` and `Exit code: 1`. Each finding shows `RuleID`, `File`, `Line`, `Commit`, `Author` and `Fingerprint`, and should match the table in 6.2.

| Exit code | Meaning |
|---|---|
| 0 | No leaks found |
| 1 | Leaks found (set by `--exit-code`, default 1) |
| other non-zero | Run error (bad flag, bad config, path not found) |

> **Handling rules:** Use `--redact` for any report or log that is shared or stored. Do not commit `gitleaks-report.json`; `.gitignore` already excludes it.

### 7.5 Push the repository to Azure Repos

**Performed by:** DevOps engineer. Skip this step if Azure Repos was the source repository in 7.1.

1. In Azure DevOps, go to **Repos → (repository menu) → New repository**. Name it `inventory-api` and leave **Add a README** cleared.
2. From the workstation clone:

   ```bash
   git remote add azure https://dev.azure.com/<ORG>/<PROJECT>/_git/inventory-api
   git push -u azure --all
   ```

   As an alternative, use **Repos → Import repository** with the GitHub URL.

### 7.6 Create the pipeline and confirm the gate fails

**Performed by:** DevOps engineer, in the Azure DevOps portal.

1. Go to **Pipelines → New pipeline → Azure Repos Git → inventory-api → Existing Azure Pipelines YAML file**.
2. Select branch `main` and path `/azure-pipelines.yml`, then select **Run**.

**Expected result:**

| Stage | Result |
|---|---|
| Stage 1 – Secret scan (gitleaks) | **Failed**. The error annotation reads `gitleaks found 12 secret(s). Pipeline stopped.` |
| Stage 2 – Build | Skipped |
| Stage 3 – Deploy with Key Vault secrets | Skipped |

The **gitleaks-report** artifact (redacted JSON) is published even though the run failed. Open it from the run summary under **Related → Published**.

Pipeline design notes:
- `fetchDepth: 0` is required. By default the pipeline makes a shallow clone, which would hide secrets in older commits.
- `--redact` keeps secret values out of the pipeline logs, which anyone with build-read access can see.
- If `gitleaks-baseline.json` exists, the scan uses it automatically (see 7.9, option B).

### 7.7 Create the Azure Key Vault and store the rotated secrets

**Performed by:** Key Vault administrator, using Azure CLI.

```bash
az login
RG=rg-inventory-demo
LOC=eastus
KV=kv-inventory-$RANDOM            # must be globally unique, 3-24 characters

az group create -n $RG -l $LOC
az keyvault create -n $KV -g $RG -l $LOC --enable-rbac-authorization true
KV_ID=$(az keyvault show -n $KV --query id -o tsv)

# Let the administrator write secrets
az role assignment create --role "Key Vault Secrets Officer" \
  --assignee "$(az ad signed-in-user show --query id -o tsv)" --scope "$KV_ID"
```

Store **new (rotated)** values. Never re-use the leaked values. In this procedure, random placeholders stand in for the values issued by each provider:

```bash
for NAME in db-password aws-access-key-id aws-secret-access-key stripe-api-key \
            github-token slack-webhook-url jwt-signing-key; do
  az keyvault secret set --vault-name $KV --name $NAME --value "$(openssl rand -base64 32)" -o none
done
az keyvault secret list --vault-name $KV --query "[].name" -o tsv
```

RBAC role assignments can take up to 5 minutes to take effect. If `secret set` returns `Forbidden`, wait and try again.

### 7.8 Connect Azure DevOps to the Key Vault

**Performed by:** DevOps engineer and Key Vault administrator.

1. Go to **Project settings → Service connections → New service connection → Azure Resource Manager → Workload identity federation (automatic)**. Set the scope to resource group `rg-inventory-demo` and name the connection `sc-inventory-api`.
2. Open the new service connection and select **Manage identity** (or **Manage App registration**). Copy the **Application (client) ID**.
3. Give the identity read access to the vault's secrets:

   ```bash
   az role assignment create --role "Key Vault Secrets User" \
     --assignee <APPLICATION_CLIENT_ID> --scope "$KV_ID"
   ```

4. In `azure-pipelines.yml`, set the variables:

   ```yaml
   azureServiceConnection: 'sc-inventory-api'
   keyVaultName: '<value of $KV>'
   ```

### 7.9 Remediate the code

**Performed by:** Developer, on a workstation, after all leaked credentials have been rotated (Section 9).

1. Replace the insecure configuration and remove the secret files:

   ```bash
   cp remediation/config.py        app/config.py
   cp remediation/requirements.txt app/requirements.txt
   git rm .env deploy/id_rsa
   printf '.env\n*.pem\nid_rsa*\n' >> .gitignore
   ```

2. Confirm that no secrets remain in the current files:

   ```bash
   gitleaks dir . --config .gitleaks.toml
   echo "Exit code: $?"            # expected: 0
   ```

3. Confirm that the history still contains the secrets:

   ```bash
   gitleaks git . --config .gitleaks.toml
   echo "Exit code: $?"            # expected: 1 - the secrets are still in earlier commits
   ```

   A fix in the latest commit does not remove a secret from history. Anyone who clones the repository can still recover it. Resolve the history with **one** of the options below.

#### Option A: Purge the history (required for real incidents)

Requires approval from the security/release manager. Every collaborator must clone again afterwards.

```bash
pip install git-filter-repo
git commit -am "Move secrets to Azure Key Vault"
git filter-repo --force --invert-paths --path .env --path deploy/id_rsa
# For values inside files that are kept (app/config.py), list each one in a
# replacements file outside the repo, one per line:  <secret>==>***REMOVED***
git filter-repo --force --replace-text ../replacements.txt
git remote add azure https://dev.azure.com/<ORG>/<PROJECT>/_git/inventory-api
git push azure --force --all
```

In Azure Repos, **Force push** permission is needed (Project settings → Repositories → Security). Purging does **not** remove the need to rotate the secrets, because forks, clones and caches may already hold them.

#### Option B: Accept the rotated findings with a baseline

Use this option only after **every** secret in the report has been rotated.

```bash
git commit -am "Move secrets to Azure Key Vault"
gitleaks git . --config .gitleaks.toml --redact \
  --report-format json --report-path gitleaks-baseline.json
git add gitleaks-baseline.json
git commit -m "Add gitleaks baseline for rotated historical findings"

gitleaks git . --config .gitleaks.toml --baseline-path gitleaks-baseline.json
echo "Exit code: $?"              # expected: 0
```

The baseline hides only the findings it lists. Any **new** secret committed later still fails the scan (verified).

4. Push the changes:

   ```bash
   git add -A && git commit -m "Configure Key Vault in pipeline"    # if anything is still uncommitted
   git push azure main
   ```

### 7.10 Confirm the pipeline passes

**Expected result:**

| Stage | Result |
|---|---|
| Stage 1 – Secret scan | Passed: `No secrets detected.` |
| Stage 2 – Build | Passed |
| Stage 3 – Deploy with Key Vault secrets | Passed: `Health: {"secrets_loaded":true,"status":"ok"}` |

On the first run, Azure DevOps may ask for permission to use `sc-inventory-api`. Select **View → Permit**.

Secret values from Key Vault show as `***` in the logs. The pipeline passes them to the application only through the explicit `env:` mapping.

### 7.11 Enforce the gate on the main branch

**Performed by:** DevOps engineer.

1. Go to **Repos → Branches → main → (menu) → Branch policies**.
2. Under **Build validation → +**, select the `inventory-api` pipeline. Set **Policy requirement** to **Required** and **Trigger** to **Automatic**.
3. Turn on **Require a minimum number of reviewers**.

**Result:** No pull request can merge into `main` unless the Gitleaks stage passes.

### 7.12 Install the pre-commit hook on developer workstations (recommended)

This stops secrets before they reach the remote repository:

```bash
cat > .git/hooks/pre-commit <<'EOF'
#!/usr/bin/env bash
exec gitleaks git --pre-commit --staged --redact --no-banner --verbose
EOF
chmod +x .git/hooks/pre-commit
```

A commit that stages a secret is rejected locally. `git commit --no-verify` skips the hook, but the pipeline gate in 7.6 still applies.

---

## 8. Acceptance criteria

| # | Check | Pass condition |
|---|---|---|
| 1 | Linux scan of the vulnerable baseline | 12 findings, exit code 1 |
| 2 | Pipeline run on the vulnerable baseline | Stage 1 fails, stages 2–3 skipped, report artifact published |
| 3 | `gitleaks dir` after remediation | Exit code 0 |
| 4 | `gitleaks git` after Option A or Option B | Exit code 0 |
| 5 | Pipeline run after remediation | All 3 stages pass, `secrets_loaded: true` |
| 6 | New secret pushed after remediation | Stage 1 fails again |
| 7 | Branch policy | A PR into `main` cannot complete while Stage 1 fails |

## 9. Response to a real secret leak

Follow these steps in order. Do not wait for the code fix before taking the first two.

1. **Revoke or rotate** the credential at its provider: AWS IAM, Stripe dashboard, GitHub settings, Slack app, Entra ID app registration or the storage account key.
2. **Review** the provider's access logs for use of the credential between the commit time and its revocation.
3. **Store** the new value in Key Vault (7.7).
4. **Remediate** the code (7.9) and **purge** the history (Option A).
5. **Record** the incident: the finding fingerprint, commit, rotation time and who approved it.

## 10. Troubleshooting

| Symptom | Cause | Resolution |
|---|---|---|
| `No hosted parallelism has been purchased or granted` | A new Azure DevOps organization has no Microsoft-hosted parallel job | Request the free grant at https://aka.ms/azpipelines-parallelism-request, or register the Linux server as a self-hosted agent and set `pool: name: <pool>` |
| Pipeline finds fewer secrets than the Linux scan | Shallow clone | Make sure `fetchDepth: 0` is set on the `checkout` step |
| `bash\r: No such file or directory` | CRLF line endings committed from Windows | Keep `.gitattributes`, then run `git add --renormalize . && git commit` |
| `Unknown report format` | Version older than 8.19 or a mistyped flag | Install 8.30.1 with `scripts/install-gitleaks.sh` |
| `AzureKeyVault@2`: `does not have secrets get/list permission` | Service connection identity has no data-plane role | Assign **Key Vault Secrets User** on the vault (7.8). Wait up to 5 minutes |
| `$(db-password)` arrives as a literal string | The secret name in Key Vault does not match `SecretsFilter` | Check the names with `az keyvault secret list` |
| GitHub push fails with `GH013` | GitHub push protection | See the note in 7.1 |
| Baseline no longer suppresses findings | The baseline was made with a different config or before a history rewrite | Generate the baseline again after any history or config change |

## 11. References

- Gitleaks: https://github.com/gitleaks/gitleaks
- Azure Key Vault RBAC: https://learn.microsoft.com/azure/key-vault/general/rbac-guide
- AzureKeyVault@2 task: https://learn.microsoft.com/azure/devops/pipelines/tasks/reference/azure-key-vault-v2
- Branch policies: https://learn.microsoft.com/azure/devops/repos/git/branch-policies
- git-filter-repo: https://github.com/newren/git-filter-repo

## 12. Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-12-10 | First release |
