# CLAUDE.md — AI Assistant Guide

This file documents the repository structure, conventions, and workflows for AI assistants working in this codebase.

## Project Overview

This is the official Apress companion source code for:

> **"Google Cloud Platform (GCP) Professional Cloud Security Engineer Certification Companion"**
> by Dario Cabianca (Apress, 2024)
> ISBN: 979-8-8688-0235-5

The repository contains standalone GCP CLI examples and configuration templates organized by certification exam topic areas. It is a **reference/educational repository** — there is no application to build or run, no test suite, and no CI/CD pipeline for the repository itself.

Target audience: Engineers preparing for the Google Cloud Professional Cloud Security Engineer certification exam.

## Repository Structure

```
.
├── README.md                        # Project overview and download instructions
├── Contributing.md                  # Fork-and-PR contribution guidelines
├── LICENSE.txt                      # Freeware license (Apress)
├── 979-8-8688-0235-5.jpg           # Book cover image
├── ch02/                            # Chapter 2: IAM & Identity Management
│   ├── templates/                   # JSON/YAML config templates
│   └── *.sh                         # gcloud command examples
├── ch03/                            # Chapter 3: Network Security & Access Control
│   ├── templates/                   # JSON/YAML config templates
│   └── *.sh                         # gcloud command examples
├── ch04/                            # Chapter 4: Encryption & Data Protection
│   ├── bigquery/                    # BigQuery-specific scripts + sample CSV
│   ├── templates/                   # JSON/YAML config templates
│   └── *.sh                         # gcloud/openssl/curl command examples
└── ch05/                            # Chapter 5: Container Security, CI/CD & Monitoring
    ├── binauthz/                    # Binary Authorization (Dockerfile, policy.yaml, scripts)
    ├── ods-cicd/                    # CI/CD pipeline (Dockerfile, cloudbuild.yaml)
    ├── security-health-analytics/   # Security Health Analytics scripts
    └── *.sh                         # gcloud command examples
```

## Chapter Summaries

| Chapter | Topic | Key GCP Services |
|---------|-------|-----------------|
| ch02 | IAM, Identity Management, Authentication | IAM, Service Accounts, Org Policies, Workload Identity Federation |
| ch03 | Network Security & Access Control | VPC, Firewall Rules, Access Context Manager, Private CA, Cloud Armor, Shared VPC, DNS |
| ch04 | Encryption & Data Protection | Cloud KMS, DLP, CSEK, BigQuery, Secret Manager |
| ch05 | Container Security, CI/CD & Monitoring | Binary Authorization, Artifact Registry, Cloud Build, GKE, Logging, SCC |

## File Conventions

### Shell Script Naming

Script filenames directly mirror the `gcloud` CLI command hierarchy using hyphens as separators:

```
gcloud iam service-accounts create   →  iam-service-accounts-create.sh
gcloud kms keyrings create           →  kms-keyrings-create.sh
gcloud container clusters create     →  container-clusters-create.sh
gcloud compute firewall-rules create →  compute-firewall-rules-create.sh
```

For non-gcloud commands (openssl, curl, bq), the same pattern applies:
```
openssl enc      →  openssl-enc.sh
curl (DLP API)   →  curl-content-inspect.sh
bq load          →  bq-load-csv.sh
```

### Placeholder Variables

All scripts use **ALL_CAPS placeholder variables** that must be replaced with real values before execution. Comments at the top of each script explain what to substitute:

```bash
# Replace for example:
# USER_DEFINED_SERVICE_ACCOUNT_NAME = your-sa-1
# DESCRIPTION = "Your service account 1"

gcloud iam service-accounts create \
   USER_DEFINED_SERVICE_ACCOUNT_NAME \
   --display-name=DESCRIPTION
```

Common placeholder patterns:
- `PROJECT_ID` — GCP project ID
- `ZONE` / `REGION` — GCP location
- `CLUSTER_NAME` — GKE cluster name
- `KEY_RING_NAME` / `KEY_NAME` — KMS resource names
- `SERVICE_ACCOUNT_NAME` / `USER_DEFINED_SERVICE_ACCOUNT_NAME` — SA identifiers
- `ORGANIZATION_ID` — GCP org ID

### Templates Directory

Each chapter's `templates/` subdirectory contains JSON and YAML configuration files referenced by the shell scripts (e.g., IAM deny policy JSON, access level YAML, OAuth token YAML).

### Subdirectories in ch05

- `binauthz/` — Complete Binary Authorization example with `Dockerfile`, `policy.yaml`, and supporting scripts
- `ods-cicd/` — CI/CD pipeline example with `Dockerfile` and `cloudbuild.yaml`
- `security-health-analytics/` — Security Health Analytics custom module scripts

## Development Workflows

### Using a Script

1. Open the script and read the comment header to understand which placeholders exist
2. Replace ALL_CAPS placeholders with your actual GCP resource names/IDs
3. Ensure you have the appropriate GCP permissions for the command
4. Run the script or paste the command into your terminal

### Adding a New Script

1. Name the file following the `gcloud-command-subcommand-action.sh` convention
2. Place it in the appropriate chapter directory
3. Include a comment header listing all placeholders and example values
4. Use ALL_CAPS for every value that must be customized by the user
5. Use `\` for line continuation in multi-line commands for readability

### Adding a Template

Place JSON/YAML configuration files in the `templates/` subdirectory of the relevant chapter. Reference the template from the corresponding shell script.

## Key Conventions for AI Assistants

### Do

- **Preserve ALL_CAPS placeholder variables** — never replace them with example values inline; keep them as placeholders and document them in the comment header
- **Follow the filename convention** — new scripts must mirror the gcloud/tool command structure
- **Place files in the correct chapter** — match scripts to their topical chapter (IAM→ch02, networking→ch03, encryption→ch04, containers/CI-CD/monitoring→ch05)
- **Keep scripts minimal and focused** — each script should demonstrate one command or closely related sequence
- **Use `\` for multi-line command continuation**
- **Write comment headers** listing placeholder variable names with brief examples

### Do Not

- Do not add build scripts, Makefiles, or package manifests — this repo has no build system
- Do not add test files — this is a reference repository, not a tested codebase
- Do not hardcode real GCP project IDs, credentials, or sensitive values
- Do not create directories outside the ch02–ch05 structure without strong justification
- Do not modify the LICENSE.txt or alter copyright notices

## Git Workflow

This repository uses the Apress fork-and-PR model described in `Contributing.md`:

```bash
# Fork the repo on GitHub, then:
git checkout -b my_code_contribution
# Make changes
git commit -m "Clear description of the correction"
git push origin my_code_contribution
# Open a pull request
```

For AI-assisted development on feature branches:
```bash
git push -u origin <branch-name>
```

Branch names for AI sessions follow the pattern: `claude/<description>-<session-id>`

## Contribution Guidelines

See `Contributing.md` for full details. Key points:

- Copyright belongs to the author (Dario Cabianca / Apress)
- Contributions are welcome for **minor corrections and updates** under fair use
- Commit messages must be clear and descriptive; unclear messages will not be accepted
- Submit changes via pull request from a named feature branch

## License

See `LICENSE.txt`. This is a freeware license — source code may be used freely but may not be resold or used in commercial training/educational materials without written permission from the copyright holder.
