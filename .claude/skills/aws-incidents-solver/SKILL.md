---
name: aws-incidents-solver
description: Solve open GitHub issues and add catalog entries in the aws-customer-security-incidents repository. Use when the user asks to address, solve, triage, or work on an issue number or backlog, or asks to add an AWS security incident, vendor case study, threat actor, key-leak study, SSRF writeup, disclosure, or industry report to the catalog. Triggers on phrases like "address issue #X", "solve issue", "work on the backlog", or "add this incident".
---

# AWS Customer Security Incidents Solver

Research publicly disclosed AWS customer security incidents, threat actors, and cloud security research, and add verified entries to the `ramimac/aws-customer-security-incidents` catalog.

## Catalog Files & Scope

### Target File Matrix

| File | What Belongs Here | Format | Ordering |
|------|-------------------|--------|----------|
| **README.md** (generated from `data/incidents/*.yaml`) | Named customer AWS security incidents | YAML in `data/incidents/<yyyy-mm>-<slug>.yaml` → regenerated 6-col table | Chronological (oldest first, auto-sorted by `scripts/build.py`) |
| **CASESTUDIES.md** (generated from `data/casestudies/*.yaml`) | Anonymized vendor-reported IR case studies | YAML in `data/casestudies/<yyyy-mm>-<slug>.yaml` → regenerated 6-col table | Chronological (oldest first, auto-sorted by `scripts/build.py`) |
| **ACTORS.md** | Threat actors/malware targeting AWS | Table: `Name \| Vectors \| Reports` | Alphabetical by actor name |
| **KEYLEAKS.md** | Research identifying bulk AWS credential leaks | Table: `Date \| Leak \| Reference` | Chronological (oldest first) |
| **SSRF.md** | SSRF exploits targeting AWS / IMDS | **Bulleted list** (not a table): `* Month YYYY - [Title](url) (summary)` | Chronological among dated entries, above the closing footer |
| **DISCLOSURE.md** | Responsible/coordinated disclosures, bug bounties, individual compromises, attack chains with no breach | Table: `Date \| Vulnerability \| Reference` | Chronological (oldest first) |
| **REPORTS.md** | Industry "state of the cloud" report takeaways | Table: `Report \| Takeaways` (`Org: [Title](url)`) | Chronological by report date |
| **USAGES.md** | Talks, podcasts, blogs, and papers citing this repo | Categorized bullet lists (`Talks`, `Podcasts`, `Blogs`, `Research & Whitepapers`) | Reverse-chronological within section |

An issue often spans multiple files—for example, a new incident in `README.md` AND a new (or updated) threat actor in `ACTORS.md`.

### Scope & Exclusions

- **Excluded from `README.md`**: Plain exposed data stores (e.g., publicly accessible S3 buckets, open managed/hosted databases) without a broader compromise or exploitation chain. These are explicitly out of scope per `README.md`.
- **Excluded from `DISCLOSURE.md`**: Routine reports of individual accounts cryptomined via leaked credentials.
- **Unknown root cause**: Known root cause is preferred, but notable confirmed AWS compromises with an undisclosed root cause (`Unknown`) are still cataloged.
- **Multi-cloud incidents**: Include when AWS involvement is confirmed; note the multi-cloud scope in the entry where relevant.

---

## Workflow

### Step 1: Intake & Deduplication

**Issue-driven:**
```bash
# Single issue — always include --comments for follow-up sources and prior triage notes
gh issue view <NUMBER> --comments --repo ramimac/aws-customer-security-incidents

# Backlog triage — skip issues already labeled pending-details unless asked to re-check
gh issue list --repo ramimac/aws-customer-security-incidents --state open --limit 50
```

**Direct addition (no issue):** Use the user-provided incident name, actor, or URLs.

**Check for duplicates before researching deeply:**
- Search the relevant catalog file(s) (`README.md`, `CASESTUDIES.md`, `ACTORS.md`, `KEYLEAKS.md`, `SSRF.md`, `DISCLOSURE.md`, `REPORTS.md`) for the victim, actor (including aliases), CVE, or report title.
- If an entry already exists: decide whether the new source **updates** it (e.g., upgrades a Tier 3 news link to a Tier 1 victim postmortem, fills in a previously `Unknown` root cause, or appends new actor TTPs/reports) or is a **true duplicate** (inform the user; do not add a duplicate row).

### Step 2: Research & Source Selection

1. **Fetch the primary source(s)** from the issue body/comments and extract:
   - Incident/disclosure date
   - Root cause / initial access vector (include CVEs when known)
   - Escalation or persistence vectors
   - Quantified impact (records, data volume, financial loss, services abused)
   - Threat actor name and known aliases
   - Specific AWS services or artifacts involved

2. **Handle blocked or ephemeral URLs:**
   - **403 / paywalled news**: Search for the same story on other outlets and follow links to the original disclosure or research post.
   - **X / Twitter (`x.com`, `twitter.com`)**: Try `https://web.archive.org/web/<url>`, nitter mirrors, or search for the researcher's name + topic to find a blog post or writeup.
   - If no source can be accessed, treat as insufficient evidence (Step 3).

3. **Always search for a higher-tier source** when the issue links to Tier 3 news coverage (news articles usually cite or name the original disclosure or researcher):

| Tier | Source Type | Examples |
|------|-------------|----------|
| **Tier 1 (Best)** | Original victim disclosure, regulatory filing, court doc | Company security blog/bulletin, post-incident report, state AG breach letters (`dojmt.gov`, `oag.ca.gov`, `mass.gov`), FTC complaints, PDPC decisions |
| **Tier 2** | Primary security research & government advisories | Wiz, Unit 42, Sysdig, CrowdStrike, Mandiant / Google Cloud, Datadog Security Labs, SentinelOne, Permiso, Expel, Cado, Aqua, Lacework, Rapid7, Sygnia, TruffleSecurity, AWS Security Blog, CISA, academic/conference papers |
| **Tier 3 (Fallback)** | Tech/security journalism | The Register, The Record, BleepingComputer, TechCrunch, SecurityWeek, Krebs on Security, Wired, Ars Technica |

- Prefer earlier publication dates (often the original reporter) and greater technical depth (CVEs, specific AWS services, IOCs).
- Multiple links may be listed comma-separated when a secondary source adds meaningful detail (e.g., victim notice + technical analysis).

### Step 3: Verify AWS Involvement, Scope & Source Consistency

Do not add an entry until all three checks pass.

#### A. AWS Verification

Confirm AWS was actually involved—do not assume "cloud" means AWS.

- **Explicit evidence (sufficient):** Direct mention of AWS / Amazon Web Services, AWS account/console/CLI compromise, or AWS GovCloud.
- **Uniquely AWS services/artifacts (sufficient):**
  - Compute/Containers: `EC2`, `Lambda`, `ECS`, `EKS`, `Fargate`, `Lightsail`, `ECR`, `AMI`
  - Storage/DB: `S3` *(verify it is AWS S3, not an S3-compatible service like MinIO/R2)*, `EBS`, `EFS`, `Glacier`, `RDS`, `DynamoDB`, `Redshift`, `DocumentDB`, `Aurora`
  - Identity/Security/Management: `IAM` (`AKIA*`/`ASIA*` keys, `arn:aws:` ARNs, IAM Identity Center), `Cognito`, `STS`, `CloudTrail`, `CloudWatch`, `CloudFormation`, `GuardDuty`, `SSM` (Systems Manager), `Parameter Store`
  - Network/Messaging/AI: `CloudFront`, `Route 53`, `SES`, `SNS`, `Bedrock`, `SageMaker`, `~/.aws/`
- **Ambiguous / multi-cloud terms (require corroborating AWS context):** `VPC`, `KMS`, `SSO`, `Secrets Manager`, `API Gateway`, `IMDS` / `169.254.169.254` (GCP, Azure, and other clouds also use these). Confirm AWS explicitly before accepting.

#### B. Source Conflict & Claim Verification

Cross-reference incident date, root cause, impact numbers, and actor attribution across sources:

- **Threat actor claims vs. verified facts:** Treat threat-actor data-volume and root-cause claims skeptically. Prefer official victim statements, regulatory filings, and technical analyses. When only actor claims exist, qualify clearly (e.g., `"17TB claimed"`, `"alleged..."`, `"~400K"`).
- **Minor discrepancies (proceed carefully):** Same-month date differences → use most authoritative source. Differing impact estimates → prefer official/verified figures and qualify actor claims.
- **Major conflicts (stop and flag):** Material disagreement on root cause, AWS involvement, or whether a breach occurred.

#### C. Gate Outcomes (When NOT to Add)

If **AWS involvement cannot be confirmed**, **sources materially conflict**, or **the source is inaccessible**:
1. Check existing issue comments first to avoid posting a duplicate note.
2. Add the `pending-details` label and post a concise comment stating what was checked and what is needed:
   ```bash
   gh issue edit <NUMBER> --repo ramimac/aws-customer-security-incidents --add-label "pending-details"
   gh issue comment <NUMBER> --repo ramimac/aws-customer-security-incidents --body "<concise explanation of missing AWS evidence, conflict, or inaccessible source>"
   ```
3. Stop without editing catalog files and report findings to the user.

If **out of scope** (e.g., plain public S3 bucket leak or open database with no broader compromise):
- Do not add to `README.md`. Report to the user and recommend closing as out of scope (or re-routing if it fits another file such as `DISCLOSURE.md` or `KEYLEAKS.md`).

### Step 4: Edit the Catalog File(s)

Follow existing conventions in the target file:

- **YAML-backed catalogs (`README.md` and `CASESTUDIES.md`):**
  - **Never edit the markdown tables in `README.md` or `CASESTUDIES.md` directly.**
  - Add or update `data/incidents/<yyyy-mm>-<slug>.yaml` (for `README.md`) or `data/casestudies/<yyyy-mm>-<slug>.yaml` (for `CASESTUDIES.md`), then run `.venv/bin/python scripts/build.py` (or `python3 scripts/build.py`) to regenerate the markdown tables.
  - Use `date` in `YYYY-MM` format (e.g., `"2026-10"`, or `"YYYY"` if month is unknown), matching filename `<yyyy-mm>-<slug>.yaml` and `id: <yyyy-mm>-<slug>`.

#### Enriched YAML Checklist

When adding or updating entries in `data/incidents/*.yaml` or `data/casestudies/*.yaml`:

1. **Canonical key order**: Keep top-level keys in exact canonical order (omitting unused optional keys):
   `id`, `name`, `date`, `disclosed`, `order`, `clouds`, `ai_assisted`, `summary`, `initial_access`, `credential_type`, `impact_categories`, `aws_services`, `cloudtrail_apis`, `mitre_attack`, `cves`, `actors`, `sources`.
2. **Source metadata & canonical URLs**:
   - Always include `sources[].tier` (`1` = victim disclosure / regulator, `2` = primary security research / advisory, `3` = tech/security journalism) and `sources[].publisher`.
   - Use canonical live URLs only—**never** redirect, tracking, or AI grounding URLs. Store verified archive links in `sources[].archive_url` (or use an archive URL only when the original is dead, paywalled, or ephemeral).
3. **MITRE ATT&CK v16 sub-technique discipline**:
   - Use exact sub-techniques when evidenced rather than generic parent techniques:
     `T1078.004` (Cloud Accounts), `T1552.001/.004/.005/.007` (Credentials in Files / Private Keys / Cloud Instance Metadata API / Container API), `T1496.001/.004` (Compute Hijacking / Cloud Service Hijacking), `T1555.006` (Cloud Secrets Management Stores), `T1136.003` (Cloud Account), `T1098.001/.003/.004` (Additional Cloud Credentials / Cloud Roles / SSH Authorized Keys), `T1562.007/.008` (Disable or Modify Cloud Firewall / Cloud Logs), `T1578.001/.002/.003` (Create Snapshot / Create Cloud Instance / Delete Cloud Instance), `T1195.002` (Compromise Software Supply Chain).
   - **Zero parent+child duplicates**: Never list both a parent technique and its sub-technique in the same entry (e.g., use `T1078.004`, never `T1078` + `T1078.004`).
4. **CloudTrail APIs & TrailDiscover validation**:
   - Format `cloudtrail_apis` as `<service>:<Action>` (e.g., `sts:GetCallerIdentity`, `iam:CreateAccessKey`, `s3:GetObject`).
   - All `cloudtrail_apis` values are validated offline against `data/schema/traildiscover_events.json`. If a confirmed CloudTrail API is missing from the local index, refresh it via `.venv/bin/python scripts/sync_traildiscover.py` (or `python3 scripts/sync_traildiscover.py`).
5. **Wayback Machine archiving (`sources[].archive_url`)**:
   - Optionally populate `sources[].archive_url` on new YAML files locally via `.venv/bin/python scripts/sync_archives.py --save --files data/incidents/<id>.yaml`.
   - Any new or updated YAML pushed to `main` also triggers `.github/workflows/archive-sources.yml` automatically to capture and PR verified Wayback Machine snapshots.

- **Date format (other markdown tables)**:
  - `KEYLEAKS.md`, `DISCLOSURE.md`: `YYYY, Month` with full month name (e.g., `2026, October`). Use the publication/disclosure date (or incident date when explicitly stated).
  - `SSRF.md`: `* Month YYYY - [Title](url) (concise technical summary)` (or `* YYYY - ...` if month is unknown).
- **Ordering**: Always insert in the proper chronological or alphabetical position—never blindly append to the end of a table.
- **URLs**: Use verified, canonical live URLs (never redirect or grounding URLs). Use `web.archive.org` or `archive.ph` only when the original is dead, paywalled, or ephemeral (e.g., defaced site, social post)—and verify any archive URL before linking it.
- **Style & tone**: Keep cells concise, factual, and neutral (blameless postmortem tone). Match the density of recent rows.
- **Markdown table safety** (manual markdown catalogs):
  - Escape literal pipe characters inside cells as `\|` (e.g., `[Sentinel Labs - Dissecting AlienFox \| ...](url)`).
  - Match the exact column count of the table header.
  - Use `N/A` when a column does not apply (e.g., no escalation vector) and `Unknown` when undisclosed.
- **Updating existing entries**:
  - In `ACTORS.md`, merge new aliases (`ActorA / ActorB`), expand `Vectors`, and append new links to `Reports` rather than creating a duplicate row.
  - In `README.md` / `CASESTUDIES.md`, edit the corresponding YAML file under `data/incidents/` or `data/casestudies/` to upgrade news links to victim disclosures, fill in `Unknown` fields, or enrich metadata, then run `scripts/build.py`.

### Step 5: Verify & Commit

1. Run automated checks and review `git diff`:
   ```bash
   .venv/bin/python scripts/build.py --check --stats && .venv/bin/python scripts/validate.py && .venv/bin/python -m unittest discover -s tests -v
   ```
   *(Use `python3` in CI or environments without `.venv`.)*
   Verify correct placement, valid schema/table syntax, accurate dates, CVEs, service names, CloudTrail APIs, ATT&CK sub-techniques, and verified URLs. Include both the YAML file (`data/incidents/<id>.yaml` or `data/casestudies/<id>.yaml`) and the regenerated catalog (`README.md` or `CASESTUDIES.md`) in the commit.

2. **One commit per issue**: Always create a separate commit for each issue—even when working through a batch. GitHub reliably auto-closes issues only with single-issue `Fixes #<NUMBER>` commits, and separate commits remain cleanly revertible.

```bash
# Issue-driven commit
git add <files>
git commit -m "Fixes #<NUMBER>: <short description>"

# Direct addition (no GitHub issue)
git add <files>
git commit -m "Add <short description>"
```

Do not push to remote unless the user asks.

---

## Examples

### Confirmed Multi-File Resolution

**Issue #288**: `"LexisNexis"` linking to a BleepingComputer article (Tier 3).
- **Research**: Primary URL returned 403. Searched for alternatives; no official victim blog post or Tier 2 research report existed yet. Selected *The Register* (most technical depth among Tier 3 sources).
- **Verification**: Confirmed AWS (`"AWS infrastructure"`, Redshift, VPC databases, AWS Secrets Manager). Minor impact discrepancy (actor claimed 2GB / ~400K profiles vs. company calling it "limited servers with legacy data") → noted factual size and qualified user count with `~`.
- **Edits**: Added `data/incidents/2026-02-lexisnexis.yaml` and regenerated `README.md` via `scripts/build.py`; checked `ACTORS.md` for `FulcrumSec` (not present) and inserted alphabetically.
- **Commit**: Single commit touching `data/incidents/2026-02-lexisnexis.yaml`, `README.md`, and `ACTORS.md`: `Fixes #288: LexisNexis breach and FulcrumSec threat actor`.

### Insufficient AWS Evidence

**Issue #XXX**: `"Acme Corp Breach"` linking to a TechCrunch article mentioning only `"cloud infrastructure"`.
- **Research**: Checked company notice (`"third-party cloud services"`) and secondary coverage—no explicit AWS mention or AWS-specific services found.
- **Action**: Confirmed no prior `pending-details` comment existed, labeled `pending-details`, commented explaining that sources only reference generic cloud infrastructure and asking for AWS-confirming sources, and stopped without modifying catalog files.
