# AWS EC2 Forensics Kit (Internal Incident-Response)

This repository contains a **novice-friendly toolkit** for handling a
**compromised Amazon EC2 instance**:

- Isolate the compromised instance
- Take snapshots (and optional AMI)
- Spin up a **forensic analysis instance** and attach the evidence disks
- Run basic filesystem forensics
- Generate a Markdown/HTML **forensics report** for management / CISO

> ⚠️ This is for internal use only. Always follow your organization’s
> official IR policy and inform the security team / CISO before using.

---

## Repo Structure

```text
scripts/
  ec2_forensics_wizard.py        # one-entry script (run from laptop)
  ec2_forensics_analysis.py      # run inside analysis instance
  generate_forensics_report.py   # turn evidence into report

docs/
  PLAYBOOK.md                    # step-by-step incident process
  examples/
    sample_evidence_tree.txt
    sample_report_CASE-001.md

requirements.txt
.gitignore
README.md
```

---

## Prerequisites

- Python 3.8+ on your **laptop/admin machine**
- AWS CLI configured with **sufficient IR permissions**
  - `aws configure`
- IAM permissions (typical):
  - `ec2:DescribeInstances`, `ec2:ModifyInstanceAttribute`
  - `ec2:CreateSnapshot`, `ec2:DescribeSnapshots`
  - `ec2:CreateImage`
  - `ec2:RunInstances`, `ec2:CreateSecurityGroup`,
    `ec2:AttachVolume`, `ec2:CreateVolume`
  - `cloudtrail:LookupEvents` (for optional CloudTrail tooling)

Install Python deps once:

```bash
pip install -r requirements.txt
```

---

## Quick Start (TL;DR flow)

### 1️⃣ Run wizard from your laptop

```bash
python3 scripts/ec2_forensics_wizard.py
```

The wizard will ask for:

- AWS region (e.g. `ap-south-1`)
- Compromised instance ID (`i-xxxxxxxxxxxxxxx`)
- Clean AMI ID for analysis instance
- Key pair name (for SSH)

It will:

1. **Isolate** the compromised instance (quarantine security group)
2. **Snapshot** all attached EBS volumes
3. Optionally create a **NoReboot AMI**
4. Create a **forensic analysis EC2 instance**
5. Create volumes from snapshots and attach them to the analysis instance

At the end, it prints:

- Analysis instance ID
- **Public IP**
- Example SSH command

---

### 2️⃣ On the analysis instance (forensics)

1. SSH to the analysis instance:

```bash
ssh -i /path/to/<key>.pem ubuntu@<analysis-public-ip>
```

2. Copy the analysis script from your laptop:

```bash
scp -i /path/to/<key>.pem scripts/ec2_forensics_analysis.py ubuntu@<analysis-public-ip>:
```

3. Run the analysis:

```bash
ssh -i /path/to/<key>.pem ubuntu@<analysis-public-ip>

chmod +x ec2_forensics_analysis.py
sudo python3 ec2_forensics_analysis.py
```

This will:

- Find the attached **evidence disk**
- Mount it **read-only** at `/mnt/compromised`
- Copy logs, `/etc`, home directories, root’s home
- Search for suspicious strings (reverse shells, miners, curl/wget, etc.)
- Log recently modified files
- Collect bash histories
- Optionally run ClamAV (if installed)

All results go into:

```text
./evidence-YYYYMMDD-HHMMSS/
```

---

### 3️⃣ Generate a report

On the analysis instance **or** after copying the `evidence-*` folder
to your laptop:

```bash
python3 scripts/generate_forensics_report.py \
  --evidence-folder evidence-2025XXXX-XXXXXX \
  --case-id CASE-001 \
  --instance-id i-0123456789abcdef \
  --region ap-south-1
```

This creates:

- `forensics_report_CASE-001.md`
- `forensics_report_CASE-001.html`

Edit the Markdown report:

- Fill in **summary**, **root cause**, **impact**, **recommendations**
- Share with CISO / management

---

## Scripts Overview

### `ec2_forensics_wizard.py` (run from laptop)

- Interactive “wizard”.
- Orchestrates:
  - Instance isolation
  - Volume snapshots
  - Optional AMI creation
  - Analysis instance creation
  - Snapshot→Volume→Attach

Usage:

```bash
python3 scripts/ec2_forensics_wizard.py
```

You’ll be prompted for values.

---

### `ec2_forensics_analysis.py` (run in analysis instance)

- Non-interactive analysis helper.
- Assumes you already:
  - Attached the compromised instance’s volume(s)

What it does:

- Detects non-root disk (`/dev/sdf`/`/dev/xvdf` etc.)
- Mounts read-only at `/mnt/compromised`
- Collects:
  - `/var/log`, `/etc`, `/home`, `/root`
  - suspicious search hits (reverse shell, miners, etc.)
  - recently modified files
  - bash history
  - optional ClamAV scan

---

### `generate_forensics_report.py`

- Reads the `evidence-…` folder.
- Summarizes:
  - Recent files
  - Suspicious search results
  - Bash history
  - ClamAV results (if present)
- Produces:
  - Markdown + simple HTML report

---

## Typical Incident Workflow (High Level)

1. **Detection**
   - Alert from GuardDuty / IDS / SOC.
2. **Prepare**
   - Confirm instance ID, region, owner.
3. **Contain**
   - Use `ec2_forensics_wizard.py` → isolate + snapshot.
4. **Preserve**
   - Snapshots, optional AMI.
5. **Forensics**
   - Analysis instance, attach volumes, run `ec2_forensics_analysis.py`.
6. **Analysis**
   - Review evidence & findings.
7. **Report**
   - Run `generate_forensics_report.py`, fill manually, send to CISO.
8. **Eradicate & Recover**
   - Patch root cause, rotate creds, rebuild from clean images.
9. **Lessons Learned**
   - Update playbooks, improve monitoring, train teams.

---

## Safety Notes

- Do **not terminate** the compromised instance until:
  - Snapshots/AMIs are done
  - Investigation is complete
- Do **not reboot** the compromised instance, if possible
  - Reboot can destroy volatile evidence (RAM, temp files, connections)
- Limit who can access:
  - Snapshots, AMIs, evidence folders, reports
- Always coordinate with:
  - Security / IR team
  - CISO / management
  - Legal / compliance if data exposure is suspected
