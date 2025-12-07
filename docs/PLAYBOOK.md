# AWS EC2 Compromise – Mini Playbook

This is a short checklist for handling a suspected compromised EC2 instance
using this repository.

## 0. Before you start

- Inform: Security team / CISO
- Identify:
  - EC2 instance ID
  - AWS account & region
  - Business owner / application

## 1. Containment & Preservation

1. From your laptop:
   ```bash
   python3 scripts/ec2_forensics_wizard.py
   ```
2. Follow prompts:
   - Isolate instance
   - Snapshot volumes
   - Optional: create AMI
   - Create analysis instance & attach evidence volumes

## 2. Forensic Analysis

1. SSH to analysis instance:
   ```bash
   ssh -i <key>.pem ubuntu@<analysis-ip>
   ```
2. Run:
   ```bash
   sudo python3 ec2_forensics_analysis.py
   ```
3. Evidence folder created: `evidence-YYYYMMDD-HHMMSS`

## 3. Reporting

1. Generate report:
   ```bash
   python3 scripts/generate_forensics_report.py \
     --evidence-folder evidence-YYYYMMDD-HHMMSS \
     --case-id CASE-XXX \
     --instance-id i-XXXXXXXXXXXXXXX \
     --region <region>
   ```
2. Edit the Markdown report:
   - Fill summary, root cause, impact, recommendations
3. Share report with:
   - CISO, security team, relevant stakeholders

## 4. Eradication & Recovery

- Rotate any credentials found on the instance
- Patch root cause (vulnerable app / weak SSH / misconfig)
- Rebuild from clean AMIs
- Decommission compromised instance only after approval

## 5. Lessons Learned

- Update monitoring rules
- Improve hardening (SGs, IAM, patching)
- Update this playbook if steps change
