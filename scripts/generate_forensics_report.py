#!/usr/bin/env python3
""" 
Generate Forensics Report from Evidence Folder (Novice-Friendly)
================================================================

Use AFTER you run `ec2_forensics_analysis.py`.

Input:
- An evidence folder like: evidence-20251208-180301

This script:
- Summarizes suspicious search results.
- Summarizes recent files.
- Summarizes bash history findings.
- Summarizes ClamAV scan (if present).
- Generates:
    - Markdown report: forensics_report_<case_id>.md
    - Simple HTML:     forensics_report_<case_id>.html

Usage:
    python3 generate_forensics_report.py \
        --evidence-folder evidence-20251208-180301 \
        --case-id CASE-001 \
        --instance-id i-0123456789abcdef
"""

import argparse
import glob
import os
from datetime import datetime


def read_file_safe(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except FileNotFoundError:
        return ""
    except Exception as e:
        return f"[Error reading {path}: {e}]"


def summarize_search_results(search_dir: str, max_lines: int = 10) -> str:
    lines = []
    pattern_files = sorted(glob.glob(os.path.join(search_dir, "*.txt")))
    if not pattern_files:
        return "_No search result files found._"

    for pf in pattern_files:
        term = os.path.basename(pf).replace(".txt", "").replace("_", " ")
        content = read_file_safe(pf).strip().splitlines()
        count = len(content)
        lines.append(f"### Pattern: `{term}` (hits: {count})")
        if count == 0:
            lines.append("_No hits._\n")
            continue

        lines.append("First few hits:")
        for line in content[:max_lines]:
            lines.append(f"- `{line}`")
        lines.append("")
    return "\n".join(lines)


def summarize_recent_files(evidence_folder: str, max_lines: int = 20) -> str:
    path = os.path.join(evidence_folder, "recent_files.txt")
    content = read_file_safe(path).strip().splitlines()
    if not content:
        return "_No recent_files.txt found or it is empty._"

    lines = []
    lines.append(f"Total recent files listed: **{len(content)}**")
    lines.append("")
    lines.append("First few entries:")
    for line in content[:max_lines]:
        lines.append(f"- `{line}`")
    return "\n".join(lines)


def summarize_bash_history(evidence_folder: str, max_files: int = 5, max_lines: int = 10) -> str:
    paths_file = os.path.join(evidence_folder, "bash_history_paths.txt")
    paths = read_file_safe(paths_file).strip().splitlines()
    if not paths:
        return "_No bash history paths found._"

    lines = []
    lines.append(f"Total bash history files found: **{len(paths)}**")
    lines.append("")

    history_dir = os.path.join(evidence_folder, "bash_history_files")
    for i, p in enumerate(paths):
        if i >= max_files:
            lines.append(f"... (showing only first {max_files} files)")
            break

        safe_name = p.replace("/", "_")
        file_path = os.path.join(history_dir, safe_name)
        content = read_file_safe(file_path).strip().splitlines()
        lines.append(f"#### History file: `{p}` (lines: {len(content)})")
        if not content:
            lines.append("_Empty or unreadable._\n")
            continue

        lines.append("First few commands:")
        for line in content[:max_lines]:
            lines.append(f"- `{line}`")
        lines.append("")

    return "\n".join(lines)


def summarize_clamav(evidence_folder: str) -> str:
    path = os.path.join(evidence_folder, "clamav_scan.txt")
    content = read_file_safe(path)
    if not content:
        return "_No ClamAV scan file present (clamav_scan.txt)._"

    lines = []
    infected = []
    for line in content.splitlines():
        if "FOUND" in line:
            infected.append(line)

    if not infected:
        lines.append("ClamAV scan completed. **No infected files found** (no 'FOUND' lines).")
    else:
        lines.append(f"ClamAV reported **{len(infected)}** infected entries.")
        lines.append("")
        lines.append("First few infected lines:")
        for line in infected[:10]:
            lines.append(f"- `{line}`")
    return "\n".join(lines)


def generate_markdown(
    evidence_folder: str,
    case_id: str,
    instance_id: str,
    region: str,
) -> str:
    ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    search_dir = os.path.join(evidence_folder, "search_results")

    md = []
    md.append(f"# EC2 Forensics Report – Case {case_id}")
    md.append("")
    md.append(f"- **Generated at:** {ts}")
    md.append(f"- **Evidence folder:** `{evidence_folder}`")
    md.append(f"- **Compromised instance ID:** `{instance_id}`")
    if region:
        md.append(f"- **Region:** `{region}`")
    md.append("")

    md.append("## 1. Summary (fill manually)")
    md.append("")
    md.append("> _Short summary of incident, impact, and main findings._")
    md.append("> - Example: Attacker gained SSH access using stolen key, installed xmrig miner,")
    md.append(">   and left a persistent cron job. No clear evidence of data exfiltration._")
    md.append("")

    md.append("## 2. Recent Files (last N days)")
    md.append("")
    md.append(summarize_recent_files(evidence_folder))
    md.append("")

    md.append("## 3. Suspicious Search Results")
    md.append("")
    md.append(summarize_search_results(search_dir))
    md.append("")

    md.append("## 4. Bash History")
    md.append("")
    md.append(summarize_bash_history(evidence_folder))
    md.append("")

    md.append("## 5. Antivirus (ClamAV) Summary")
    md.append("")
    md.append(summarize_clamav(evidence_folder))
    md.append("")

    md.append("## 6. Notes & Next Steps (fill manually)")
    md.append("")
    md.append("- [ ] Rotate any credentials found on the instance")
    md.append("- [ ] Patch root cause (vulnerable service, weak SSH, etc.)")
    md.append("- [ ] Rebuild from clean AMI")
    md.append("- [ ] Improve monitoring & logging")
    md.append("")

    return "\n".join(md)


def write_html_from_markdown(md_text: str, html_path: str):
    """Very simple HTML wrapper around markdown text."""
    html = """<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>EC2 Forensics Report</title>
</head>
<body>
<pre>
""" + md_text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") + """
</pre>
</body>
</html>
"""
    with open(html_path, "w", encoding="utf-8", errors="ignore") as f:
        f.write(html)


def main():
    parser = argparse.ArgumentParser(
        description="Generate Markdown/HTML forensics report from an evidence folder."
    )
    parser.add_argument(
        "--evidence-folder",
        required=True,
        help="Path to evidence folder (e.g. evidence-20251208-180301)",
    )
    parser.add_argument(
        "--case-id",
        required=True,
        help="Case ID for report (e.g. CASE-001)",
    )
    parser.add_argument(
        "--instance-id",
        required=True,
        help="Compromised EC2 instance ID (e.g. i-0123456789abcdef)",
    )
    parser.add_argument(
        "--region",
        default="",
        help="AWS region of the instance (optional, e.g. ap-south-1)",
    )

    args = parser.parse_args()

    if not os.path.isdir(args.evidence_folder):
        print(f"[!] Evidence folder not found: {args.evidence_folder}")
        return

    md_text = generate_markdown(
        evidence_folder=args.evidence_folder,
        case_id=args.case_id,
        instance_id=args.instance_id,
        region=args.region,
    )

    md_name = f"forensics_report_{args.case_id}.md"
    html_name = f"forensics_report_{args.case_id}.html"

    with open(md_name, "w", encoding="utf-8", errors="ignore") as f:
        f.write(md_text)

    write_html_from_markdown(md_text, html_name)

    print(f"[+] Markdown report written to: {md_name}")
    print(f"[+] HTML report written to: {html_name}")
    print("[+] You can open the HTML file in a browser or send the MD file to your CISO / team.")


if __name__ == "__main__":
    main()
