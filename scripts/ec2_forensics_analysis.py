#!/usr/bin/env python3
""" 
EC2 Forensics Analysis Script (Novice Edition)

Run this INSIDE your analysis EC2 instance AFTER you:
- attached volume(s) from the compromised instance (e.g. /dev/sdf)

What it does:
1. Finds the non-root attached disk (e.g. /dev/xvdf or /dev/sdf).
2. Mounts the filesystem read-only at /mnt/compromised.
3. Collects logs and basic artifacts.
4. Searches for suspicious strings (reverse shells, miners, etc.).
5. Lists recently modified files.
6. Dumps bash history.
7. Optionally runs ClamAV scan (if ClamAV is installed).

Output:
- All results in: ./evidence-YYYYMMDD-HHMMSS
"""

import os
import subprocess
import datetime
import sys
import shutil

MOUNT_POINT = "/mnt/compromised"

# Directories to copy from compromised system
COPY_PATHS = [
    "/mnt/compromised/var/log",
    "/mnt/compromised/etc",
    "/mnt/compromised/home",
    "/mnt/compromised/root",
]

# Strings to search that often indicate attacker activity
SEARCH_PATTERNS = [
    "base64",
    "bash -i",
    "nc ",
    "netcat",
    "curl ",
    "wget ",
    "chmod +x",
    "rm -rf",
    "miner",
    "xmrig",
    "bitcoin",
    "cron",
    "ssh-rsa",
    "eval(",
    "system(",
    "exec(",
]


def run(cmd: str) -> str:
    """Run a shell command and return its output (stdout+stderr)."""
    print(f"[+] Running: {cmd}")
    return subprocess.getoutput(cmd)


def find_evidence_device() -> str:
    """ 
    Find non-root block device (assumes root is /dev/xvda or /dev/sda).
    Returns the device path, e.g. /dev/xvdf
    """
    print("[+] Looking for attached evidence disk...")
    output = run("lsblk -pn -o NAME,TYPE | grep disk")
    lines = [l.strip() for l in output.splitlines() if l.strip()]

    candidates = []
    for line in lines:
        parts = line.split()
        if len(parts) >= 2:
            name, dev_type = parts[0], parts[1]
            if dev_type == "disk" and not (name.endswith("a") or name.endswith("da")):
                candidates.append(name)

    if not candidates:
        print("[!] No non-root disk found. Did you attach the compromised volume?")
        sys.exit(1)

    device = candidates[0]
    print(f"[+] Using evidence device: {device}")
    return device


def find_partition(device: str) -> str:
    """ 
    Some disks have partitions (e.g. /dev/xvdf1). Try to detect.
    """
    output = run(f"lsblk -pn {device} -o NAME,TYPE")
    lines = [l.strip() for l in output.splitlines() if l.strip()]
    for line in lines:
        name, dev_type = line.split()
        if dev_type == "part":
            print(f"[+] Found partition: {name}")
            return name
    print("[+] No separate partition found, using raw device.")
    return device


def mount_readonly(device: str):
    """Mount the device read-only at MOUNT_POINT."""
    print(f"[+] Mounting {device} read-only at {MOUNT_POINT}...")
    os.makedirs(MOUNT_POINT, exist_ok=True)
    cmd = f"sudo mount -o ro,noload {device} {MOUNT_POINT}"
    out = run(cmd)
    if "mount:" in out.lower() and "error" in out.lower():
        print("[!] Failed to mount. Output:")
        print(out)
        sys.exit(1)
    print("[+] Mounted successfully.")


def copy_paths(output_folder: str):
    """Copy important directories (logs, etc, home) from compromised filesystem."""
    print("[+] Copying important directories (logs, etc, home)...")
    for src in COPY_PATHS:
        if os.path.exists(src):
            dest = os.path.join(output_folder, os.path.basename(src))
            print(f"    [-] Copying {src} -> {dest}")
            try:
                if os.path.isdir(src):
                    shutil.copytree(src, dest, dirs_exist_ok=True)
                else:
                    shutil.copy2(src, dest)
            except Exception as e:
                print(f"    [!] Failed to copy {src}: {e}")
        else:
            print(f"    [i] Skipping missing path: {src}")


def search_suspicious_strings(output_folder: str):
    """Search for suspicious strings in the compromised filesystem."""
    search_dir = os.path.join(output_folder, "search_results")
    os.makedirs(search_dir, exist_ok=True)

    print("[+] Searching for suspicious strings... (limited to first 200 hits each)")
    for term in SEARCH_PATTERNS:
        print(f"    [-] Searching for: {term}")
        cmd = f"sudo grep -R \"{term}\" {MOUNT_POINT} 2>/dev/null | head -200"
        result = run(cmd)
        outfile = os.path.join(search_dir, f"{term.replace(' ', '_')}.txt")
        with open(outfile, "w", encoding="utf-8", errors="ignore") as f:
            f.write(result)


def list_recent_files(output_folder: str, days: int = 7):
    """List files modified in the last N days."""
    print(f"[+] Listing files modified in the last {days} days...")
    cmd = f"sudo find {MOUNT_POINT} -type f -mtime -{days} 2>/dev/null | head -500"
    result = run(cmd)
    outfile = os.path.join(output_folder, "recent_files.txt")
    with open(outfile, "w", encoding="utf-8", errors="ignore") as f:
        f.write(result)


def collect_bash_history(output_folder: str):
    """Collect bash history files."""
    print("[+] Collecting bash history files...")
    cmd = f"sudo find {MOUNT_POINT} -name '.bash_history' -type f 2>/dev/null"
    files = run(cmd)
    outfile = os.path.join(output_folder, "bash_history_paths.txt")
    with open(outfile, "w", encoding="utf-8", errors="ignore") as f:
        f.write(files)

    # Also dump contents
    histories_folder = os.path.join(output_folder, "bash_history_files")
    os.makedirs(histories_folder, exist_ok=True)
    for path in files.splitlines():
        path = path.strip()
        if not path:
            continue
        safe_name = path.replace("/", "_")
        print(f"    [-] Saving history: {path}")
        content = run(f"sudo cat '{path}' 2>/dev/null")
        with open(os.path.join(histories_folder, safe_name), "w", encoding="utf-8", errors="ignore") as f:
            f.write(content)


def optional_clamav_scan(output_folder: str):
    """ 
    If ClamAV is installed (clamscan command exists), run a quick scan.
    This is optional.
    """
    print("[+] Checking for ClamAV (clamscan)...")
    which = run("which clamscan")
    if "clamscan" not in which:
        print("[i] ClamAV not found. If you want AV scanning, install it, e.g.:")
        print("    sudo apt update && sudo apt install -y clamav")
        return

    print("[+] Running ClamAV scan on /mnt/compromised (this may take time)...")
    outfile = os.path.join(output_folder, "clamav_scan.txt")
    cmd = f"sudo clamscan -r {MOUNT_POINT} 2>/dev/null"
    result = run(cmd)
    with open(outfile, "w", encoding="utf-8", errors="ignore") as f:
        f.write(result)
    print("[+] ClamAV scan completed.")


def main():
    # Create evidence folder
    timestamp = datetime.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    output_folder = f"./evidence-{timestamp}"
    os.makedirs(output_folder, exist_ok=True)
    print(f"[+] Evidence folder: {output_folder}")

    # 1. Find evidence device and partition
    device = find_evidence_device()
    partition = find_partition(device)

    # 2. Mount read-only
    mount_readonly(partition)

    # 3. Copy important directories
    copy_paths(output_folder)

    # 4. Search suspicious patterns
    search_suspicious_strings(output_folder)

    # 5. List recent files
    list_recent_files(output_folder, days=7)

    # 6. Collect bash history
    collect_bash_history(output_folder)

    # 7. Optional: ClamAV scan
    optional_clamav_scan(output_folder)

    print("\n[+] DONE!")
    print(f"[+] All artifacts are saved under: {output_folder}")
    print("[+] You can now compress and download this folder, e.g.:")
    print(f"    zip -r {output_folder}.zip {output_folder}")


if __name__ == "__main__":
    main()
