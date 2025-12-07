#!/usr/bin/env python3
\"\"\" 
EC2 Compromise Forensics Wizard (Novice-Friendly)
=================================================

Run this on your LOCAL machine (laptop / admin server).

What it does, step by step:
1. Ask you for basic info (region, compromised instance ID, analysis AMI ID, keypair).
2. Isolate the compromised instance using a quarantine security group.
3. Create snapshots of all EBS volumes attached to the compromised instance.
4. Optionally create a forensics AMI (NoReboot).
5. Create a new "analysis" EC2 instance from a clean AMI.
6. Create volumes from the snapshots and attach them to the analysis instance.
7. Print everything you need for the next step:
   - Analysis instance ID and public IP
   - SSH command to connect
   - Reminder to run the analysis script there.

Prereqs:
- Python 3
- pip install boto3 botocore
- AWS credentials configured (aws configure)
\"\"\"

import datetime
import sys
import time
from typing import List, Optional

import boto3
from botocore.exceptions import ClientError


# ---------- Helpers ---------- #

def prompt(msg: str, default: Optional[str] = None) -> str:
    if default:
        x = input(f\"{msg} [{default}]: \").strip()
        return x or default
    return input(f\"{msg}: \").strip()


def yes_no(msg: str, default: str = \"y\") -> bool:
    d = default.lower()
    while True:
        val = input(f\"{msg} [{'Y/n' if d=='y' else 'y/N'}]: \").strip().lower()
        if not val:
            val = d
        if val in (\"y\", \"yes\"):
            return True
        if val in (\"n\", \"no\"):
            return False
        print(\"Please answer y or n.\")


def now_utc():
    return datetime.datetime.utcnow().replace(tzinfo=datetime.timezone.utc)


def ec2_resource(region: str):
    return boto3.resource(\"ec2\", region_name=region)


def ec2_client(region: str):
    return boto3.client(\"ec2\", region_name=region)


# ---------- Step 1: Isolate instance ---------- #

def ensure_quarantine_sg(client, vpc_id: str, name: str = \"forensics-quarantine-sg\") -> str:
    \"\"\"Get or create a quarantine security group with no in/out.\"\"\"
    try:
        resp = client.describe_security_groups(
            Filters=[
                {\"Name\": \"group-name\", \"Values\": [name]},
                {\"Name\": \"vpc-id\", \"Values\": [vpc_id]},
            ]
        )
        sgs = resp.get(\"SecurityGroups\", [])
        if sgs:
            sg_id = sgs[0][\"GroupId\"]
            print(f\"[+] Found existing quarantine SG: {sg_id}\")
            return sg_id
    except ClientError as e:
        if e.response[\"Error\"][\"Code\"] != \"InvalidGroup.NotFound\":
            raise

    print(\"[+] Creating new quarantine security group...\")
    resp = client.create_security_group(
        GroupName=name,
        Description=\"Forensics quarantine (no in/out)\",
        VpcId=vpc_id,
    )
    sg_id = resp[\"GroupId\"]

    # Remove default outbound allow-all
    try:
        client.revoke_security_group_egress(
            GroupId=sg_id,
            IpPermissions=[
                {
                    \"IpProtocol\": \"-1\",
                    \"IpRanges\": [{\"CidrIp\": \"0.0.0.0/0\"}],
                }
            ],
        )
    except ClientError as e:
        print(f\"[!] Warning removing default egress: {e}\")

    print(f\"[+] Quarantine SG created: {sg_id}\")
    return sg_id


def isolate_instance(region: str, instance_id: str):
    ec2 = ec2_resource(region)
    client = ec2_client(region)

    inst = ec2.Instance(instance_id)
    try:
        inst.load()
    except ClientError as e:
        print(f\"[!] Error loading instance {instance_id}: {e}\")
        sys.exit(1)

    vpc_id = inst.vpc_id
    if not vpc_id:
        print(\"[!] Instance not in VPC, cannot safely apply SG.\")
        sys.exit(1)

    sg_id = ensure_quarantine_sg(client, vpc_id)
    try:
        print(f\"[+] Applying quarantine SG {sg_id} to {instance_id}...\")
        client.modify_instance_attribute(InstanceId=instance_id, Groups=[sg_id])
        print(\"[+] Instance isolated.\")
    except ClientError as e:
        print(f\"[!] Failed to modify security groups: {e}\")
        sys.exit(1)


# ---------- Step 2: Snapshots ---------- #

def snapshot_instance_volumes(region: str, instance_id: str) -> List[str]:
    ec2 = ec2_resource(region)
    inst = ec2.Instance(instance_id)
    try:
        inst.load()
    except ClientError as e:
        print(f\"[!] Error loading instance {instance_id}: {e}\")
        sys.exit(1)

    snaps = []
    ts = now_utc().strftime(\"%Y-%m-%dT%H-%M-%SZ\")
    print(f\"[+] Creating snapshots of {instance_id} volumes at {ts}...\")

    for dev in inst.block_device_mappings:
        ebs = dev.get(\"Ebs\", {})
        vol_id = ebs.get(\"VolumeId\")
        dev_name = dev.get(\"DeviceName\")
        if not vol_id:
            continue

        desc = f\"Forensics snapshot {instance_id} {vol_id} {dev_name} {ts}\"
        print(f\"    [-] Volume {vol_id} ({dev_name}) -> snapshot...\")
        try:
            snap = ec2.create_snapshot(VolumeId=vol_id, Description=desc)
            snaps.append(snap.snapshot_id)
            print(f\"        [+] Snapshot: {snap.snapshot_id}\")
        except ClientError as e:
            print(f\"        [!] Failed snapshot for {vol_id}: {e}\")

    if not snaps:
        print(\"[!] No snapshots created. No volumes?\")
    else:
        print(\"[+] Snapshot creation requested; they will complete in background.\")
    return snaps


# ---------- Step 3: AMI (optional) ---------- #

def create_forensics_ami(region: str, instance_id: str) -> Optional[str]:
    client = ec2_client(region)
    ts = now_utc().strftime(\"%Y-%m-%d-%H-%M-%S\")
    name = f\"forensics-ami-{instance_id}-{ts}\"

    print(f\"[+] Creating NoReboot AMI {name} ...\")
    try:
        resp = client.create_image(
            InstanceId=instance_id,
            Name=name,
            Description=\"Forensics AMI (NoReboot, compromised instance)\",
            NoReboot=True,
        )
        ami_id = resp[\"ImageId\"]
        print(f\"[+] AMI requested: {ami_id}\")
        return ami_id
    except ClientError as e:
        print(f\"[!] Failed to create AMI: {e}\")
        return None


# ---------- Step 4: Analysis instance & attach volumes ---------- #

def wait_instance_running(client, instance_id: str):
    print(f\"[+] Waiting for analysis instance {instance_id} to be running...\")
    waiter = client.get_waiter(\"instance_running\")
    waiter.wait(InstanceIds=[instance_id])
    print(\"[+] Instance is running.\")


def wait_volume_available(client, volume_id: str):
    print(f\"    [-] Waiting for volume {volume_id} to be available...\")
    waiter = client.get_waiter(\"volume_available\")
    waiter.wait(VolumeIds=[volume_id])
    print(f\"    [+] Volume {volume_id} is available.\")


def create_basic_sg_if_needed(client, region: str) -> str:
    \"\"\"Create a simple SG for analysis instance with SSH open (0.0.0.0/0).
    In production, restrict it to your IP!\"\"\"
    print(\"[+] Creating basic SG 'forensics-analysis-sg' (SSH open)...\")
    vpcs = client.describe_vpcs()[\"Vpcs\"]
    if not vpcs:
        print(\"[!] No VPCs found.\")
        sys.exit(1)
    vpc_id = vpcs[0][\"VpcId\"]
    resp = client.create_security_group(
        GroupName=\"forensics-analysis-sg\",
        Description=\"Forensics analysis instance SG\",
        VpcId=vpc_id,
    )
    sg_id = resp[\"GroupId\"]
    # ssh open (you should restrict in real deployments)
    client.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                \"IpProtocol\": \"tcp\",
                \"FromPort\": 22,
                \"ToPort\": 22,
                \"IpRanges\": [{\"CidrIp\": \"0.0.0.0/0\"}],
            }
        ],
    )
    print(f\"[+] SG created: {sg_id}\")
    return sg_id


def create_analysis_instance(
    region: str,
    snapshot_id_for_az: str,
    analysis_ami_id: str,
    key_name: str,
    instance_type: str = \"t3.small\",
    existing_sg_id: Optional[str] = None,
):
    client = ec2_client(region)

    # Use snapshot's AZ
    try:
        snap_info = client.describe_snapshots(SnapshotIds=[snapshot_id_for_az])[\"Snapshots\"][0]
        az = snap_info[\"AvailabilityZone\"]
        print(f\"[+] Snapshot {snapshot_id_for_az} in AZ: {az}\")
    except ClientError as e:
        print(f\"[!] Failed to describe snapshot: {e}\")
        sys.exit(1)

    if existing_sg_id:
        sg_id = existing_sg_id
    else:
        sg_id = create_basic_sg_if_needed(client, region)

    print(\"[+] Launching analysis EC2 instance...\")
    try:
        resp = client.run_instances(
            ImageId=analysis_ami_id,
            InstanceType=instance_type,
            KeyName=key_name,
            MinCount=1,
            MaxCount=1,
            Placement={\"AvailabilityZone\": az},
            SecurityGroupIds=[sg_id],
            TagSpecifications=[
                {
                    \"ResourceType\": \"instance\",
                    \"Tags\": [
                        {\"Key\": \"Name\", \"Value\": \"forensics-analysis-instance\"},
                        {\"Key\": \"Purpose\", \"Value\": \"ForensicsAnalysis\"},
                    ],
                }
            ],
        )
    except ClientError as e:
        print(f\"[!] Failed to launch analysis instance: {e}\")
        sys.exit(1)

    inst = resp[\"Instances\"][0]
    inst_id = inst[\"InstanceId\"]
    print(f\"[+] Analysis instance launched: {inst_id}\")
    wait_instance_running(client, inst_id)

    # Wait and then fetch public IP
    time.sleep(5)
    desc = client.describe_instances(InstanceIds=[inst_id])
    inst_desc = desc[\"Reservations\"][0][\"Instances\"][0]
    public_ip = inst_desc.get(\"PublicIpAddress\", \"N/A\")
    az = inst_desc[\"Placement\"][\"AvailabilityZone\"]

    print(f\"[+] Analysis instance public IP: {public_ip}\")
    return inst_id, public_ip, az


def create_and_attach_from_snapshots(
    region: str,
    snapshot_ids: List[str],
    instance_id: str,
    az: str,
):
    client = ec2_client(region)
    letters = [\"f\", \"g\", \"h\", \"i\", \"j\", \"k\"]  # /dev/sdf, sdg, ...

    print(\"[+] Creating volumes from snapshots and attaching to analysis instance...\")
    for i, snap in enumerate(snapshot_ids):
        if i >= len(letters):
            print(\"[!] Too many snapshots; skipping extras.\")
            break
        device = f\"/dev/sd{letters[i]}\"
        print(f\"    [-] Snapshot {snap} -> volume in {az}\")
        try:
            vol_resp = client.create_volume(
                SnapshotId=snap,
                AvailabilityZone=az,
                VolumeType=\"gp3\",
                TagSpecifications=[
                    {
                        \"ResourceType\": \"volume\",
                        \"Tags\": [
                            {\"Key\": \"Name\", \"Value\": f\"forensics-from-{snap}\"},
                        ],
                    }
                ],
            )
        except ClientError as e:
            print(f\"    [!] Failed to create volume from {snap}: {e}\")
            continue

        vol_id = vol_resp[\"VolumeId\"]
        wait_volume_available(client, vol_id)

        print(f\"    [-] Attaching volume {vol_id} as {device}...\")
        try:
            client.attach_volume(
                VolumeId=vol_id,
                InstanceId=instance_id,
                Device=device,
            )
            print(f\"    [+] Attached {vol_id}.\")
        except ClientError as e:
            print(f\"    [!] Failed to attach {vol_id}: {e}\")


# ---------- Main wizard ---------- #

def main():
    print(\"=== EC2 Compromise Forensics Wizard (Novice) ===\\n\")

    region = prompt(\"Enter AWS region (e.g. ap-south-1)\")
    instance_id = prompt(\"Enter COMPROMISED EC2 instance ID (e.g. i-0123456789abcdef)\")

    # Step 1: isolate
    if yes_no(\"Do you want to ISOLATE the compromised instance now?\"):
        isolate_instance(region, instance_id)
    else:
        print(\"[!] Skipping isolation (not recommended).\")

    # Step 2: snapshots
    if yes_no(\"Create snapshots of all EBS volumes attached to this instance?\"):
        snap_ids = snapshot_instance_volumes(region, instance_id)
    else:
        print(\"[!] Skipping snapshot creation. You must supply snapshot IDs manually later.\")
        raw = prompt(\"Enter comma-separated snapshot IDs to use for analysis\")
        snap_ids = [s.strip() for s in raw.split(\",\") if s.strip()]

    if not snap_ids:
        print(\"[!] No snapshots available, cannot continue.\")
        sys.exit(1)

    # Step 3: AMI optional
    ami_id = None
    if yes_no(\"Do you also want to create a NO-REBOOT AMI of the compromised instance?\"):
        ami_id = create_forensics_ami(region, instance_id)
        if ami_id:
            print(f\"[+] Forensics AMI: {ami_id}\")
        else:
            print(\"[!] AMI creation failed or skipped.\")

    # Step 4: analysis instance info
    print(\"\\n--- Analysis Instance Configuration ---\")
    analysis_ami = prompt(
        \"Enter CLEAN AMI ID for analysis instance (e.g. latest Ubuntu/Amazon Linux)\",
    )
    key_name = prompt(\"Enter EC2 KEY PAIR name for SSH to analysis instance\")
    instance_type = prompt(\"Enter instance type for analysis instance\", default=\"t3.small\")
    sg_existing = prompt(\"Enter EXISTING SG ID for analysis instance (or leave blank to create new)\")
    sg_existing = sg_existing or None

    # create analysis instance
    first_snap = snap_ids[0]
    analysis_id, analysis_ip, az = create_analysis_instance(
        region=region,
        snapshot_id_for_az=first_snap,
        analysis_ami_id=analysis_ami,
        key_name=key_name,
        instance_type=instance_type,
        existing_sg_id=sg_existing,
    )

    # attach volumes
    create_and_attach_from_snapshots(region, snap_ids, analysis_id, az)

    print(\"\\n=== Wizard Finished ===\")
    print(f\"[+] Compromised instance: {instance_id}\")
    print(f\"[+] Snapshot IDs: {', '.join(snap_ids)}\")
    if ami_id:
        print(f\"[+] Forensics AMI of compromised instance: {ami_id}\")
    print(f\"[+] Analysis instance ID: {analysis_id}\")
    print(f\"[+] Analysis instance public IP: {analysis_ip}\")
    print(\"\\nNext steps:\")
    print(\"1) SSH into analysis instance (example):\")
    print(f\"   ssh -i /path/to/{key_name}.pem ubuntu@{analysis_ip}\")
    print(\"2) Copy and run your analysis script (ec2_forensics_analysis.py) there.\")
    print(\"3) After analysis, use the report generator script to build a Markdown/HTML report.\\n\")


if __name__ == \"__main__\":
    main()
