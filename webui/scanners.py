"""Read-only scanners that look for possible AWS cost savings.

Each scanner returns a list of ``Finding`` objects. Scanners never change or
delete anything: every client is wrapped by ``ro_client``.

Unlike the shell scripts, errors are never hidden. If a call fails (missing
permission, expired credentials, disabled region), ``run_scan`` records it in
``ScanResult.errors`` so the UI can show that the result is incomplete.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

from botocore.exceptions import BotoCoreError, ClientError

from . import pricing
from .readonly import ro_client

QUICK_WIN = "Quick win"
VERIFY = "Verify with owner"
REVIEW = "Review"

# Names that suggest something is in real use. These are never "quick wins".
SENSITIVE_WORDS = ("prod", "vpn", "nat", "live", "critical")

# NAT Gateways that sent less than this in the idle window count as near-idle.
NEAR_IDLE_BYTES = 10 * 1024 * 1024


@dataclass
class Finding:
    check: str
    category: str
    region: str
    resource_id: str
    name: str
    detail: str
    monthly_usd: float | None
    status: str
    recommendation: str

    def to_dict(self):
        return asdict(self)


@dataclass
class ScanError:
    check: str
    region: str
    message: str


@dataclass
class ScanResult:
    account: str
    arn: str
    profile: str
    regions: list
    started_at: str
    finished_at: str = ""
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @property
    def monthly_total(self):
        return round(sum(f.monthly_usd or 0 for f in self.findings), 2)

    @property
    def annual_total(self):
        return round(self.monthly_total * 12, 2)

    def count(self, status):
        return sum(1 for f in self.findings if f.status == status)

    def by_category(self):
        totals = {}
        for f in self.findings:
            totals[f.category] = totals.get(f.category, 0) + (f.monthly_usd or 0)
        return sorted(((c, round(v, 2)) for c, v in totals.items()), key=lambda x: -x[1])

    def to_dict(self):
        return {
            "account": self.account,
            "arn": self.arn,
            "profile": self.profile,
            "regions": self.regions,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "monthly_total": self.monthly_total,
            "annual_total": self.annual_total,
            "findings": [f.to_dict() for f in self.findings],
            "errors": [asdict(e) for e in self.errors],
        }


def _tag(tags, key="Name"):
    for t in tags or []:
        if t.get("Key") == key:
            return t.get("Value") or ""
    return ""


def _looks_sensitive(name):
    lowered = (name or "").lower()
    return any(word in lowered for word in SENSITIVE_WORDS)


def _now():
    return datetime.now(timezone.utc)


# ── Elastic IPs ────────────────────────────────────────────────────────────────
def scan_eips(session, region):
    ec2 = ro_client(session, "ec2", region)
    findings = []
    for addr in ec2.describe_addresses().get("Addresses", []):
        if addr.get("AssociationId"):
            continue
        name = _tag(addr.get("Tags"))
        sensitive = _looks_sensitive(name)
        findings.append(Finding(
            check="eip",
            category="Public IP addresses",
            region=region,
            resource_id=addr.get("AllocationId") or addr.get("PublicIp", ""),
            name=name or "(no name)",
            detail=f"Elastic IP {addr.get('PublicIp', '')} is not attached to anything.",
            monthly_usd=pricing.eip_monthly(),
            status=VERIFY if sensitive else QUICK_WIN,
            recommendation=(
                "Release only after checking DNS records and partner allow-lists. "
                "A released IP address cannot be recovered."
            ),
        ))
    return findings


# ── EBS volumes ────────────────────────────────────────────────────────────────
def scan_ebs(session, region):
    ec2 = ro_client(session, "ec2", region)
    findings = []
    pages = ec2.get_paginator("describe_volumes").paginate(
        Filters=[{"Name": "status", "Values": ["available"]}]
    )
    for page in pages:
        for vol in page.get("Volumes", []):
            name = _tag(vol.get("Tags"))
            size = vol.get("Size", 0)
            vtype = vol.get("VolumeType", "gp2")
            created = vol.get("CreateTime")
            created_txt = created.strftime("%Y-%m-%d") if created else "unknown date"
            findings.append(Finding(
                check="ebs",
                category="Disk storage (EBS)",
                region=region,
                resource_id=vol["VolumeId"],
                name=name or "(no name)",
                detail=f"{size} GB {vtype} disk created {created_txt}, not attached to any server.",
                monthly_usd=pricing.ebs_monthly(size, vtype),
                status=VERIFY if _looks_sensitive(name) else QUICK_WIN,
                recommendation="Take a snapshot first, then delete once the owner confirms.",
            ))
    return findings


# ── NAT Gateways ───────────────────────────────────────────────────────────────
def scan_nat(session, region, idle_days=7):
    ec2 = ro_client(session, "ec2", region)
    cw = ro_client(session, "cloudwatch", region)
    findings = []
    end = _now()
    start = end - timedelta(days=idle_days)
    gateways = ec2.describe_nat_gateways(
        Filters=[{"Name": "state", "Values": ["available"]}]
    ).get("NatGateways", [])
    for gw in gateways:
        nat_id = gw["NatGatewayId"]
        # If this call fails it raises, and the error is shown in the UI.
        # It is never treated as "0 bytes" (the shell script's bug).
        stats = cw.get_metric_statistics(
            Namespace="AWS/NATGateway",
            MetricName="BytesOutToDestination",
            Dimensions=[{"Name": "NatGatewayId", "Value": nat_id}],
            StartTime=start,
            EndTime=end,
            Period=86400,
            Statistics=["Sum"],
        )
        bytes_out = sum(p.get("Sum", 0) for p in stats.get("Datapoints", []))
        if bytes_out >= NEAR_IDLE_BYTES:
            continue
        state = "idle" if bytes_out == 0 else "near-idle"
        findings.append(Finding(
            check="nat",
            category="Networking (NAT Gateways)",
            region=region,
            resource_id=nat_id,
            name=_tag(gw.get("Tags")) or "(no name)",
            detail=(
                f"{state.capitalize()}: {bytes_out / 1024:,.0f} KB sent in the last {idle_days} days "
                f"(VPC {gw.get('VpcId', '?')})."
            ),
            monthly_usd=pricing.nat_monthly(region),
            status=VERIFY,
            recommendation=(
                "Confirm nothing in the private subnets needs internet access, "
                "then remove. Deleting a NAT Gateway in use breaks those servers' internet."
            ),
        ))
    return findings


# ── CloudWatch log groups ──────────────────────────────────────────────────────
def scan_logs(session, region, min_bytes=1024 * 1024):
    logs = ro_client(session, "logs", region)
    findings = []
    for page in logs.get_paginator("describe_log_groups").paginate():
        for lg in page.get("logGroups", []):
            if lg.get("retentionInDays"):
                continue
            stored = lg.get("storedBytes", 0) or 0
            if stored < min_bytes:
                continue
            findings.append(Finding(
                check="logs",
                category="Logs (CloudWatch)",
                region=region,
                resource_id=lg["logGroupName"],
                name=lg["logGroupName"],
                detail=f"Keeps logs forever. Stores {stored / pricing.GB:,.2f} GB today.",
                monthly_usd=pricing.logs_storage_monthly(stored),
                status=REVIEW,
                recommendation=(
                    "Set a retention period (for example 30 or 90 days). "
                    "Do not delete and recreate the group: that loses all its logs."
                ),
            ))
    return findings


# ── S3 buckets (global) ────────────────────────────────────────────────────────
def _bucket_region(s3, bucket):
    loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    return loc or "us-east-1"


def _bucket_standard_bytes(session, bucket, region):
    # S3 storage metrics live in the bucket's own region (the shell script
    # always asked us-east-1, which is why every bucket showed 0 GB).
    cw = ro_client(session, "cloudwatch", region)
    end = _now()
    stats = cw.get_metric_statistics(
        Namespace="AWS/S3",
        MetricName="BucketSizeBytes",
        Dimensions=[
            {"Name": "BucketName", "Value": bucket},
            {"Name": "StorageType", "Value": "StandardStorage"},
        ],
        StartTime=end - timedelta(days=3),
        EndTime=end,
        Period=86400,
        Statistics=["Average"],
    )
    points = stats.get("Datapoints", [])
    return max((p.get("Average", 0) for p in points), default=0)


def _lifecycle_rules(s3, bucket):
    try:
        return s3.get_bucket_lifecycle_configuration(Bucket=bucket).get("Rules", [])
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "NoSuchLifecycleConfiguration":
            return []
        raise


def _has_tiering_rule(rules):
    for rule in rules:
        if rule.get("Status") != "Enabled":
            continue
        for t in rule.get("Transitions", []):
            if t.get("StorageClass") in ("INTELLIGENT_TIERING", "STANDARD_IA", "ONEZONE_IA",
                                         "GLACIER_IR", "GLACIER", "DEEP_ARCHIVE"):
                return True
    return False


def scan_s3(session, min_gb=1.0, errors=None):
    s3 = ro_client(session, "s3", "us-east-1")
    findings = []
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        try:
            region = _bucket_region(s3, name)
            regional = ro_client(session, "s3", region)
            size = _bucket_standard_bytes(session, name, region)
            if size < min_gb * pricing.GB:
                continue
            rules = _lifecycle_rules(regional, name)
            if _has_tiering_rule(rules):
                continue
        except (ClientError, BotoCoreError) as e:
            if errors is not None:
                errors.append(ScanError("s3", name, str(e)))
            continue
        existing = ", ".join(r.get("ID", "?") for r in rules) or "none"
        findings.append(Finding(
            check="s3",
            category="File storage (S3)",
            region=region,
            resource_id=name,
            name=name,
            detail=(
                f"{size / pricing.GB:,.1f} GB in S3 Standard with no tiering rule. "
                f"Existing lifecycle rules: {existing}."
            ),
            monthly_usd=pricing.s3_tiering_saving_monthly(size),
            status=REVIEW,
            recommendation=(
                "Add an Intelligent-Tiering rule alongside the existing rules (never replace them). "
                "Saving shown is the best case, if all data becomes infrequently accessed."
            ),
        ))
    return findings


REGIONAL_CHECKS = {
    "eip": scan_eips,
    "ebs": scan_ebs,
    "nat": scan_nat,
    "logs": scan_logs,
}


def run_scan(session, regions, profile=""):
    """Run every check and collect findings and errors. Never raises for AWS errors."""
    ident = ro_client(session, "sts").get_caller_identity()
    result = ScanResult(
        account=ident.get("Account", ""),
        arn=ident.get("Arn", ""),
        profile=profile,
        regions=list(regions),
        started_at=_now().isoformat(timespec="seconds"),
    )
    for region in regions:
        for check, scanner in REGIONAL_CHECKS.items():
            try:
                result.findings.extend(scanner(session, region))
            except (ClientError, BotoCoreError) as e:
                result.errors.append(ScanError(check, region, str(e)))
    try:
        result.findings.extend(scan_s3(session, errors=result.errors))
    except (ClientError, BotoCoreError) as e:
        result.errors.append(ScanError("s3", "global", str(e)))
    result.findings.sort(key=lambda f: -(f.monthly_usd or 0))
    result.finished_at = _now().isoformat(timespec="seconds")
    return result
