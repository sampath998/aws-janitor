"""Rough monthly cost estimates.

These are on-demand list prices (USD) used only to rank findings and give
managers a ballpark. They are NOT your bill: prices vary by region and change
over time. Check the AWS Pricing Calculator or Cost Explorer before quoting them.
"""

HOURS_PER_MONTH = 730

# Public IPv4 address (attached or not), per hour.
PUBLIC_IPV4_PER_HOUR = 0.005

# EBS storage, per GB-month (us-east-1 list prices).
EBS_PER_GB_MONTH = {
    "gp3": 0.08,
    "gp2": 0.10,
    "io1": 0.125,
    "io2": 0.125,
    "st1": 0.045,
    "sc1": 0.015,
    "standard": 0.05,
}

# NAT Gateway, per hour, before data processing charges.
NAT_PER_HOUR = {
    "ap-south-1": 0.056,
    "ca-central-1": 0.05,
}
NAT_PER_HOUR_DEFAULT = 0.045

# S3 Standard vs Intelligent-Tiering infrequent tier, per GB-month.
S3_STANDARD_PER_GB = 0.023
S3_IT_INFREQUENT_PER_GB = 0.0125

# CloudWatch Logs storage, per GB-month (compressed).
LOGS_STORAGE_PER_GB = 0.03

GB = 1024 ** 3


def eip_monthly():
    return round(PUBLIC_IPV4_PER_HOUR * HOURS_PER_MONTH, 2)


def ebs_monthly(size_gb, volume_type):
    return round(size_gb * EBS_PER_GB_MONTH.get(volume_type, EBS_PER_GB_MONTH["gp2"]), 2)


def nat_monthly(region):
    return round(NAT_PER_HOUR.get(region, NAT_PER_HOUR_DEFAULT) * HOURS_PER_MONTH, 2)


def s3_tiering_saving_monthly(size_bytes):
    """Best case: every byte ends up in the infrequent tier."""
    return round(size_bytes / GB * (S3_STANDARD_PER_GB - S3_IT_INFREQUENT_PER_GB), 2)


def logs_storage_monthly(stored_bytes):
    return round(stored_bytes / GB * LOGS_STORAGE_PER_GB, 2)
