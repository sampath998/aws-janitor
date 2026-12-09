"""Scanner tests against a fake AWS (moto). No real AWS account is touched."""

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from webui import scanners
from webui.readonly import ReadOnlyViolation, ro_client

REGION = "us-east-1"


@pytest.fixture(autouse=True)
def fake_credentials(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


@pytest.fixture
def session():
    with mock_aws():
        yield boto3.Session(region_name=REGION)


def test_readonly_client_blocks_destructive_calls(session):
    ec2 = ro_client(session, "ec2", REGION)
    for name in ("delete_volume", "release_address", "delete_nat_gateway", "create_tags"):
        with pytest.raises(ReadOnlyViolation):
            getattr(ec2, name)
    s3 = ro_client(session, "s3", REGION)
    with pytest.raises(ReadOnlyViolation):
        s3.put_bucket_lifecycle_configuration


def test_readonly_client_allows_reads(session):
    ec2 = ro_client(session, "ec2", REGION)
    assert "Addresses" in ec2.describe_addresses()


def test_unattached_eip_is_found_and_prod_name_needs_owner(session):
    ec2 = session.client("ec2")
    plain = ec2.allocate_address(Domain="vpc")["AllocationId"]
    prod = ec2.allocate_address(Domain="vpc")["AllocationId"]
    ec2.create_tags(Resources=[prod], Tags=[{"Key": "Name", "Value": "talairo-prod-vpn"}])

    findings = {f.resource_id: f for f in scanners.scan_eips(session, REGION)}

    assert findings[plain].status == scanners.QUICK_WIN
    assert findings[prod].status == scanners.VERIFY
    assert findings[plain].monthly_usd == pytest.approx(3.65)


def test_attached_eip_is_not_reported(session):
    ec2 = session.client("ec2")
    ami = ec2.describe_images()["Images"][0]["ImageId"]
    inst = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1)["Instances"][0]["InstanceId"]
    alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
    ec2.associate_address(AllocationId=alloc, InstanceId=inst)

    assert scanners.scan_eips(session, REGION) == []


def test_only_unattached_volumes_are_reported(session):
    ec2 = session.client("ec2")
    loose = ec2.create_volume(Size=40, VolumeType="gp3", AvailabilityZone=f"{REGION}a")["VolumeId"]

    findings = scanners.scan_ebs(session, REGION)

    ids = [f.resource_id for f in findings]
    assert ids == [loose]
    assert findings[0].monthly_usd == pytest.approx(3.20)


def test_logs_without_retention_are_reported_only_when_large(session, monkeypatch):
    logs = session.client("logs")
    logs.create_log_group(logGroupName="/aws/lambda/forever")
    logs.create_log_group(logGroupName="/aws/lambda/kept")
    logs.put_retention_policy(logGroupName="/aws/lambda/kept", retentionInDays=30)

    # moto reports storedBytes as 0, so lower the threshold for the test.
    findings = scanners.scan_logs(session, REGION, min_bytes=0)

    assert [f.resource_id for f in findings] == ["/aws/lambda/forever"]
    assert "retention" in findings[0].recommendation.lower()


def test_failing_check_is_reported_not_hidden(session, monkeypatch):
    def boom(*_args, **_kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "nope"}}, "DescribeVolumes")

    monkeypatch.setitem(scanners.REGIONAL_CHECKS, "ebs", boom)

    result = scanners.run_scan(session, [REGION], profile="test")

    assert any(e.check == "ebs" and "AccessDenied" in e.message for e in result.errors)


def test_s3_existing_tiering_rule_is_respected(session):
    s3 = session.client("s3")
    s3.create_bucket(Bucket="tiered")
    s3.put_bucket_lifecycle_configuration(
        Bucket="tiered",
        LifecycleConfiguration={"Rules": [{
            "ID": "it", "Status": "Enabled", "Filter": {},
            "Transitions": [{"Days": 0, "StorageClass": "INTELLIGENT_TIERING"}],
        }]},
    )
    rules = scanners._lifecycle_rules(ro_client(session, "s3", REGION), "tiered")
    assert scanners._has_tiering_rule(rules)
    assert scanners._lifecycle_rules(ro_client(session, "s3", REGION), "tiered") == rules


def test_s3_bucket_without_lifecycle_has_no_rules(session):
    session.client("s3").create_bucket(Bucket="plain")
    assert scanners._lifecycle_rules(ro_client(session, "s3", REGION), "plain") == []


def test_full_scan_runs_clean_on_empty_account(session):
    result = scanners.run_scan(session, [REGION], profile="test")
    assert result.errors == []
    assert result.monthly_total == 0
