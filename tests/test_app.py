"""Web UI tests using Flask's test client and a fake AWS (moto)."""

import boto3
import pytest
from moto import mock_aws

from webui.app import create_app

REGION = "us-east-1"
LOCAL = {"base_url": "http://127.0.0.1:8080"}


@pytest.fixture(autouse=True)
def fake_credentials(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


@pytest.fixture
def client(tmp_path):
    with mock_aws():
        app = create_app(session_factory=lambda _p: boto3.Session(region_name=REGION),
                         reports_dir=tmp_path)
        app.config["TESTING"] = True
        yield app.test_client()


def test_home_page_loads(client):
    resp = client.get("/", **LOCAL)
    assert resp.status_code == 200
    assert b"Run scan" in resp.data


def test_scan_shows_findings_and_exports(client):
    boto3.client("ec2", region_name=REGION).allocate_address(Domain="vpc")

    resp = client.post("/scan", data={"profile": "test", "regions": [REGION]}, **LOCAL)
    assert resp.status_code == 302
    page = client.get(resp.headers["Location"], **LOCAL)
    assert page.status_code == 200
    assert b"Public IP addresses" in page.data
    assert b"Quick win" in page.data

    csv_resp = client.get(resp.headers["Location"] + ".csv", **LOCAL)
    assert csv_resp.mimetype == "text/csv"
    assert b"Public IP addresses" in csv_resp.data


def test_requires_a_region(client):
    resp = client.post("/scan", data={"profile": "test"}, **LOCAL)
    assert resp.status_code == 302
    assert "error=" in resp.headers["Location"]


def test_rejects_non_local_host(client):
    assert client.get("/", base_url="http://evil.example").status_code == 403


def test_rejects_cross_site_post(client):
    resp = client.post("/scan", data={"profile": "test", "regions": [REGION]},
                       headers={"Origin": "https://evil.example"}, **LOCAL)
    assert resp.status_code == 403
