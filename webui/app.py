"""Local web UI for aws-janitor.

Run it with:  python -m webui
Then open:    http://127.0.0.1:8080

It only listens on your own machine (127.0.0.1) and only makes read-only AWS calls.
"""

import csv
import io
import json
import os
import re
import uuid
from datetime import datetime
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError, ProfileNotFound
from flask import Flask, Response, abort, redirect, render_template, request, url_for

from .scanners import QUICK_WIN, REVIEW, VERIFY, run_scan

# Commercial regions offered in the picker.
ALL_REGIONS = [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "ca-central-1", "ca-west-1", "sa-east-1",
    "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-central-2",
    "eu-north-1", "eu-south-1", "eu-south-2",
    "ap-south-1", "ap-south-2", "ap-southeast-1", "ap-southeast-2",
    "ap-southeast-3", "ap-southeast-4", "ap-northeast-1", "ap-northeast-2",
    "ap-northeast-3", "ap-east-1", "me-south-1", "me-central-1", "af-south-1",
    "il-central-1",
]

REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
CSV_FIELDS = ["status", "category", "region", "resource_id", "name", "detail",
              "monthly_usd", "recommendation"]


def create_app(session_factory=None, reports_dir=None):
    app = Flask(__name__)
    app.config["REPORTS_DIR"] = Path(reports_dir or os.environ.get("JANITOR_REPORTS_DIR", "reports/web"))
    results = {}

    def make_session(profile):
        if session_factory:
            return session_factory(profile)
        return boto3.Session(profile_name=profile or None)

    def default_regions():
        raw = os.environ.get("JANITOR_DEFAULT_REGIONS", "us-east-1")
        return [r.strip() for r in raw.split(",") if r.strip()]

    @app.before_request
    def only_local_requests():
        # Blocks other websites (and DNS-rebinding tricks) from driving the app.
        host = (request.host or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost"):
            abort(403)
        if request.method == "POST":
            origin = request.headers.get("Origin")
            if origin and not re.match(r"^https?://(127\.0\.0\.1|localhost)(:\d+)?$", origin):
                abort(403)

    @app.get("/")
    def index():
        profiles = boto3.Session().available_profiles if not session_factory else ["test"]
        return render_template(
            "index.html",
            profiles=sorted(profiles),
            selected_profile=os.environ.get("AWS_PROFILE", ""),
            regions=ALL_REGIONS,
            default_regions=default_regions(),
            error=request.args.get("error"),
        )

    @app.post("/scan")
    def scan():
        profile = request.form.get("profile", "")
        regions = [r for r in request.form.getlist("regions") if REGION_RE.match(r)]
        if not regions:
            return redirect(url_for("index", error="Pick at least one region."))
        try:
            session = make_session(profile)
            result = run_scan(session, regions, profile=profile)
        except ProfileNotFound:
            return redirect(url_for("index", error=f"Profile '{profile}' was not found."))
        except (ClientError, BotoCoreError) as e:
            return redirect(url_for("index", error=f"Could not sign in to AWS: {e}"))
        scan_id = uuid.uuid4().hex[:12]
        results[scan_id] = result
        _save(app.config["REPORTS_DIR"], scan_id, result)
        return redirect(url_for("show", scan_id=scan_id))

    def _get(scan_id):
        result = results.get(scan_id)
        if result is None:
            abort(404)
        return result

    @app.get("/results/<scan_id>")
    def show(scan_id):
        result = _get(scan_id)
        categories = result.by_category()
        top = max((v for _, v in categories), default=0) or 1
        return render_template(
            "results.html", r=result, scan_id=scan_id, categories=categories, top=top,
            QUICK_WIN=QUICK_WIN, VERIFY=VERIFY, REVIEW=REVIEW,
        )

    @app.get("/results/<scan_id>.csv")
    def show_csv(scan_id):
        result = _get(scan_id)
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for f in result.findings:
            writer.writerow(f.to_dict())
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=aws-janitor-{scan_id}.csv"})

    @app.get("/results/<scan_id>.json")
    def show_json(scan_id):
        return Response(json.dumps(_get(scan_id).to_dict(), indent=2, default=str),
                        mimetype="application/json")

    return app


def _save(reports_dir, scan_id, result):
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    (reports_dir / f"scan-{stamp}-{scan_id}.json").write_text(
        json.dumps(result.to_dict(), indent=2, default=str)
    )
