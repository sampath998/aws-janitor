"""Static safety check: the web UI source must not name any AWS write API.

This catches a destructive call even in code paths the other tests don't run.
"""

import ast
from pathlib import Path

WEBUI = Path(__file__).resolve().parent.parent / "webui"
READ_PREFIXES = ("describe_", "list_", "get_")
# Python and library methods that look like calls but are not AWS APIs.
NOT_AWS = {
    "append", "extend", "sort", "items", "values", "keys", "get", "join", "split", "strip",
    "startswith", "lower", "capitalize", "isoformat", "strftime", "format", "write_text",
    "mkdir", "match", "paginate", "client", "Session", "getlist", "writeheader", "writerow",
    "getvalue", "run", "route", "before_request", "abort", "filter", "replace", "dumps",
    "to_dict", "by_category", "count", "now", "split", "_get",
}
DANGEROUS_WORDS = ("delete", "release", "put_", "create_", "revoke", "terminate", "modify",
                   "update_", "attach", "detach", "associate", "stop_", "reboot")


def _called_names():
    for path in WEBUI.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                yield path.name, node.func.attr


def test_no_destructive_aws_calls_in_webui():
    offenders = [
        f"{file}: {name}"
        for file, name in _called_names()
        if name not in NOT_AWS
        and not name.startswith(READ_PREFIXES)
        and any(word in name for word in DANGEROUS_WORDS)
    ]
    assert offenders == [], f"Possible write calls found: {offenders}"


def test_paginators_are_read_only():
    for path in WEBUI.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "get_paginator"):
                op = node.args[0].value
                assert op.startswith(READ_PREFIXES), f"{path.name}: paginator for {op}"
