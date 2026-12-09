"""Read-only guard for AWS clients.

Every AWS client the web UI uses is wrapped in ``ReadOnlyClient``. It only lets
through API calls whose names start with ``describe_``, ``list_`` or ``get_``.
Anything else (``delete_volume``, ``release_address``, ``put_bucket_lifecycle_configuration``...)
raises ``ReadOnlyViolation`` before a request is ever sent to AWS.

This is a second lock. The first lock should always be a read-only IAM identity.
"""

ALLOWED_PREFIXES = ("describe_", "list_", "get_")

# Attributes that are not API calls but are needed to use a client.
ALLOWED_ATTRIBUTES = {"meta", "exceptions", "can_paginate", "get_paginator", "get_waiter"}


class ReadOnlyViolation(RuntimeError):
    """Raised when code tries to call an AWS API that could change something."""


class ReadOnlyClient:
    def __init__(self, client):
        self._client = client

    def __getattr__(self, name):
        if name in ALLOWED_ATTRIBUTES or name.startswith(ALLOWED_PREFIXES):
            return getattr(self._client, name)
        raise ReadOnlyViolation(
            f"Blocked AWS call '{name}': aws-janitor web UI only performs read-only calls."
        )


def ro_client(session, service, region=None):
    """Create a boto3 client for ``service`` that can only read."""
    return ReadOnlyClient(session.client(service, region_name=region))
