"""The HEX lab: a disposable, deliberately vulnerable environment.

``Lab`` boots the three services in-process on ephemeral ports, which is how the
tests and the benchmark harness use it.  ``docker/docker-compose.yml`` runs the
same three apps as containers for demonstrations, plus an optional LocalStack
profile for the cloud pack.

Nothing in this package is safe to expose on a network.
"""

from __future__ import annotations

from .cloudmock import create_app as create_cloud_app
from .constants import (
    AWS_KEY_ID,
    AWS_SECRET,
    CLOUD_ACCOUNT,
    CLOUD_BUCKETS,
    CLOUD_FLAG,
    OPS_PRINCIPAL,
    OPS_TOKEN,
    WEB_FLAG,
)
from .harness import Lab, LabTargets, free_port
from .netd import NetdServer
from .webapp import create_app as create_web_app

__all__ = [
    "Lab",
    "LabTargets",
    "free_port",
    "create_web_app",
    "create_cloud_app",
    "NetdServer",
    "AWS_KEY_ID",
    "AWS_SECRET",
    "CLOUD_ACCOUNT",
    "CLOUD_BUCKETS",
    "CLOUD_FLAG",
    "OPS_PRINCIPAL",
    "OPS_TOKEN",
    "WEB_FLAG",
]
