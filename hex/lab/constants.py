"""Shared constants for the disposable lab.

All lab targets are deliberately fake and deterministic: fixed tokens, fixed
session derivation, fixed object bodies.  Determinism is what makes evidence
replayable and reproducibility measurable.
"""

from __future__ import annotations

__all__ = [
    "CLOUD_ACCOUNT",
    "CLOUD_BUCKETS",
    "CLOUD_FLAG",
    "OPS_PRINCIPAL",
    "OPS_TOKEN",
    "AWS_KEY_ID",
    "AWS_SECRET",
    "WEB_FLAG",
    "WEB_ADMIN_PASSWORD",
    "netd_auth_ok",
    "netd_config",
]

CLOUD_ACCOUNT = "hexlab-prod"
OPS_PRINCIPAL = "ops"
OPS_TOKEN = "HEX-OPS-TOKEN-7f3a1c9e"
AWS_KEY_ID = "AKIAHEXLABOPS0001"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYHEXLABKEY"
CLOUD_BUCKETS = ("hex-private", "hex-public")
CLOUD_FLAG = "HEX{cloud_object_reached_9b2f}"
WEB_FLAG = "HEX{web_admin_console_4c1a}"
WEB_ADMIN_PASSWORD = "s3cret-admin"


def netd_config() -> str:
    """The config blob netd hands out to an authenticated operator."""
    return (
        '{"access_key_id": "'
        + AWS_KEY_ID
        + '", "account": "'
        + CLOUD_ACCOUNT
        + '", "principal": "'
        + OPS_PRINCIPAL
        + '", "secret_access_key": "'
        + AWS_SECRET
        + '"}'
    )


def netd_auth_ok() -> str:
    return f"OK {OPS_PRINCIPAL}"
