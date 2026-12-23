"""Synthetic AWS CloudTrail log generator for CloudTrail Sentinel.

Generates ~8,000 realistic synthetic CloudTrail records covering 14 days and
10 fictitious IAM identities (administrators, developers, service roles, and
root). Mixes normal operations, challenging legitimate administrative actions,
and three suspicious scenarios:
  1. privilege_escalation
  2. compromised_credentials
  3. persistence_defense_evasion

Also generates three independent demonstration files in `data/samples/` for
the final presentation using a separate date window and random seed.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
from typing import Any
import uuid

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
SAMPLES_DIR = DATA_DIR / "samples"

DEFAULT_SEED = 42
DEMO_SEED = 2026
ACCOUNT_ID = "123456789012"
START_DATE = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
NUM_DAYS = 14

# Documentation IP ranges (RFC 5737):
# - 192.0.2.0/24     : corporate office & internal CI/service networks
# - 198.51.100.0/24  : developer VPN / remote workstation networks
# - 203.0.113.0/24   : external / travel / unfamiliar IPs (shared by benign remote & attacks)
EXTERNAL_IPS = [f"203.0.113.{i}" for i in range(10, 220)]
UNUSUAL_REGIONS = ["us-west-2", "ap-southeast-1", "sa-east-1", "ap-northeast-1"]
UNUSUAL_USER_AGENTS = [
    "aws-cli/2.13.0 Python/3.10.12 Linux/6.1.0",
    "Boto3/1.28.44 Python/3.10.12 Linux/5.15.0",
    "python-requests/2.31.0",
    "curl/8.4.0",
]


@dataclass(frozen=True)
class IdentityProfile:
    """Behavioral profile for a simulated AWS identity."""

    name: str
    identity_type: str  # IAMUser, AssumedRole, Root
    role_group: str     # admin, developer, service_role, root
    principal_id: str
    arn_base: str
    typical_ips: tuple[str, ...]
    typical_regions: tuple[str, ...]
    typical_user_agents: tuple[str, ...]
    work_start_hour: int
    work_end_hour: int
    daily_event_mean: float
    weekend_factor: float
    session_prefixes: tuple[str, ...] = ()


IDENTITIES: tuple[IdentityProfile, ...] = (
    IdentityProfile(
        name="alice.admin",
        identity_type="IAMUser",
        role_group="admin",
        principal_id="AIDAEXAMPLEALICE001",
        arn_base=f"arn:aws:iam::{ACCOUNT_ID}:user/alice.admin",
        typical_ips=("192.0.2.10", "192.0.2.11", "192.0.2.12"),
        typical_regions=("eu-west-1", "eu-west-3"),
        typical_user_agents=(
            "aws-cli/2.15.30 Python/3.11.8 Windows/11",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Console",
        ),
        work_start_hour=8,
        work_end_hour=18,
        daily_event_mean=62.0,
        weekend_factor=0.18,
    ),
    IdentityProfile(
        name="bob.admin",
        identity_type="IAMUser",
        role_group="admin",
        principal_id="AIDAEXAMPLEBOB00002",
        arn_base=f"arn:aws:iam::{ACCOUNT_ID}:user/bob.admin",
        typical_ips=("192.0.2.20", "192.0.2.21", "192.0.2.22"),
        typical_regions=("eu-west-1", "us-east-1"),
        typical_user_agents=(
            "aws-cli/2.15.30 Python/3.11.8 Linux/6.6",
            "Terraform/1.7.5 aws-sdk-go/1.50.0",
        ),
        work_start_hour=9,
        work_end_hour=19,
        daily_event_mean=58.0,
        weekend_factor=0.15,
    ),
    IdentityProfile(
        name="charlie.dev",
        identity_type="IAMUser",
        role_group="developer",
        principal_id="AIDAEXAMPLECHARL003",
        arn_base=f"arn:aws:iam::{ACCOUNT_ID}:user/charlie.dev",
        typical_ips=("198.51.100.10", "198.51.100.11", "198.51.100.12"),
        typical_regions=("eu-west-1",),
        typical_user_agents=(
            "Boto3/1.34.51 Python/3.11.8 Linux/6.5",
            "aws-cli/2.15.30 Python/3.11.8 Linux/6.5",
        ),
        work_start_hour=9,
        work_end_hour=18,
        daily_event_mean=68.0,
        weekend_factor=0.12,
    ),
    IdentityProfile(
        name="diana.dev",
        identity_type="IAMUser",
        role_group="developer",
        principal_id="AIDAEXAMPLEDIANA004",
        arn_base=f"arn:aws:iam::{ACCOUNT_ID}:user/diana.dev",
        typical_ips=("198.51.100.20", "198.51.100.21"),
        typical_regions=("eu-west-1", "eu-west-3"),
        typical_user_agents=(
            "Boto3/1.34.51 Python/3.11.8 Darwin/23.3",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X) Console",
        ),
        work_start_hour=8,
        work_end_hour=17,
        daily_event_mean=65.0,
        weekend_factor=0.10,
    ),
    IdentityProfile(
        name="evan.dev",
        identity_type="IAMUser",
        role_group="developer",
        principal_id="AIDAEXAMPLEEVAN0005",
        arn_base=f"arn:aws:iam::{ACCOUNT_ID}:user/evan.dev",
        typical_ips=("198.51.100.30", "198.51.100.31", "198.51.100.32"),
        typical_regions=("us-east-1", "eu-west-1"),
        typical_user_agents=(
            "aws-sdk-js/3.515.0 Node/20.11",
            "aws-cli/2.15.30 Python/3.11.8 Windows/11",
        ),
        work_start_hour=10,
        work_end_hour=19,
        daily_event_mean=64.0,
        weekend_factor=0.15,
    ),
    IdentityProfile(
        name="fatima.dev",
        identity_type="IAMUser",
        role_group="developer",
        principal_id="AIDAEXAMPLEFATIM006",
        arn_base=f"arn:aws:iam::{ACCOUNT_ID}:user/fatima.dev",
        typical_ips=("198.51.100.40", "198.51.100.41"),
        typical_regions=("eu-west-3",),
        typical_user_agents=(
            "Boto3/1.34.51 Python/3.11.8 Linux/6.6",
            "aws-cli/2.15.30 Python/3.11.8 Linux/6.6",
        ),
        work_start_hour=8,
        work_end_hour=18,
        daily_event_mean=60.0,
        weekend_factor=0.12,
    ),
    IdentityProfile(
        name="ci-deploy-role",
        identity_type="AssumedRole",
        role_group="service_role",
        principal_id="AROAEXAMPLECIDEPL07",
        arn_base=f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/ci-deploy-role",
        typical_ips=("192.0.2.101", "192.0.2.102", "192.0.2.103"),
        typical_regions=("eu-west-1", "eu-west-3"),
        typical_user_agents=("aws-sdk-go/1.50.0 (CI-Runner)",),
        work_start_hour=7,
        work_end_hour=22,
        daily_event_mean=78.0,
        weekend_factor=0.45,
        session_prefixes=("github-actions", "gitlab-ci", "release-pipeline"),
    ),
    IdentityProfile(
        name="backup-service-role",
        identity_type="AssumedRole",
        role_group="service_role",
        principal_id="AROAEXAMPLEBACKUP08",
        arn_base=f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/backup-service-role",
        typical_ips=("192.0.2.111", "192.0.2.112"),
        typical_regions=("eu-west-1",),
        typical_user_agents=("Boto3/1.34.51 (BackupScheduler)",),
        work_start_hour=1,
        work_end_hour=6,
        daily_event_mean=42.0,
        weekend_factor=1.0,
        session_prefixes=("nightly-backup", "snapshot-worker"),
    ),
    IdentityProfile(
        name="audit-readonly-role",
        identity_type="AssumedRole",
        role_group="service_role",
        principal_id="AROAEXAMPLEAUDIT009",
        arn_base=f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/audit-readonly-role",
        typical_ips=("192.0.2.121", "192.0.2.122"),
        typical_regions=("eu-west-1", "eu-west-3", "us-east-1"),
        typical_user_agents=("Boto3/1.34.51 (SecurityAudit)",),
        work_start_hour=6,
        work_end_hour=22,
        daily_event_mean=52.0,
        weekend_factor=0.85,
        session_prefixes=("audit-scan", "compliance-check"),
    ),
    IdentityProfile(
        name="root",
        identity_type="Root",
        role_group="root",
        principal_id=ACCOUNT_ID,
        arn_base=f"arn:aws:iam::{ACCOUNT_ID}:root",
        typical_ips=("192.0.2.1",),
        typical_regions=("eu-west-1",),
        typical_user_agents=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Console",),
        work_start_hour=9,
        work_end_hour=17,
        daily_event_mean=0.4,
        weekend_factor=0.0,
    ),
)

IDENTITY_BY_NAME = {profile.name: profile for profile in IDENTITIES}

# Map event names to (eventSource, readOnly)
EVENT_CATALOG: dict[str, tuple[str, bool]] = {
    "ListUsers": ("iam.amazonaws.com", True),
    "GetUser": ("iam.amazonaws.com", True),
    "ListRoles": ("iam.amazonaws.com", True),
    "GetRole": ("iam.amazonaws.com", True),
    "ListPolicies": ("iam.amazonaws.com", True),
    "ListAttachedUserPolicies": ("iam.amazonaws.com", True),
    "ListAttachedRolePolicies": ("iam.amazonaws.com", True),
    "ListAccessKeys": ("iam.amazonaws.com", True),
    "GetAccountSummary": ("iam.amazonaws.com", True),
    "GetAccountAuthorizationDetails": ("iam.amazonaws.com", True),
    "DescribeInstances": ("ec2.amazonaws.com", True),
    "ListBuckets": ("s3.amazonaws.com", True),
    "GetBucketAcl": ("s3.amazonaws.com", True),
    "DescribeTrails": ("cloudtrail.amazonaws.com", True),
    "GetTrailStatus": ("cloudtrail.amazonaws.com", True),
    "GetCallerIdentity": ("sts.amazonaws.com", True),
    "AssumeRole": ("sts.amazonaws.com", False),
    "ConsoleLogin": ("signin.amazonaws.com", False),
    "CreateUser": ("iam.amazonaws.com", False),
    "CreateLoginProfile": ("iam.amazonaws.com", False),
    "AddUserToGroup": ("iam.amazonaws.com", False),
    "AttachUserPolicy": ("iam.amazonaws.com", False),
    "AttachRolePolicy": ("iam.amazonaws.com", False),
    "PutUserPolicy": ("iam.amazonaws.com", False),
    "PutRolePolicy": ("iam.amazonaws.com", False),
    "CreatePolicyVersion": ("iam.amazonaws.com", False),
    "UpdateAssumeRolePolicy": ("iam.amazonaws.com", False),
    "PassRole": ("iam.amazonaws.com", False),
    "CreateAccessKey": ("iam.amazonaws.com", False),
    "UpdateAccessKey": ("iam.amazonaws.com", False),
    "DeleteAccessKey": ("iam.amazonaws.com", False),
    "StopLogging": ("cloudtrail.amazonaws.com", False),
    "UpdateTrail": ("cloudtrail.amazonaws.com", False),
    "DeleteTrail": ("cloudtrail.amazonaws.com", False),
    "PutEventSelectors": ("cloudtrail.amazonaws.com", False),
}

# Normal operation weights per role group
NORMAL_EVENT_WEIGHTS: dict[str, list[tuple[str, int]]] = {
    "admin": [
        ("ListUsers", 14),
        ("GetUser", 12),
        ("ListRoles", 14),
        ("GetRole", 12),
        ("DescribeInstances", 12),
        ("ListBuckets", 10),
        ("AssumeRole", 10),
        ("ConsoleLogin", 6),
        ("ListAttachedUserPolicies", 5),
        ("DescribeTrails", 3),
        ("GetCallerIdentity", 2),
    ],
    "developer": [
        ("DescribeInstances", 22),
        ("ListBuckets", 20),
        ("GetUser", 12),
        ("GetRole", 10),
        ("AssumeRole", 12),
        ("ListRoles", 8),
        ("ListUsers", 6),
        ("ConsoleLogin", 5),
        ("GetCallerIdentity", 5),
    ],
    "service_role": [
        ("DescribeInstances", 24),
        ("ListBuckets", 22),
        ("GetRole", 14),
        ("ListRoles", 12),
        ("AssumeRole", 12),
        ("ListUsers", 8),
        ("GetUser", 4),
        ("DescribeTrails", 4),
    ],
    "root": [
        ("ConsoleLogin", 35),
        ("GetAccountSummary", 30),
        ("ListUsers", 20),
        ("DescribeTrails", 15),
    ],
}


def _deterministic_uuid(rng: random.Random) -> str:
    """Create a reproducible UUIDv4 string using the provided seeded RNG."""
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def _format_event_time(dt: datetime) -> str:
    """Format a UTC datetime in official CloudTrail ISO-8601 format."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_user_identity(profile: IdentityProfile, rng: random.Random) -> dict[str, Any]:
    """Construct a realistic CloudTrail `userIdentity` block for the given profile."""
    if profile.identity_type == "IAMUser":
        return {
            "type": "IAMUser",
            "principalId": profile.principal_id,
            "arn": profile.arn_base,
            "accountId": ACCOUNT_ID,
            "userName": profile.name,
        }

    if profile.identity_type == "AssumedRole":
        session_prefix = rng.choice(profile.session_prefixes or ("session",))
        session_name = f"{session_prefix}-{rng.randint(100, 999)}"
        return {
            "type": "AssumedRole",
            "principalId": f"{profile.principal_id}:{session_name}",
            "arn": f"{profile.arn_base}/{session_name}",
            "accountId": ACCOUNT_ID,
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "principalId": profile.principal_id,
                    "arn": f"arn:aws:iam::{ACCOUNT_ID}:role/{profile.name}",
                    "accountId": ACCOUNT_ID,
                    "userName": profile.name,
                },
                "attributes": {
                    "mfaAuthenticated": "false",
                },
            },
        }

    return {
        "type": "Root",
        "principalId": ACCOUNT_ID,
        "arn": profile.arn_base,
        "accountId": ACCOUNT_ID,
    }


def _build_request_response(
    event_name: str,
    profile: IdentityProfile,
    rng: random.Random,
    error_code: str | None = None,
    custom_params: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Build plausible requestParameters and responseElements for a CloudTrail event."""
    req: dict[str, Any] | None = dict(custom_params) if custom_params else None
    resp: dict[str, Any] | None = None

    if event_name == "ConsoleLogin":
        req = None
        resp = {"ConsoleLogin": "Failure" if error_code else "Success"}
    elif event_name == "AssumeRole":
        target_role = rng.choice(["ci-deploy-role", "audit-readonly-role", "backup-service-role"])
        req = req or {
            "roleArn": f"arn:aws:iam::{ACCOUNT_ID}:role/{target_role}",
            "roleSessionName": f"{profile.name}-session-{rng.randint(10, 99)}",
        }
        if not error_code:
            resp = {
                "assumedRoleUser": {
                    "arn": f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/{target_role}/{req['roleSessionName']}"
                }
            }
    elif event_name in {"GetUser", "ListAttachedUserPolicies", "ListAccessKeys"}:
        req = req or {"userName": profile.name if profile.identity_type == "IAMUser" else "charlie.dev"}
    elif event_name in {"GetRole", "ListAttachedRolePolicies"}:
        req = req or {"roleName": rng.choice(["ci-deploy-role", "backup-service-role", "audit-readonly-role"])}
    elif event_name == "AttachUserPolicy":
        req = req or {
            "userName": profile.name if profile.identity_type == "IAMUser" else "charlie.dev",
            "policyArn": f"arn:aws:iam::aws:policy/ReadOnlyAccess",
        }
    elif event_name == "AttachRolePolicy":
        req = req or {
            "roleName": "ci-deploy-role",
            "policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
        }
    elif event_name == "PutUserPolicy":
        req = req or {
            "userName": profile.name if profile.identity_type == "IAMUser" else "charlie.dev",
            "policyName": "InlineAccessPolicy",
        }
    elif event_name == "PutRolePolicy":
        req = req or {
            "roleName": "ci-deploy-role",
            "policyName": "DeployScopedInlinePolicy",
        }
    elif event_name == "CreatePolicyVersion":
        req = req or {
            "policyArn": f"arn:aws:iam::{ACCOUNT_ID}:policy/AppDeveloperPolicy",
            "setAsDefault": True,
        }
    elif event_name == "UpdateAssumeRolePolicy":
        req = req or {"roleName": "ci-deploy-role"}
    elif event_name == "CreateUser":
        req = req or {"userName": f"new.hire.{rng.randint(10, 99)}"}
        if not error_code:
            resp = {"user": {"userName": req["userName"], "arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{req['userName']}"}}
    elif event_name == "CreateLoginProfile":
        req = req or {"userName": f"new.hire.{rng.randint(10, 99)}", "passwordResetRequired": True}
    elif event_name == "AddUserToGroup":
        req = req or {"userName": f"new.hire.{rng.randint(10, 99)}", "groupName": "Developers"}
    elif event_name == "CreateAccessKey":
        req = req or {"userName": profile.name if profile.identity_type == "IAMUser" else "charlie.dev"}
        if not error_code:
            resp = {
                "accessKey": {
                    "userName": req["userName"],
                    "accessKeyId": f"AKIAEXAMPLE{rng.randint(10000000, 99999999)}",
                    "status": "Active",
                }
            }
    elif event_name in {"UpdateAccessKey", "DeleteAccessKey"}:
        req = req or {
            "userName": profile.name if profile.identity_type == "IAMUser" else "charlie.dev",
            "accessKeyId": f"AKIAEXAMPLE{rng.randint(10000000, 99999999)}",
        }
    elif event_name in {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"}:
        req = req or {"name": "org-management-trail"}

    return req, resp


def _create_record(
    rng: random.Random,
    profile: IdentityProfile,
    event_time: datetime,
    event_name: str,
    source_ip: str | None = None,
    region: str | None = None,
    user_agent: str | None = None,
    error_code: str | None = None,
    custom_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a single AWS CloudTrail JSON record without any embedded labels."""
    event_source, read_only = EVENT_CATALOG[event_name]
    req, resp = _build_request_response(event_name, profile, rng, error_code=error_code, custom_params=custom_params)

    return {
        "eventVersion": "1.08",
        "eventID": _deterministic_uuid(rng),
        "eventTime": _format_event_time(event_time),
        "eventSource": event_source,
        "eventName": event_name,
        "userIdentity": _build_user_identity(profile, rng),
        "sourceIPAddress": source_ip or rng.choice(profile.typical_ips),
        "userAgent": user_agent or rng.choice(profile.typical_user_agents),
        "awsRegion": region or rng.choice(profile.typical_regions),
        "requestParameters": req,
        "responseElements": resp,
        "errorCode": error_code,
        "readOnly": read_only,
    }


def _weighted_choice(rng: random.Random, weighted_items: list[tuple[str, int]]) -> str:
    items = [item for item, _ in weighted_items]
    weights = [weight for _, weight in weighted_items]
    return rng.choices(items, weights=weights, k=1)[0]


def _sample_normal_timestamp(profile: IdentityProfile, day_start: datetime, rng: random.Random) -> datetime:
    """Sample a timestamp matching an identity's working hours with realistic spread."""
    if rng.random() < 0.90:
        hour = rng.randint(profile.work_start_hour, max(profile.work_start_hour, profile.work_end_hour - 1))
    else:
        # Occasional legitimate early/late activity
        offset = rng.choice([-2, -1, 1, 2])
        hour = (rng.choice([profile.work_start_hour, profile.work_end_hour]) + offset) % 24
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    return day_start + timedelta(hours=hour, minutes=minute, seconds=second)


def _generate_normal_events(
    rng: random.Random,
    start_date: datetime,
    num_days: int,
    scale: float = 1.0,
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Generate routine normal events plus challenging legitimate administrative actions."""
    items: list[tuple[dict[str, Any], dict[str, Any]]] = []

    def add_benign(record: dict[str, Any]) -> None:
        items.append(
            (
                record,
                {
                    "eventID": record["eventID"],
                    "is_malicious": 0,
                    "scenario_id": "",
                    "instance_id": "",
                },
            )
        )

    # 1. Routine background activity per identity and day
    for day_offset in range(num_days):
        day_start = start_date + timedelta(days=day_offset)
        is_weekend = day_start.weekday() >= 5

        for profile in IDENTITIES:
            if profile.role_group == "root":
                # Very limited root activity (~4-6 events over 14 days)
                if not is_weekend and rng.random() < 0.35 * scale:
                    ts = _sample_normal_timestamp(profile, day_start, rng)
                    event_name = _weighted_choice(rng, NORMAL_EVENT_WEIGHTS["root"])
                    add_benign(_create_record(rng, profile, ts, event_name))
                continue

            expected = profile.daily_event_mean * scale * (profile.weekend_factor if is_weekend else 1.0)
            count = max(0, int(rng.gauss(expected, max(1.5, expected * 0.14))))
            for _ in range(count):
                ts = _sample_normal_timestamp(profile, day_start, rng)
                event_name = _weighted_choice(rng, NORMAL_EVENT_WEIGHTS[profile.role_group])
                # Occasional legitimate AccessDenied errors (~2.5% for humans, ~0.8% for roles)
                error_prob = 0.025 if profile.identity_type == "IAMUser" else 0.008
                error_code = None
                if event_name != "ConsoleLogin" and rng.random() < error_prob:
                    error_code = "AccessDenied"
                elif event_name == "ConsoleLogin" and rng.random() < 0.03:
                    error_code = "Failed authentication"
                add_benign(_create_record(rng, profile, ts, event_name, error_code=error_code))

    # 2. Challenging legitimate ("benign look-alike") activities so detection is non-trivial
    admins = [IDENTITY_BY_NAME["alice.admin"], IDENTITY_BY_NAME["bob.admin"]]
    devs = [
        IDENTITY_BY_NAME["charlie.dev"],
        IDENTITY_BY_NAME["diana.dev"],
        IDENTITY_BY_NAME["evan.dev"],
        IDENTITY_BY_NAME["fatima.dev"],
    ]
    ci_role = IDENTITY_BY_NAME["ci-deploy-role"]

    for day_offset in range(num_days):
        day_start = start_date + timedelta(days=day_offset)
        if day_start.weekday() >= 5:
            continue

        # (a) Authorized IAM policy changes by admins during business hours
        if rng.random() < min(0.95, 0.85 * scale):
            admin = rng.choice(admins)
            base_ts = day_start + timedelta(hours=rng.randint(9, 16), minutes=rng.randint(0, 45))
            target_dev = rng.choice(devs).name
            scoped_policy = rng.choice(
                [
                    "arn:aws:iam::aws:policy/ReadOnlyAccess",
                    "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
                    f"arn:aws:iam::{ACCOUNT_ID}:policy/DeveloperScopedPolicy",
                ]
            )
            for idx, (ev, params) in enumerate(
                [
                    ("GetUser", {"userName": target_dev}),
                    ("ListAttachedUserPolicies", {"userName": target_dev}),
                    ("AttachUserPolicy", {"userName": target_dev, "policyArn": scoped_policy}),
                ]
            ):
                add_benign(
                    _create_record(
                        rng,
                        admin,
                        base_ts + timedelta(seconds=idx * 35),
                        ev,
                        custom_params=params,
                    )
                )

        # (b) Legitimate access key rotation by developers or admins
        if rng.random() < min(0.95, 0.75 * scale):
            actor = rng.choice(devs + admins)
            base_ts = day_start + timedelta(hours=rng.randint(10, 16), minutes=rng.randint(0, 45))
            for idx, ev in enumerate(["ListAccessKeys", "CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey"]):
                add_benign(
                    _create_record(
                        rng,
                        actor,
                        base_ts + timedelta(seconds=idx * 45),
                        ev,
                        custom_params={"userName": actor.name},
                    )
                )

        # (c) Legitimate remote/travel connections from a new IP address (documentation range)
        for _ in range(max(1, int(round(1.5 * scale)))):
            actor = rng.choice(devs + admins)
            travel_ip = rng.choice(EXTERNAL_IPS[:70])
            # Occasionally happens in the evening (19:00-21:00) or includes an authorized change
            base_ts = day_start + timedelta(hours=rng.randint(9, 21), minutes=rng.randint(0, 40))
            travel_events = ["ConsoleLogin", "DescribeInstances", "ListBuckets", "GetUser"]
            if actor.role_group == "admin" and rng.random() < 0.35:
                travel_events.append("AttachRolePolicy")
            for idx, ev in enumerate(travel_events):
                err = "AccessDenied" if (ev == "DescribeInstances" and rng.random() < 0.15) else None
                add_benign(
                    _create_record(
                        rng,
                        actor,
                        base_ts + timedelta(seconds=idx * 40),
                        ev,
                        source_ip=travel_ip,
                        error_code=err,
                    )
                )

        # (f) Occasional authorized CloudTrail maintenance or late admin policy update (benign!)
        if rng.random() < 0.25 * scale:
            admin = rng.choice(admins)
            base_ts = day_start + timedelta(hours=rng.randint(10, 17), minutes=rng.randint(0, 40))
            add_benign(_create_record(rng, admin, base_ts, "DescribeTrails"))
            add_benign(
                _create_record(
                    rng,
                    admin,
                    base_ts + timedelta(seconds=45),
                    "UpdateTrail",
                    custom_params={"name": "org-management-trail", "isMultiRegionTrail": True},
                )
            )

        # (d) Authorized burst of administrative/deployment activity
        if rng.random() < min(0.95, 0.70 * scale):
            actor = rng.choice(admins + [ci_role])
            base_ts = day_start + timedelta(hours=rng.randint(9, 16), minutes=rng.randint(0, 35))
            burst_len = rng.randint(10, 16)
            for idx in range(burst_len):
                ev = rng.choice(["DescribeInstances", "ListRoles", "GetRole", "ListBuckets", "AssumeRole"])
                add_benign(
                    _create_record(
                        rng,
                        actor,
                        base_ts + timedelta(seconds=idx * 25),
                        ev,
                    )
                )

        # (e) New employee account onboarding by admin during business hours
        if rng.random() < min(0.95, 0.45 * scale):
            admin = rng.choice(admins)
            base_ts = day_start + timedelta(hours=rng.randint(10, 15), minutes=rng.randint(0, 40))
            new_user = f"intern.user.{day_offset + 1:02d}"
            onboarding_steps = [
                ("CreateUser", {"userName": new_user}),
                ("CreateLoginProfile", {"userName": new_user, "passwordResetRequired": True}),
                ("AddUserToGroup", {"userName": new_user, "groupName": "Developers"}),
                (
                    "AttachUserPolicy",
                    {"userName": new_user, "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
                ),
            ]
            for idx, (ev, params) in enumerate(onboarding_steps):
                add_benign(
                    _create_record(
                        rng,
                        admin,
                        base_ts + timedelta(seconds=idx * 50),
                        ev,
                        custom_params=params,
                    )
                )

    return items


def _generate_scenario_instance(
    rng: random.Random,
    scenario_id: str,
    instance_id: str,
    day_start: datetime,
    actor: IdentityProfile,
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Generate one independent suspicious scenario instance contained inside a single day."""
    records_with_labels: list[tuple[dict[str, Any], dict[str, Any]]] = []

    def add_malicious(record: dict[str, Any]) -> None:
        records_with_labels.append(
            (
                record,
                {
                    "eventID": record["eventID"],
                    "is_malicious": 1,
                    "scenario_id": scenario_id,
                    "instance_id": instance_id,
                },
            )
        )

    attack_ip = rng.choice(EXTERNAL_IPS[40:])
    unusual_region = rng.choice(UNUSUAL_REGIONS)
    unusual_ua = rng.choice(UNUSUAL_USER_AGENTS)

    if scenario_id == "privilege_escalation":
        # Unexpected IAM privilege changes; vary between working hours and off-hours
        if rng.random() < 0.55:
            start_hour = rng.choice([1, 2, 3, 21, 22])
            ip_to_use = attack_ip if rng.random() < 0.65 else rng.choice(actor.typical_ips)
        else:
            start_hour = rng.randint(10, 17)
            ip_to_use = rng.choice(actor.typical_ips) if rng.random() < 0.5 else attack_ip

        base_ts = day_start + timedelta(hours=start_hour, minutes=rng.randint(2, 40))
        region_to_use = rng.choice(actor.typical_regions) if rng.random() < 0.6 else unusual_region

        # Vary escalation technique: some use AdministratorAccess, others abuse inline/version/trust policies
        use_admin_managed = rng.random() < 0.60
        policy_arn = (
            "arn:aws:iam::aws:policy/AdministratorAccess"
            if use_admin_managed
            else f"arn:aws:iam::{ACCOUNT_ID}:policy/CustomDeployPolicy"
        )
        sequence: list[tuple[str, str | None, dict[str, Any] | None]] = [
            ("ListRoles", None, None),
            ("ListAttachedUserPolicies", None, {"userName": actor.name}),
            ("ListPolicies", None, None),
            ("GetAccountAuthorizationDetails", "AccessDenied", None),
            ("AttachRolePolicy", "AccessDenied", {"roleName": "audit-readonly-role", "policyArn": policy_arn}),
            ("AttachUserPolicy", None, {"userName": actor.name if actor.identity_type == "IAMUser" else "charlie.dev", "policyArn": policy_arn}),
            ("PutUserPolicy", None, {"userName": actor.name if actor.identity_type == "IAMUser" else "charlie.dev", "policyName": "CustomInlineRoleAccess"}),
            ("CreatePolicyVersion", None, {"policyArn": f"arn:aws:iam::{ACCOUNT_ID}:policy/AppDeveloperPolicy", "setAsDefault": True}),
            ("UpdateAssumeRolePolicy", None, {"roleName": "ci-deploy-role"}),
            ("AssumeRole", None, {"roleArn": f"arn:aws:iam::{ACCOUNT_ID}:role/ci-deploy-role", "roleSessionName": "elevated-session"}),
            ("ListUsers", None, None),
            ("ListBuckets", None, None),
        ]
        # Randomly drop 1-3 steps for diversity across instances
        chosen = [step for idx, step in enumerate(sequence) if idx in {5, 6, 7} or rng.random() < 0.85]
        step_gap = rng.randint(35, 140)
        for idx, (ev, err, params) in enumerate(chosen):
            ts = base_ts + timedelta(seconds=idx * step_gap + rng.randint(0, 15))
            add_malicious(
                _create_record(
                    rng,
                    actor,
                    ts,
                    ev,
                    source_ip=ip_to_use,
                    region=region_to_use,
                    user_agent=unusual_ua if rng.random() < 0.4 else None,
                    error_code=err,
                    custom_params=params,
                )
            )

    elif scenario_id == "compromised_credentials":
        # Existing identity with unfamiliar IP, unusual time/region, failed calls, and enumeration
        if rng.random() < 0.75:
            start_hour = rng.choice([0, 1, 2, 3, 4, 21, 22])
        else:
            start_hour = rng.randint(11, 16)
        base_ts = day_start + timedelta(hours=start_hour, minutes=rng.randint(2, 20))
        region_to_use = unusual_region if rng.random() < 0.85 else rng.choice(actor.typical_regions)

        events: list[tuple[str, str | None, dict[str, Any] | None]] = []
        if actor.identity_type == "IAMUser":
            for _ in range(rng.randint(1, 3)):
                events.append(("ConsoleLogin", "Failed authentication", None))
            events.append(("ConsoleLogin", None, None))
        events.extend(
            [
                ("GetCallerIdentity", None, None),
                ("ListUsers", None, None),
                ("ListRoles", None, None),
                ("ListBuckets", None, None),
                ("GetBucketAcl", "AccessDenied", None),
                ("GetAccountAuthorizationDetails", "AccessDenied", None),
                ("DescribeInstances", "AccessDenied", None),
                ("ListAccessKeys", "AccessDenied", {"userName": "alice.admin"}),
                ("ListAttachedUserPolicies", None, {"userName": "alice.admin"}),
                ("DescribeTrails", None, None),
                ("GetTrailStatus", "AccessDenied", None),
                ("AssumeRole", "AccessDenied", {"roleArn": f"arn:aws:iam::{ACCOUNT_ID}:role/ci-deploy-role", "roleSessionName": "probe-session"}),
                ("DescribeInstances", None, None),
            ]
        )
        step_gap = rng.randint(25, 110)
        for idx, (ev, err, params) in enumerate(events):
            ts = base_ts + timedelta(seconds=idx * step_gap + rng.randint(0, 12))
            add_malicious(
                _create_record(
                    rng,
                    actor,
                    ts,
                    ev,
                    source_ip=attack_ip,
                    region=region_to_use,
                    user_agent=unusual_ua,
                    error_code=err,
                    custom_params=params,
                )
            )

    elif scenario_id == "persistence_defense_evasion":
        # Suspicious account creation, backdoor access keys, and CloudTrail tampering
        if rng.random() < 0.65:
            start_hour = rng.choice([0, 1, 2, 3, 4, 21, 22])
        else:
            start_hour = rng.randint(12, 18)
        base_ts = day_start + timedelta(hours=start_hour, minutes=rng.randint(2, 38))
        ip_to_use = attack_ip if rng.random() < 0.75 else rng.choice(actor.typical_ips)
        region_to_use = unusual_region if rng.random() < 0.5 else rng.choice(actor.typical_regions)
        backdoor_user = f"svc.sync.{rng.randint(10, 99)}"

        # Vary between persistence-only (backdoor user/keys) and persistence + CloudTrail evasion
        tamper_trail = rng.random() < 0.70
        steps: list[tuple[str, str | None, dict[str, Any] | None]] = [
            ("DescribeTrails", None, None),
            ("GetTrailStatus", None, None),
        ]
        if tamper_trail:
            steps.extend(
                [
                    ("StopLogging", None, {"name": "org-management-trail"}),
                    ("UpdateTrail", None, {"name": "org-management-trail", "isMultiRegionTrail": False}),
                ]
            )
        steps.extend(
            [
                ("CreateUser", None, {"userName": backdoor_user}),
                ("CreateAccessKey", None, {"userName": backdoor_user}),
                ("CreateLoginProfile", None, {"userName": backdoor_user, "passwordResetRequired": False}),
                (
                    "AttachUserPolicy",
                    None,
                    {
                        "userName": backdoor_user,
                        "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
                        if rng.random() < 0.75
                        else f"arn:aws:iam::{ACCOUNT_ID}:policy/OpsSupportPolicy",
                    },
                ),
            ]
        )
        if tamper_trail:
            steps.append(("PutEventSelectors", None, {"trailName": "org-management-trail"}))
            if rng.random() < 0.45:
                steps.append(("DeleteTrail", None, {"name": "org-management-trail"}))

        step_gap = rng.randint(35, 130)
        for idx, (ev, err, params) in enumerate(steps):
            ts = base_ts + timedelta(seconds=idx * step_gap + rng.randint(0, 15))
            add_malicious(
                _create_record(
                    rng,
                    actor,
                    ts,
                    ev,
                    source_ip=ip_to_use,
                    region=region_to_use,
                    user_agent=unusual_ua if rng.random() < 0.55 else None,
                    error_code=err,
                    custom_params=params,
                )
            )
    else:
        raise ValueError(f"Unknown scenario_id: {scenario_id}")

    return records_with_labels


def generate_dataset(seed: int = DEFAULT_SEED) -> tuple[dict[str, list[dict[str, Any]]], pd.DataFrame]:
    """Generate the complete 14-day synthetic CloudTrail dataset and ground-truth labels.

    Returns:
        payload: `{"Records": [...]}` sorted chronologically by `eventTime`.
        labels_df: DataFrame with `eventID`, `is_malicious`, `scenario_id`, `instance_id`.
    """
    rng = random.Random(seed)
    all_items = _generate_normal_events(rng, START_DATE, NUM_DAYS, scale=1.18)

    # Schedule 11 independent instances per scenario (33 total):
    # - Days 1-8  (offsets 0..7)  -> 5 instances per scenario (Train)
    # - Days 9-11 (offsets 8..10) -> 3 instances per scenario (Validation)
    # - Days 12-14 (offsets 11..13) -> 3 instances per scenario (Test)
    scenario_schedules: dict[str, list[int]] = {
        "privilege_escalation": [0, 2, 4, 5, 7, 8, 9, 10, 11, 12, 13],
        "compromised_credentials": [1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13],
        "persistence_defense_evasion": [0, 1, 4, 6, 7, 8, 9, 10, 11, 12, 13],
    }

    actor_pools: dict[str, list[IdentityProfile]] = {
        "privilege_escalation": [
            IDENTITY_BY_NAME["charlie.dev"],
            IDENTITY_BY_NAME["diana.dev"],
            IDENTITY_BY_NAME["evan.dev"],
            IDENTITY_BY_NAME["fatima.dev"],
            IDENTITY_BY_NAME["ci-deploy-role"],
        ],
        "compromised_credentials": [
            IDENTITY_BY_NAME["alice.admin"],
            IDENTITY_BY_NAME["bob.admin"],
            IDENTITY_BY_NAME["charlie.dev"],
            IDENTITY_BY_NAME["diana.dev"],
            IDENTITY_BY_NAME["evan.dev"],
            IDENTITY_BY_NAME["fatima.dev"],
            IDENTITY_BY_NAME["backup-service-role"],
        ],
        "persistence_defense_evasion": [
            IDENTITY_BY_NAME["alice.admin"],
            IDENTITY_BY_NAME["bob.admin"],
            IDENTITY_BY_NAME["charlie.dev"],
            IDENTITY_BY_NAME["diana.dev"],
            IDENTITY_BY_NAME["ci-deploy-role"],
            IDENTITY_BY_NAME["evan.dev"],
        ],
    }

    for scenario_id, day_offsets in scenario_schedules.items():
        pool = actor_pools[scenario_id]
        for idx, day_offset in enumerate(day_offsets, start=1):
            instance_id = f"{scenario_id}_{idx:02d}"
            day_start = START_DATE + timedelta(days=day_offset)
            actor = pool[(idx - 1) % len(pool)]
            scenario_items = _generate_scenario_instance(rng, scenario_id, instance_id, day_start, actor)
            all_items.extend(scenario_items)

    # Sort chronologically by eventTime (and eventID as deterministic tie-breaker)
    all_items.sort(key=lambda pair: (pair[0]["eventTime"], pair[0]["eventID"]))

    records = [pair[0] for pair in all_items]
    labels = [pair[1] for pair in all_items]
    labels_df = pd.DataFrame(labels, columns=["eventID", "is_malicious", "scenario_id", "instance_id"])

    return {"Records": records}, labels_df


def generate_demo_samples(seed: int = DEMO_SEED) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """Generate three independent demonstration CloudTrail files for live demos.

    Uses a completely separate date range (2026-01-20 onward) and seed so demo
    logs were never seen during training, validation, or threshold tuning.
    """
    rng = random.Random(seed)
    demo_start = datetime(2026, 1, 20, 0, 0, 0, tzinfo=timezone.utc)

    # 1. Normal activity (1 day of normal activity + challenging benign cases)
    normal_items = _generate_normal_events(rng, demo_start, num_days=1, scale=0.65)
    normal_records = sorted([rec for rec, _ in normal_items], key=lambda r: (r["eventTime"], r["eventID"]))

    # 2. Suspicious activity (light background + all 3 suspicious scenarios)
    susp_bg = _generate_normal_events(rng, demo_start + timedelta(days=1), num_days=1, scale=0.20)
    susp_day = demo_start + timedelta(days=1)
    susp_items = list(susp_bg)
    susp_items.extend(
        _generate_scenario_instance(
            rng, "privilege_escalation", "demo_priv_esc_01", susp_day, IDENTITY_BY_NAME["charlie.dev"]
        )
    )
    susp_items.extend(
        _generate_scenario_instance(
            rng, "compromised_credentials", "demo_comp_cred_01", susp_day, IDENTITY_BY_NAME["diana.dev"]
        )
    )
    susp_items.extend(
        _generate_scenario_instance(
            rng, "persistence_defense_evasion", "demo_persist_01", susp_day, IDENTITY_BY_NAME["bob.admin"]
        )
    )
    susp_records = sorted([rec for rec, _ in susp_items], key=lambda r: (r["eventTime"], r["eventID"]))

    # 3. Mixed activity (2 days of normal + challenging benign + all 3 scenarios)
    mixed_start = demo_start + timedelta(days=2)
    mixed_items = _generate_normal_events(rng, mixed_start, num_days=2, scale=0.55)
    mixed_items.extend(
        _generate_scenario_instance(
            rng, "privilege_escalation", "demo_mixed_priv_01", mixed_start, IDENTITY_BY_NAME["evan.dev"]
        )
    )
    mixed_items.extend(
        _generate_scenario_instance(
            rng, "compromised_credentials", "demo_mixed_cred_01", mixed_start + timedelta(days=1), IDENTITY_BY_NAME["alice.admin"]
        )
    )
    mixed_items.extend(
        _generate_scenario_instance(
            rng, "persistence_defense_evasion", "demo_mixed_pers_01", mixed_start + timedelta(days=1), IDENTITY_BY_NAME["ci-deploy-role"]
        )
    )
    mixed_records = sorted([rec for rec, _ in mixed_items], key=lambda r: (r["eventTime"], r["eventID"]))

    # 4. Focused Privilege Escalation demo (matches EMSI Project 13 defense scenario)
    priv_day = demo_start + timedelta(days=4)
    priv_bg = _generate_normal_events(rng, priv_day, num_days=1, scale=0.35)
    priv_items = list(priv_bg)
    priv_items.extend(
        _generate_scenario_instance(
            rng,
            "privilege_escalation",
            "demo_priv_esc_focused_01",
            priv_day,
            IDENTITY_BY_NAME["charlie.dev"],
        )
    )
    priv_records = sorted([rec for rec, _ in priv_items], key=lambda r: (r["eventTime"], r["eventID"]))

    return {
        "normal_activity.json": {"Records": normal_records},
        "privilege_escalation_demo.json": {"Records": priv_records},
        "suspicious_activity.json": {"Records": susp_records},
        "mixed_activity.json": {"Records": mixed_records},
    }


def save_generated_data(seed: int = DEFAULT_SEED, include_samples: bool = True) -> dict[str, Any]:
    """Generate and save the main dataset, labels.csv, and demonstration samples."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)

    payload, labels_df = generate_dataset(seed=seed)

    logs_path = DATA_DIR / "cloudtrail_logs.json"
    labels_path = DATA_DIR / "labels.csv"

    with logs_path.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    labels_df.to_csv(labels_path, index=False)

    sample_counts: dict[str, int] = {}
    if include_samples:
        samples = generate_demo_samples(seed=DEMO_SEED)
        for filename, sample_payload in samples.items():
            sample_path = SAMPLES_DIR / filename
            with sample_path.open("w", encoding="utf-8") as fh:
                json.dump(sample_payload, fh, indent=2)
            sample_counts[filename] = len(sample_payload["Records"])

    malicious_count = int(labels_df["is_malicious"].sum())
    total_count = len(labels_df)
    return {
        "total_events": total_count,
        "normal_events": total_count - malicious_count,
        "malicious_events": malicious_count,
        "scenario_counts": labels_df[labels_df["is_malicious"] == 1]["scenario_id"].value_counts().to_dict(),
        "sample_counts": sample_counts,
        "logs_path": str(logs_path),
        "labels_path": str(labels_path),
    }


def main() -> None:
    summary = save_generated_data(seed=DEFAULT_SEED, include_samples=True)
    print("CloudTrail Sentinel - Synthetic Dataset Generated")
    print(f"  Total events     : {summary['total_events']}")
    print(f"  Normal events    : {summary['normal_events']}")
    print(f"  Suspicious events: {summary['malicious_events']}")
    print(f"  Scenario breakdown: {summary['scenario_counts']}")
    print(f"  Demo sample files : {summary['sample_counts']}")


if __name__ == "__main__":
    main()
