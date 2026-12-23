"""Pydantic schemas and validation utilities for AWS CloudTrail log records.

Follows the official AWS CloudTrail record structure while permitting optional
and additional CloudTrail fields so real or extended records remain valid.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import re
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator, model_validator

ALLOWED_IDENTITY_TYPES = {
    "IAMUser",
    "AssumedRole",
    "Root",
    "FederatedUser",
    "AWSAccount",
    "AWSService",
    "SAMLUser",
    "WebIdentityUser",
}

FORBIDDEN_LABEL_FIELDS = {"is_malicious", "scenario_id", "instance_id"}

AWS_REGION_PATTERN = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+$")
ACCOUNT_ID_PATTERN = re.compile(r"^\d{12}$")


class UserIdentity(BaseModel):
    """Pydantic representation of the CloudTrail `userIdentity` object."""

    model_config = ConfigDict(extra="allow")

    type: str
    principalId: str
    arn: str
    accountId: Optional[str] = None
    userName: Optional[str] = None
    sessionContext: Optional[dict[str, Any]] = None

    @field_validator("type")
    @classmethod
    def validate_identity_type(cls, value: str) -> str:
        if value not in ALLOWED_IDENTITY_TYPES:
            raise ValueError(
                f"Unsupported userIdentity.type '{value}'. "
                f"Expected one of {sorted(ALLOWED_IDENTITY_TYPES)}."
            )
        return value

    @field_validator("principalId")
    @classmethod
    def validate_principal_id(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("userIdentity.principalId must be a non-empty string.")
        return value

    @field_validator("arn")
    @classmethod
    def validate_arn(cls, value: str) -> str:
        if not value.startswith("arn:aws"):
            raise ValueError("userIdentity.arn must start with 'arn:aws'.")
        return value

    @field_validator("accountId")
    @classmethod
    def validate_account_id(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and not ACCOUNT_ID_PATTERN.match(value):
            raise ValueError("userIdentity.accountId must be a 12-digit string.")
        return value

    @model_validator(mode="after")
    def validate_iam_user_fields(self) -> "UserIdentity":
        if self.type == "IAMUser" and (not self.userName or not self.userName.strip()):
            raise ValueError("IAMUser identities must include a non-empty userName.")
        return self


class CloudTrailRecord(BaseModel):
    """Pydantic model for a single AWS CloudTrail event record."""

    model_config = ConfigDict(extra="allow")

    eventVersion: str
    eventID: str
    eventTime: str
    eventSource: str
    eventName: str
    userIdentity: UserIdentity
    sourceIPAddress: str
    userAgent: str
    awsRegion: str
    requestParameters: Optional[dict[str, Any]] = None
    responseElements: Optional[dict[str, Any]] = None
    errorCode: Optional[str] = None
    readOnly: bool

    @field_validator("eventVersion", "eventID", "eventSource", "eventName", "sourceIPAddress", "userAgent")
    @classmethod
    def validate_non_empty_string(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Required string field must not be empty.")
        return value

    @field_validator("eventTime")
    @classmethod
    def validate_event_time(cls, value: str) -> str:
        """Ensure eventTime is a valid ISO-8601 timestamp with timezone info."""
        normalized = value.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 eventTime '{value}'.") from exc
        if parsed.tzinfo is None:
            raise ValueError(f"eventTime '{value}' must include timezone information (e.g., 'Z').")
        return value

    @field_validator("awsRegion")
    @classmethod
    def validate_region(cls, value: str) -> str:
        if not AWS_REGION_PATTERN.match(value):
            raise ValueError(f"Invalid AWS region format '{value}'.")
        return value


@dataclass
class ValidationResult:
    """Structured summary produced when validating a CloudTrail JSON payload."""

    total_records: int = 0
    valid_records: int = 0
    invalid_records: int = 0
    duplicate_event_ids: list[str] = field(default_factory=list)
    label_leak_records: int = 0
    errors: list[str] = field(default_factory=list)
    validated_records: list[dict[str, Any]] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return (
            self.total_records > 0
            and self.invalid_records == 0
            and len(self.duplicate_event_ids) == 0
            and self.label_leak_records == 0
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_records": self.total_records,
            "valid_records": self.valid_records,
            "invalid_records": self.invalid_records,
            "duplicate_event_id_count": len(self.duplicate_event_ids),
            "label_leak_records": self.label_leak_records,
            "is_valid": self.is_valid,
            "sample_errors": self.errors[:10],
        }


def validate_cloudtrail_payload(
    payload: Any,
    check_no_labels: bool = True,
) -> ValidationResult:
    """Validate a parsed CloudTrail JSON object (`{"Records": [...]}`).

    Checks container structure, Pydantic record schemas, eventID uniqueness,
    and optionally confirms no ground-truth label fields were embedded.
    """
    result = ValidationResult()

    if not isinstance(payload, dict) or "Records" not in payload:
        result.errors.append("Root JSON object must be a dictionary containing a 'Records' key.")
        return result

    records = payload["Records"]
    if not isinstance(records, list):
        result.errors.append("'Records' must be a JSON array of CloudTrail event objects.")
        return result

    if len(records) == 0:
        result.errors.append("'Records' array is empty; at least one CloudTrail event is required.")
        return result

    result.total_records = len(records)
    seen_ids: set[str] = set()

    for idx, raw_record in enumerate(records):
        if not isinstance(raw_record, dict):
            result.invalid_records += 1
            result.errors.append(f"Record #{idx}: expected JSON object, got {type(raw_record).__name__}.")
            continue

        if check_no_labels:
            leaked = FORBIDDEN_LABEL_FIELDS.intersection(raw_record.keys())
            if leaked:
                result.label_leak_records += 1
                result.errors.append(
                    f"Record #{idx}: forbidden label fields found in raw CloudTrail log: {sorted(leaked)}."
                )

        try:
            validated = CloudTrailRecord.model_validate(raw_record)
        except ValidationError as exc:
            result.invalid_records += 1
            first_err = exc.errors()[0]
            loc = ".".join(str(part) for part in first_err.get("loc", ()))
            msg = first_err.get("msg", "validation error")
            result.errors.append(f"Record #{idx} ({loc}): {msg}")
            continue

        if validated.eventID in seen_ids:
            result.duplicate_event_ids.append(validated.eventID)
            result.invalid_records += 1
            result.errors.append(f"Record #{idx}: duplicate eventID '{validated.eventID}'.")
            continue

        seen_ids.add(validated.eventID)
        result.valid_records += 1
        result.validated_records.append(raw_record)

    return result
