import json
import logging
import os
from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

iam_client = boto3.client("iam")

PROTECTED_USERS = {
    u.strip()
    for u in os.environ.get("PROTECTED_USERS", "break-glass-admin,root").split(",")
    if u.strip()
}
CREATE_REPLACEMENT_KEY = os.environ.get("CREATE_REPLACEMENT_KEY", "true").lower() == "true"


def log_structured(level: str, message: str, **kwargs) -> None:
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scenario": "iam_key_rotation",
        "message": message,
        **kwargs,
    }
    getattr(logger, level.lower())(json.dumps(payload))


def extract_iam_details(event: dict) -> tuple[str | None, str | None, str]:
    """Extracts (user_name, access_key_id, incident_id) from GuardDuty, Security Hub, or mock events."""
    detail = event.get("detail", {})

    # 1) Security Hub ASFF format
    findings = detail.get("findings", [])
    if findings:
        finding = findings[0]
        incident_id = finding.get("Id", "unknown-sechub-id")
        for resource in finding.get("Resources", []):
            if resource.get("Type") in ("AwsIamAccessKey", "AwsIamUser"):
                details = resource.get("Details", {})
                iam_key = details.get("AwsIamAccessKey", {})
                user_name = iam_key.get("PrincipalName") or resource.get("Id", "").split("/")[-1]
                key_id = iam_key.get("AccessKeyId")
                return user_name, key_id, incident_id

    # 2) Direct GuardDuty format
    access_key_details = detail.get("resource", {}).get("accessKeyDetails", {})
    if access_key_details:
        incident_id = detail.get("id", "unknown-gd-id")
        return (
            access_key_details.get("userName"),
            access_key_details.get("accessKeyId"),
            incident_id,
        )

    # 3) Direct manual/mock payload fallback
    if event.get("user_name"):
        return (
            event["user_name"],
            event.get("access_key_id"),
            event.get("incident_id", "manual-test"),
        )

    return None, None, "unknown"


def lambda_handler(event, context):
    user_name, compromised_key_id, incident_id = extract_iam_details(event)
    if not user_name:
        log_structured("warning", "No IAM user found in event", event=event)
        return {"statusCode": 400, "body": "No IAM user found in event"}

    # Guardrail: Never touch protected/break-glass accounts
    if user_name in PROTECTED_USERS:
        log_structured(
            "warning",
            "User is in PROTECTED_USERS list; skipping rotation",
            user_name=user_name,
            incident_id=incident_id,
        )
        return {"statusCode": 200, "status": "skipped_protected_user", "user_name": user_name}

    try:
        existing_keys = iam_client.list_access_keys(UserName=user_name)["AccessKeyMetadata"]
        deactivated_keys = []

        # Deactivate the compromised key (or all active keys if specific key ID wasn't provided)
        for key in existing_keys:
            kid = key["AccessKeyId"]
            if key["Status"] == "Active" and (compromised_key_id is None or kid == compromised_key_id):
                iam_client.update_access_key(UserName=user_name, AccessKeyId=kid, Status="Inactive")
                deactivated_keys.append(kid)

        if not deactivated_keys:
            log_structured(
                "info",
                "Target access key already inactive or not found; skipping",
                user_name=user_name,
                compromised_key_id=compromised_key_id,
                incident_id=incident_id,
            )
            return {"statusCode": 200, "status": "skipped_already_inactive", "user_name": user_name}

        # Create a replacement key only if under AWS's 2-key-per-user limit
        new_key_id = None
        if CREATE_REPLACEMENT_KEY and len(existing_keys) < 2:
            new_key = iam_client.create_access_key(UserName=user_name)["AccessKey"]
            new_key_id = new_key["AccessKeyId"]
            # Security best practice: NEVER log SecretAccessKey!
            log_structured("info", "Created replacement IAM access key", user_name=user_name, new_key_id=new_key_id)
        elif CREATE_REPLACEMENT_KEY:
            log_structured(
                "warning",
                "Skipped creating new key because user already has 2 IAM keys (AWS limit)",
                user_name=user_name,
            )

        # Tag the IAM user for audit & forensics
        iam_client.tag_user(
            UserName=user_name,
            Tags=[
                {"Key": "IncidentStatus", "Value": "KeyRotated"},
                {"Key": "LastIncidentId", "Value": incident_id[:128]},
            ],
        )

        log_structured(
            "info",
            "Completed IAM key containment and rotation",
            user_name=user_name,
            deactivated_keys=deactivated_keys,
            new_key_id=new_key_id,
            incident_id=incident_id,
        )
        return {
            "statusCode": 200,
            "status": "key_rotated",
            "user_name": user_name,
            "deactivated_keys": deactivated_keys,
            "new_key_id": new_key_id,
        }

    except ClientError as exc:
        log_structured("error", "AWS ClientError during IAM key rotation", user_name=user_name, error=str(exc))
        raise