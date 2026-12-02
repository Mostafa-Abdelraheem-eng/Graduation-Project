import json
import logging
import os
from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ec2_client = boto3.client("ec2")
ssm_client = boto3.client("ssm")

SSM_DOCUMENT_NAME = os.environ.get("SSM_DOCUMENT_NAME", "SOAR-Isolate-EC2-Instance")
QUARANTINE_SG_NAME = os.environ.get("QUARANTINE_SG_NAME", "Quarantine-Isolation-SG")
REQUIRED_TAG_KEY = os.environ.get("REQUIRED_TAG_KEY", "")
REQUIRED_TAG_VALUE = os.environ.get("REQUIRED_TAG_VALUE", "")


def log_structured(level: str, message: str, **kwargs) -> None:
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scenario": "ec2_isolation",
        "message": message,
        **kwargs,
    }
    getattr(logger, level.lower())(json.dumps(payload))


def extract_instance_and_incident(event: dict) -> tuple[str | None, str]:
    """Supports both GuardDuty and Security Hub (ASFF) event structures."""
    detail = event.get("detail", {})

    # 1) Security Hub Finding format (automatic or Custom Action)
    findings = detail.get("findings", [])
    if findings:
        finding = findings[0]
        incident_id = finding.get("Id", "unknown-sechub-id")
        for resource in finding.get("Resources", []):
            if resource.get("Type") == "AwsEc2Instance":
                arn_or_id = resource.get("Id", "")
                instance_id = arn_or_id.split("/")[-1]
                return instance_id, incident_id

    # 2) Direct GuardDuty Finding format
    resource = detail.get("resource", {})
    instance_details = resource.get("instanceDetails", {})
    if instance_details.get("instanceId"):
        incident_id = detail.get("id", "unknown-gd-id")
        return instance_details["instanceId"], incident_id

    # 3) Direct manual/mock test payload fallback
    if event.get("instance_id"):
        return event["instance_id"], event.get("incident_id", "manual-test")

    return None, "unknown"


def get_or_create_quarantine_sg(vpc_id: str) -> str:
    """Finds or creates a zero-ingress, zero-egress Quarantine Security Group."""
    response = ec2_client.describe_security_groups(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "group-name", "Values": [QUARANTINE_SG_NAME]},
        ]
    )
    if response["SecurityGroups"]:
        return response["SecurityGroups"][0]["GroupId"]

    sg = ec2_client.create_security_group(
        GroupName=QUARANTINE_SG_NAME,
        Description="SOAR Quarantine SG - blocks all inbound and outbound traffic",
        VpcId=vpc_id,
    )
    sg_id = sg["GroupId"]

    # Remove default allow-all outbound rule so isolation is 100% bidirectional
    sg_details = ec2_client.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
    egress_rules = sg_details.get("IpPermissionsEgress", [])
    if egress_rules:
        ec2_client.revoke_security_group_egress(GroupId=sg_id, IpPermissions=egress_rules)

    ec2_client.create_tags(
        Resources=[sg_id],
        Tags=[{"Key": "ManagedBy", "Value": "SOAR-Automation"}],
    )
    log_structured("info", "Created zero-traffic Quarantine SG", sg_id=sg_id, vpc_id=vpc_id)
    return sg_id


def lambda_handler(event, context):
    instance_id, incident_id = extract_instance_and_incident(event)
    if not instance_id:
        log_structured("warning", "No EC2 InstanceId found in event", event=event)
        return {"statusCode": 400, "body": "No EC2 InstanceId found in event"}

    try:
        reservations = ec2_client.describe_instances(InstanceIds=[instance_id])["Reservations"]
        if not reservations or not reservations[0]["Instances"]:
            return {"statusCode": 404, "body": f"Instance {instance_id} not found"}

        instance = reservations[0]["Instances"][0]
        tags = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}

        # Guardrail 1: Idempotency check
        if tags.get("IncidentStatus") == "Isolated":
            log_structured("info", "Instance already isolated; skipping", instance_id=instance_id, incident_id=incident_id)
            return {"statusCode": 200, "status": "skipped_already_isolated", "instance_id": instance_id}

        # Guardrail 2: Optional lab-scope tag enforcement
        if REQUIRED_TAG_KEY and tags.get(REQUIRED_TAG_KEY) != REQUIRED_TAG_VALUE:
            log_structured(
                "warning",
                "Instance skipped due to scope tag guardrail",
                instance_id=instance_id,
                required_tag=f"{REQUIRED_TAG_KEY}={REQUIRED_TAG_VALUE}",
            )
            return {"statusCode": 200, "status": "skipped_out_of_scope", "instance_id": instance_id}

        vpc_id = instance["VpcId"]
        quarantine_sg_id = get_or_create_quarantine_sg(vpc_id)

        # Trigger SSM Automation Runbook
        ssm_response = ssm_client.start_automation_execution(
            DocumentName=SSM_DOCUMENT_NAME,
            Parameters={
                "InstanceId": [instance_id],
                "QuarantineSecurityGroupId": [quarantine_sg_id],
                "IncidentId": [incident_id],
            },
        )
        execution_id = ssm_response["AutomationExecutionId"]

        log_structured(
            "info",
            "Triggered SSM EC2 isolation automation",
            instance_id=instance_id,
            incident_id=incident_id,
            quarantine_sg_id=quarantine_sg_id,
            ssm_execution_id=execution_id,
        )
        return {
            "statusCode": 200,
            "status": "isolation_initiated",
            "instance_id": instance_id,
            "quarantine_sg_id": quarantine_sg_id,
            "ssm_execution_id": execution_id,
        }

    except ClientError as exc:
        log_structured("error", "AWS ClientError during EC2 isolation", instance_id=instance_id, error=str(exc))
        raise