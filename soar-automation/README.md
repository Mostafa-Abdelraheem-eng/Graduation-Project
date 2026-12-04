# SOAR & Response Automation Engine (Project 4 - DEPI 2026)

Automated Security Orchestration, Automation, and Response (SOAR) engine built on AWS using **EventBridge**, **AWS Lambda(Python 3.12 / boto3)**, and **SSM Automation**.

## Automation Flow Diagram

```mermaid
flowchart LR
    A[GuardDuty / Security Hub Finding] --> B{EventBridge Rules}
    B -->|EC2 Compromise| C[Lambda: ec2_isolation]
    B -->|IAM Key Leak| D[Lambda: iam_key_rotation]

    C --> C1{Already Isolated or Out of Scope?}
    C1 -->|Yes| C2[Skip & Log JSON]
    C1 -->|No| C3[Get/Create Zero-Traffic Quarantine SG]
    C3 --> C4[SSM Automation: Modify SG & Tag EC2]

    D --> D1{Protected Break-Glass User?}
    D1 -->|Yes| D2[Skip & Log Warning]
    D1 -->|No| D3[Set Compromised Key Inactive]
    D3 --> D4[Create Replacement Key if < 2 Keys & Tag User]

    C4 --> E[CloudWatch Structured JSON Logs]
    D4 --> E
```

## Repository Structure

- `lambdas/ec2_isolation/lambda_function.py` — Isolates compromised EC2 instances via SSM Automation and a zero-ingress/zero-egress Quarantine Security Group.
- `lambdas/iam_key_rotation/lambda_function.py` — Deactivates leaked IAM access keys, rotates keys safely within AWS's 2-key limit, and protects break-glass accounts.
- `ssm_documents/isolate_ec2_ssm.yaml` — SSM Automation runbook (`ModifyInstanceAttribute` + `CreateTags`).
- `eventbridge_rules/` — EventBridge event patterns supporting both `GuardDuty Finding` and `Security Hub Findings - Custom Action`.
- `tests/mock_events/` & `tests/test_soar_lambdas.py` — Offline unit tests using `unittest.mock` and realistic event payloads.
- `docs/lessons_learned.md` — Key engineering and security lessons learned.

## Deployment Steps (AWS)

1. **SSM Automation Document:** Create an SSM Document named `SOAR-Isolate-EC2-Instance` using `ssm_documents/isolate_ec2_ssm.yaml`.
2. **Lambda Functions:** Deploy both Python 3.12 functions with least-privilege IAM Execution Roles:
   - `ec2_isolation` env vars (optional): `SSM_DOCUMENT_NAME`, `QUARANTINE_SG_NAME`, `REQUIRED_TAG_KEY`, `REQUIRED_TAG_VALUE`.
   - `iam_key_rotation` env vars (optional): `PROTECTED_USERS` (default: `break-glass-admin,root`), `CREATE_REPLACEMENT_KEY` (default: `true`).
3. **EventBridge Rules:** Create rules using the JSON patterns in `eventbridge_rules/` and set the corresponding Lambda functions as targets.

## Running Local Tests

```bash
pip install boto3
python soar-automation/tests/test_soar_lambdas.py
```