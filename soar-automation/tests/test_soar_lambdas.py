import importlib.util
import json
import os
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
MOCK_DIR = ROOT / "tests" / "mock_events"


def load_lambda(rel_path: str):
    spec = importlib.util.spec_from_file_location("lambda_mod", ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSoarAutomation(unittest.TestCase):
    def test_ec2_isolation_triggers_ssm(self):
        mod = load_lambda("lambdas/ec2_isolation/lambda_function.py")
        event = json.loads((MOCK_DIR / "guardduty_ec2_finding.json").read_text())

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [{"Instances": [{"VpcId": "vpc-123", "Tags": []}]}]
        }
        mock_ec2.describe_security_groups.return_value = {
            "SecurityGroups": [{"GroupId": "sg-quarantine-999"}]
        }
        mock_ssm = MagicMock()
        mock_ssm.start_automation_execution.return_value = {
            "AutomationExecutionId": "exec-abc-123"
        }

        with patch.object(mod, "ec2_client", mock_ec2), patch.object(mod, "ssm_client", mock_ssm):
            res = mod.lambda_handler(event, None)

        self.assertEqual(res["statusCode"], 200)
        self.assertEqual(res["status"], "isolation_initiated")
        mock_ssm.start_automation_execution.assert_called_once()

    def test_ec2_skips_already_isolated(self):
        mod = load_lambda("lambdas/ec2_isolation/lambda_function.py")
        event = json.loads((MOCK_DIR / "guardduty_ec2_finding.json").read_text())

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [{
                "Instances": [{"VpcId": "vpc-123", "Tags": [{"Key": "IncidentStatus", "Value": "Isolated"}]}]
            }]
        }
        mock_ssm = MagicMock()

        with patch.object(mod, "ec2_client", mock_ec2), patch.object(mod, "ssm_client", mock_ssm):
            res = mod.lambda_handler(event, None)

        self.assertEqual(res["status"], "skipped_already_isolated")
        mock_ssm.start_automation_execution.assert_not_called()

    def test_iam_skips_protected_break_glass(self):
        mod = load_lambda("lambdas/iam_key_rotation/lambda_function.py")
        event = {"user_name": "break-glass-admin", "incident_id": "test-bg"}
        res = mod.lambda_handler(event, None)
        self.assertEqual(res["status"], "skipped_protected_user")

    def test_iam_deactivates_and_rotates_key(self):
        mod = load_lambda("lambdas/iam_key_rotation/lambda_function.py")
        event = json.loads((MOCK_DIR / "guardduty_iam_finding.json").read_text())

        mock_iam = MagicMock()
        mock_iam.list_access_keys.return_value = {
            "AccessKeyMetadata": [{"AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "Status": "Active"}]
        }
        mock_iam.create_access_key.return_value = {
            "AccessKey": {"AccessKeyId": "AKIANEWKEY1234567890", "SecretAccessKey": "hidden"}
        }

        with patch.object(mod, "iam_client", mock_iam):
            res = mod.lambda_handler(event, None)

        self.assertEqual(res["status"], "key_rotated")
        self.assertEqual(res["deactivated_keys"], ["AKIAIOSFODNN7EXAMPLE"])
        self.assertEqual(res["new_key_id"], "AKIANEWKEY1234567890")


if __name__ == "__main__":
    unittest.main(verbosity=2)