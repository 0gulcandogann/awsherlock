"""What the invented accounts of the tests answer about themselves: nothing to report."""

from botocore.exceptions import ClientError

SAFE_ROOT = {"AccountAccessKeysPresent": 0, "AccountMFAEnabled": 1, "AccountPasswordPresent": 1}
ACCOUNT_SUMMARY = {"SummaryMap": SAFE_ROOT}
NO_POLICY = ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetPolicy")
TRUST = {
    "Statement": {
        "Effect": "Allow",
        "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }
}
PASSWORD_POLICY = {"PasswordPolicy": {"MinimumPasswordLength": 14, "PasswordReusePrevention": 24}}
