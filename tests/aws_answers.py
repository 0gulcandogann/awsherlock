"""A scan with the real clients of the AWS SDK and prepared answers.

Each request and each answer is held against AWS's own definition, so a test cannot invent a
parameter or a field. Nothing leaves the computer.
"""

from botocore.exceptions import ClientError, ParamValidationError
from botocore.validate import validate_parameters
import boto3

from awsherlock.aws.context import ScanContext
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.snapshot import capture_snapshot, read_snapshot, write_snapshot

ACCOUNT, REGION = "123456789012", "eu-west-1"


def refused(code="AccessDeniedException", status=400):
    return ClientError(
        {"Error": {"Code": code}, "ResponseMetadata": {"HTTPStatusCode": status}}, "Test"
    )


def _hold(operation, value, shape):
    """A collector would take the error of botocore for one of AWS, and go on."""
    try:
        validate_parameters(value, shape)
    except ParamValidationError as error:
        raise AssertionError(f"{operation}: {error}") from None


class Session:
    """Answers by operation: a map, a list with one map for each page, a function or an error."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []
        self._real = boto3.Session("test", "test", region_name=REGION)

    def client(self, service, **options):
        options = {key: value for key, value in options.items() if key == "region_name"}
        client = self._real.client(service, **{"region_name": REGION, **options})

        def call(operation, params):
            model = client.meta.service_model.operation_model(operation)
            if model.input_shape is not None:
                _hold(operation, params, model.input_shape)
            self.calls.append((operation, params))
            answer = self.answers[operation]
            answer = answer(params) if callable(answer) else answer
            if isinstance(answer, Exception):
                raise answer
            if model.output_shape is not None:
                _hold(operation, answer, model.output_shape)
            return answer

        client._make_api_call = call
        return client


def scan(services, answers, tmp_path):
    """The snapshot as it comes back from a file, its report, and what was asked."""
    session = Session(answers)
    context = ScanContext(ACCOUNT, "arn", "aws", None, REGION, session)
    snapshot = capture_snapshot(context, services.split(","))
    path = tmp_path / f"scan-{len(list(tmp_path.iterdir()))}.json"
    write_snapshot(snapshot, path)
    return read_snapshot(path), evaluate_snapshot(read_snapshot(path)), session.calls


def ids(report):
    return sorted(finding.id for finding in report.findings)
