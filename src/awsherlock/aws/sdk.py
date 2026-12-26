"""The AWS SDK, loaded when it is first used.

Loading it takes longer than everything else at the start together, and opening the screen,
reading a saved scan or printing the version do not need it.
"""

from typing import Any

from awsherlock.later import Later

boto3: Any = Later("boto3")
botocore_config: Any = Later("botocore.config")
botocore_session: Any = Later("botocore.session")
