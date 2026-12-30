"""One wrong setting for every check of a service that is described in one file."""

WRONG = {
    "AWSH-SSM-001": {"public": True},
    "AWSH-COGNITO-001": {"guests": {"allowed": True, "role": True}},
    "AWSH-CF-001": {"missing_buckets": ["shop"]},
    "AWSH-AGENTCORE-001": {"inbound": {"authorizer": "NONE", "own_check": False}},
    "AWSH-AGENTCORE-002": {"secret_like_names": ["API_KEY"]},
    "AWSH-AGENTCORE-003": {"network": {"mode": "PUBLIC", "role": True}},
    "AWSH-AGENTCORE-004": {"session_token_required": False},
    "AWSH-AGENTCORE-005": {"open_policy": True},
}
