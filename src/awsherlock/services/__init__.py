"""Services that are described in one file each. See spec.py for what such a file has."""

from awsherlock.services.agentcore import AGENTCORE
from awsherlock.services.cloudfront import CLOUDFRONT
from awsherlock.services.cognito import COGNITO
from awsherlock.services.spec import Service
from awsherlock.services.ssm import SSM

SERVICES: tuple[Service, ...] = (SSM, COGNITO, CLOUDFRONT, AGENTCORE)
