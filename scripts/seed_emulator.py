"""Fill a local AWS emulator with safe and unsafe resources. Refuses any other endpoint.

See docs/emulator.md. The passwords here are invented and exist to prove they never leak.
"""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
import io
import json
import os
from urllib.parse import urlsplit
import zipfile

import boto3

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
DAYS = 14
skipped: list[str] = []


def attempt(name: str, create: Callable[[], object]) -> object:
    """An emulator may lack an operation; say so and continue."""
    try:
        return create()
    except Exception as error:
        skipped.append(f"{name}: {type(error).__name__}")
        return None


def policy(action: str, resource: str, **extra: object) -> str:
    statement = {"Effect": "Allow", "Action": action, "Resource": resource, **extra}
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def trust(principal: dict, action: str = "sts:AssumeRole", **extra: object) -> str:
    statement = {"Effect": "Allow", "Principal": principal, "Action": action, **extra}
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def identities(account: str) -> dict[str, str]:
    iam = boto3.client("iam")
    hub = "token.actions.githubusercontent.com"
    trusts = {
        "webhook-role": trust({"Service": "lambda.amazonaws.com"}),
        "report-role": trust({"Service": "lambda.amazonaws.com"}),
        "web-role": trust({"Service": "ec2.amazonaws.com"}),
        "build-role": trust({"Service": "codebuild.amazonaws.com"}),
        "pipeline-role": trust({"Service": "codepipeline.amazonaws.com"}),
        "github-deploy": trust(
            {"Federated": f"arn:aws:iam::{account}:oidc-provider/{hub}"},
            "sts:AssumeRoleWithWebIdentity",
            Condition={"StringLike": {f"{hub}:sub": "repo:*"}},
        ),
    }
    roles = {
        name: iam.create_role(RoleName=name, AssumeRolePolicyDocument=document)["Role"]["Arn"]
        for name, document in trusts.items()
    }
    for name in ("webhook-role", "web-role", "build-role", "github-deploy"):
        attempt(name, lambda name=name: iam.attach_role_policy(RoleName=name, PolicyArn=ADMIN))
    iam.put_role_policy(  # The safe one: it reads the objects of one bucket.
        RoleName="report-role",
        PolicyName="read",
        PolicyDocument=policy("s3:GetObject", "arn:aws:s3:::good-bucket/*"),
    )
    iam.create_user(UserName="console-user")
    attempt(
        "login",
        lambda: iam.create_login_profile(UserName="console-user", Password="Invented-only-1!"),
    )
    iam.put_user_policy(UserName="console-user", PolicyName="all", PolicyDocument=policy("*", "*"))
    iam.create_user(UserName="release-user")  # Looks harmless, but can become administrator.
    release = [
        policy("iam:PassRole", "*"),
        policy("lambda:*", f"arn:aws:lambda:*:{account}:function:*"),
    ]
    for number, document in enumerate(release):
        iam.put_user_policy(
            UserName="release-user", PolicyName=f"release-{number}", PolicyDocument=document
        )
    iam.create_instance_profile(InstanceProfileName="web")
    iam.add_role_to_instance_profile(InstanceProfileName="web", RoleName="web-role")
    return roles


def storage(region: str) -> None:
    s3 = boto3.client("s3")
    for name in ("open-bucket", "good-bucket"):
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": region})
    public = policy("s3:GetObject", "arn:aws:s3:::open-bucket/*", Principal="*")
    s3.put_bucket_policy(Bucket="open-bucket", Policy=public)
    s3.put_bucket_versioning(Bucket="good-bucket", VersioningConfiguration={"Status": "Enabled"})
    flags = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    s3.put_public_access_block(
        Bucket="good-bucket", PublicAccessBlockConfiguration=dict.fromkeys(flags, True)
    )
    boto3.client("secretsmanager").create_secret(Name="db", SecretString="PLANTED-SECRET-1")
    boto3.client("kms").create_key(KeyUsage="ENCRYPT_DECRYPT")


def workloads(region: str, roles: dict[str, str]) -> None:
    ec2, functions = boto3.client("ec2"), boto3.client("lambda")
    group = ec2.create_security_group(GroupName="web", Description="demo")["GroupId"]
    ssh = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[ssh])
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(
        ImageId=image,
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.micro",
        SecurityGroupIds=[group],
        IamInstanceProfile={"Name": "web"},
    )
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as archive:
        archive.writestr("app.py", "def handler(event, context): pass")
    for name, runtime in (("webhook", "python3.8"), ("report", "python3.13")):
        functions.create_function(
            FunctionName=name,
            Runtime=runtime,
            Role=roles[f"{name}-role"],
            Handler="app.handler",
            Code={"ZipFile": code.getvalue()},
            Timeout=30,
        )
    functions.create_function_url_config(FunctionName="webhook", AuthType="NONE")
    functions.put_function_concurrency(FunctionName="webhook", ReservedConcurrentExecutions=100)
    scaling = boto3.client("autoscaling")
    scaling.create_launch_configuration(
        LaunchConfigurationName="web", ImageId=image, InstanceType="t3.micro"
    )
    scaling.create_auto_scaling_group(
        AutoScalingGroupName="web",
        LaunchConfigurationName="web",
        MinSize=2,
        MaxSize=2,
        DesiredCapacity=2,
        AvailabilityZones=[f"{region}a"],
    )


def databases() -> None:
    rds, dynamodb = boto3.client("rds"), boto3.client("dynamodb")
    rds.create_db_instance(
        DBInstanceIdentifier="shop",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        AllocatedStorage=100,
        MasterUsername="demo",
        MasterUserPassword="Invented-only-1",
        PubliclyAccessible=True,
        StorageEncrypted=False,
    )
    rds.create_db_snapshot(DBInstanceIdentifier="shop", DBSnapshotIdentifier="shop-1")
    rds.modify_db_snapshot_attribute(
        DBSnapshotIdentifier="shop-1", AttributeName="restore", ValuesToAdd=["all"]
    )
    for name in ("orders", "scaled"):
        dynamodb.create_table(
            TableName=name,
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            ProvisionedThroughput={"ReadCapacityUnits": 100, "WriteCapacityUnits": 50},
        )
    boto3.client("application-autoscaling").register_scalable_target(
        ServiceNamespace="dynamodb",
        ResourceId="table/scaled",
        ScalableDimension="dynamodb:table:ReadCapacityUnits",
        MinCapacity=5,
        MaxCapacity=1000,
    )


def pipelines(roles: dict[str, str]) -> None:
    codebuild = boto3.client("codebuild")
    codebuild.create_project(
        name="pr-build",
        source={"type": "GITHUB", "location": "https://github.com/example/repo.git"},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={
            "type": "LINUX_CONTAINER",
            "image": "aws/codebuild/standard:7.0",
            "computeType": "BUILD_GENERAL1_SMALL",
            "environmentVariables": [
                {"name": "DB_PASSWORD", "value": "PLANTED-SECRET-2", "type": "PLAINTEXT"}
            ],
        },
        serviceRole=roles["build-role"],
    )
    attempt("CodeBuild webhook", lambda: codebuild.create_webhook(projectName="pr-build"))
    source = {
        "name": "source",
        "actionTypeId": {
            "category": "Source",
            "owner": "ThirdParty",
            "provider": "GitHub",
            "version": "1",
        },
        "configuration": {
            "Owner": "example",
            "Repo": "repo",
            "Branch": "main",
            "OAuthToken": "PLANTED-SECRET-3",
        },
        "outputArtifacts": [{"name": "code"}],
    }
    build = {
        "name": "build",
        "actionTypeId": {
            "category": "Build",
            "owner": "AWS",
            "provider": "CodeBuild",
            "version": "1",
        },
        "configuration": {"ProjectName": "pr-build"},
        "inputArtifacts": [{"name": "code"}],
    }
    boto3.client("codepipeline").create_pipeline(
        pipeline={
            "name": "deploy",
            "roleArn": roles["pipeline-role"],
            "artifactStore": {"type": "S3", "location": "good-bucket"},
            "stages": [
                {"name": "Source", "actions": [source]},
                {"name": "Build", "actions": [build]},
            ],
        }
    )


def platform(region: str, account: str, roles: dict[str, str]) -> None:
    """Containers, queues, topics and an API, each once as it should be and once not."""
    everybody = {"Effect": "Allow", "Principal": "*"}

    def shared(action: str, resource: str) -> str:
        statement = {**everybody, "Action": action, "Resource": resource}
        return json.dumps({"Version": "2012-10-17", "Statement": [statement]})

    ecr = boto3.client("ecr")
    attempt(
        "ecr good",
        lambda: ecr.create_repository(
            repositoryName="team/app",
            imageTagMutability="IMMUTABLE",
            imageScanningConfiguration={"scanOnPush": True},
        ),
    )
    attempt("ecr open", lambda: ecr.create_repository(repositoryName="public-tools"))
    attempt(
        "ecr policy",
        lambda: ecr.set_repository_policy(
            repositoryName="public-tools",
            policyText=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [{**everybody, "Action": "ecr:BatchGetImage"}],
                }
            ),
        ),
    )
    sqs, sns = boto3.client("sqs"), boto3.client("sns")
    arn = f"arn:aws:sqs:{region}:{account}:inbox"
    attempt(
        "sqs open",
        lambda: sqs.create_queue(
            QueueName="inbox",
            Attributes={"Policy": shared("sqs:*", arn), "SqsManagedSseEnabled": "false"},
        ),
    )
    attempt(
        "sqs good",
        lambda: sqs.create_queue(QueueName="orders", Attributes={"SqsManagedSseEnabled": "true"}),
    )
    attempt("sns new", lambda: sns.create_topic(Name="alerts"))
    topic = attempt("sns open", lambda: sns.create_topic(Name="news")["TopicArn"])
    attempt(
        "sns policy",
        lambda: sns.set_topic_attributes(
            TopicArn=topic,
            AttributeName="Policy",
            AttributeValue=shared("sns:Publish", topic),
        ),
    )
    ec2 = boto3.client("ec2")
    subnet = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
    ecs = boto3.client("ecs")
    attempt("ecs cluster", lambda: ecs.create_cluster(clusterName="main"))
    attempt(
        "ecs task",
        lambda: ecs.register_task_definition(
            family="web",
            networkMode="awsvpc",
            taskRoleArn=roles["web-role"],
            containerDefinitions=[
                {
                    "name": "app",
                    "image": "app",
                    "memory": 128,
                    "privileged": True,
                    "environment": [{"name": "DB_PASSWORD", "value": "PLANTED-SECRET-4"}],
                }
            ],
        ),
    )
    attempt(
        "ecs service",
        lambda: ecs.create_service(
            cluster="main",
            serviceName="web",
            taskDefinition="web",
            desiredCount=0,
            networkConfiguration={
                "awsvpcConfiguration": {"subnets": [subnet], "assignPublicIp": "ENABLED"}
            },
        ),
    )
    attempt(
        "eks",
        lambda: boto3.client("eks").create_cluster(
            name="main",
            roleArn=roles["web-role"],
            resourcesVpcConfig={
                "subnetIds": [subnet],
                "endpointPublicAccess": True,
                "publicAccessCidrs": ["0.0.0.0/0"],
            },
        ),
    )

    def rest() -> None:
        api = boto3.client("apigateway")
        identifier = api.create_rest_api(name="shop")["id"]
        root = api.get_resources(restApiId=identifier)["items"][0]["id"]
        for verb, kind in (("GET", "NONE"), ("POST", "AWS_IAM")):
            where = {"restApiId": identifier, "resourceId": root, "httpMethod": verb}
            api.put_method(**where, authorizationType=kind)
            api.put_integration(**where, type="MOCK")
        api.create_deployment(restApiId=identifier, stageName="prod")

    def http() -> None:
        api = boto3.client("apigatewayv2")
        identifier = api.create_api(Name="web", ProtocolType="HTTP")["ApiId"]
        api.create_route(ApiId=identifier, RouteKey="GET /open", AuthorizationType="NONE")
        api.create_route(ApiId=identifier, RouteKey="GET /mine", AuthorizationType="AWS_IAM")
        api.create_stage(ApiId=identifier, StageName="live")

    def files() -> None:
        efs = boto3.client("efs")
        for name, encrypted in (("old", False), ("new", True)):
            efs.create_file_system(CreationToken=name, Encrypted=encrypted)

    def acls() -> None:
        vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        for refused, allowed in ((90, 100), (110, 100)):  # The lower number decides.
            acl = ec2.create_network_acl(VpcId=vpc)["NetworkAcl"]["NetworkAclId"]
            rule = {"NetworkAclId": acl, "Egress": False, "CidrBlock": "0.0.0.0/0"}
            ssh = {"Protocol": "6", "PortRange": {"From": 22, "To": 22}}
            ec2.create_network_acl_entry(**rule, **ssh, RuleNumber=refused, RuleAction="deny")
            ec2.create_network_acl_entry(**rule, **ssh, RuleNumber=allowed, RuleAction="allow")

    attempt("efs", files)
    attempt("network acls", acls)
    attempt("rest api", rest)
    attempt("http api", http)


def doors(region: str, account: str, roles: dict[str, str]) -> None:
    """What strangers can copy, read or use. One of each kind is as it should be."""
    ec2, ssm = boto3.client("ec2"), boto3.client("ssm")
    volume = ec2.create_volume(AvailabilityZone=f"{region}a", Size=1, Encrypted=True)["VolumeId"]
    for shared in (True, False):
        copy = ec2.create_snapshot(VolumeId=volume, Description="disk")["SnapshotId"]
        if shared:
            attempt(
                "public snapshot",
                lambda copy=copy: ec2.modify_snapshot_attribute(
                    SnapshotId=copy,
                    Attribute="createVolumePermission",
                    OperationType="add",
                    GroupNames=["all"],
                ),
            )
    content = json.dumps({"schemaVersion": "2.2", "description": "x", "mainSteps": []})
    for name, accounts in (("public-setup", ["all"]), ("own-setup", ["999999999999"])):
        ssm.create_document(Name=name, Content=content, DocumentType="Command")
        attempt(
            f"share {name}",
            lambda name=name, accounts=accounts: ssm.modify_document_permission(
                Name=name, PermissionType="Share", AccountIdsToAdd=accounts
            ),
        )
    pools = boto3.client("cognito-identity")
    for name, guests in (("shop", True), ("members", False)):
        pool = pools.create_identity_pool(
            IdentityPoolName=name, AllowUnauthenticatedIdentities=guests
        )["IdentityPoolId"]
        attempt(
            f"roles of the identity pool {name}",
            lambda pool=pool: pools.set_identity_pool_roles(
                IdentityPoolId=pool, Roles={"unauthenticated": roles["webhook-role"]}
            ),
        )
    front = boto3.client("cloudfront")
    boto3.client("s3").create_bucket(
        Bucket="shop-pages", CreateBucketConfiguration={"LocationConstraint": region}
    )
    for bucket in ("shop-pages", "shop-pages-of-last-year"):
        origin = {
            "Id": "pages",
            "DomainName": f"{bucket}.s3.{region}.amazonaws.com",
            "S3OriginConfig": {"OriginAccessIdentity": ""},
        }
        attempt(
            f"distribution {bucket}",
            lambda origin=origin, bucket=bucket: front.create_distribution(
                DistributionConfig={
                    "CallerReference": bucket,
                    "Comment": "",
                    "Enabled": True,
                    "Origins": {"Quantity": 1, "Items": [origin]},
                    "DefaultCacheBehavior": {
                        "TargetOriginId": "pages",
                        "ViewerProtocolPolicy": "https-only",
                        "MinTTL": 0,
                        "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
                    },
                }
            ),
        )
    sqs = boto3.client("sqs")
    for name, condition in (
        ("uploads-of-anybody", {}),
        ("uploads", {"Condition": {"StringEquals": {"aws:SourceAccount": account}}}),
    ):
        arn = f"arn:aws:sqs:{region}:{account}:{name}"
        policy_text = json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "s3.amazonaws.com"},
                        "Action": "sqs:SendMessage",
                        "Resource": arn,
                        **condition,
                    }
                ],
            }
        )
        sqs.create_queue(QueueName=name, Attributes={"Policy": policy_text})


def agents(region: str, account: str, roles: dict[str, str]) -> None:
    """A gateway for everybody in front of a function, and one that asks who calls."""
    core = boto3.client("bedrock-agentcore-control")
    function = f"arn:aws:lambda:{region}:{account}:function:webhook"
    schema = {
        "inlinePayload": [{"name": "x", "description": "x", "inputSchema": {"type": "object"}}]
    }
    for name, kind in (("tools-for-anybody", "NONE"), ("tools", "AWS_IAM")):

        def create(name: str = name, kind: str = kind) -> None:
            gateway = core.create_gateway(
                name=name, roleArn=roles["report-role"], protocolType="MCP", authorizerType=kind
            )["gatewayId"]
            core.create_gateway_target(
                gatewayIdentifier=gateway,
                name="hook",
                targetConfiguration={
                    "mcp": {"lambda": {"lambdaArn": function, "toolSchema": schema}}
                },
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )

        attempt(f"gateway {name}", create)
    image = f"{account}.dkr.ecr.{region}.amazonaws.com/agent:1"
    attempt(
        "agent",
        lambda: core.create_agent_runtime(
            agentRuntimeName="shop_agent",
            agentRuntimeArtifact={"containerConfiguration": {"containerUri": image}},
            roleArn=roles["report-role"],
            networkConfiguration={"networkMode": "PUBLIC"},
            environmentVariables={"API_KEY": "PLANTED-SECRET-5"},
        ),
    )


def load() -> None:
    """Two weeks of growing load, two points a day."""
    cloudwatch = boto3.client("cloudwatch")
    end = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    webhook, gib = {"FunctionName": "webhook"}, 2**30
    series = [
        ("AWS/Lambda", "Invocations", webhook, lambda day: 1000 + 300 * day),
        ("AWS/Lambda", "Throttles", webhook, lambda day: 200 if day > 10 else 0),
        ("AWS/Lambda", "ConcurrentExecutions", webhook, lambda day: 40 + 4.5 * day),
        ("AWS/Lambda", "Duration", webhook, lambda day: 9000 + 100 * day),
        ("AWS/Lambda", "ConcurrentExecutions", {}, lambda day: 300 + 25 * day),
        *(
            (
                "AWS/DynamoDB",
                "ConsumedReadCapacityUnits",
                {"TableName": name},
                lambda day: (40 + 3 * day) * 900,
            )
            for name in ("orders", "scaled")
        ),
        (
            "AWS/RDS",
            "FreeStorageSpace",
            {"DBInstanceIdentifier": "shop"},
            lambda day: (45 - 2 * day) * gib,
        ),
        ("AWS/EC2", "CPUUtilization", {"AutoScalingGroupName": "web"}, lambda day: 62),
        ("AWS/CodeBuild", "Builds", {"ProjectName": "pr-build"}, lambda day: 5 + day),
        ("AWS/CodeBuild", "QueuedDuration", {"ProjectName": "pr-build"}, lambda day: 10 + 8 * day),
    ]
    for namespace, metric, dimensions, value in series:
        cloudwatch.put_metric_data(
            Namespace=namespace,
            MetricData=[
                {
                    "MetricName": metric,
                    "Dimensions": [
                        {"Name": key, "Value": name} for key, name in dimensions.items()
                    ],
                    "Timestamp": end - timedelta(days=DAYS - day) + timedelta(hours=hour),
                    "Value": float(value(day)),
                }
                for day in range(DAYS)
                for hour in (2, 14)
            ],
        )


def main() -> None:
    endpoint = os.environ.get("AWS_ENDPOINT_URL", "")
    if urlsplit(endpoint).hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("Set AWS_ENDPOINT_URL to an emulator on this computer first.")
    region = boto3.Session().region_name
    if not region or region == "us-east-1":
        raise SystemExit("Set AWS_DEFAULT_REGION to a region other than us-east-1.")
    account = boto3.client("sts").get_caller_identity()["Account"]
    roles = identities(account)
    storage(region)
    workloads(region, roles)
    databases()
    pipelines(roles)
    platform(region, account, roles)
    doors(region, account, roles)
    agents(region, account, roles)
    load()
    print(f"Ready: emulated account {account} in {region}.")
    for item in skipped:
        print(f"Not supported by this emulator: {item}")


if __name__ == "__main__":
    main()
