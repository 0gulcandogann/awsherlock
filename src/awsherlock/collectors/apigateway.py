"""API Gateway: routes without authorization and stages without an access log.

REST APIs and the newer HTTP and WebSocket APIs are two services of AWS with one name.
"""

from collections.abc import Iterator
from typing import Any

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    collect_fact,
    error_message,
    items,
    read_region,
    text_field,
)
from awsherlock.models import Resource

_AT_ONCE = 3  # AWS allows only a few of these requests a second.


def _rest_routes(client: Any, api: dict) -> list[str]:
    routes = []
    pages = client.get_paginator("get_resources").paginate(restApiId=api["id"], embed=["methods"])
    for page in pages:
        for entry in items(page, "items"):
            methods = entry.get("resourceMethods") or {}
            if not isinstance(methods, dict):
                raise InvalidResponse()
            for verb, method in methods.items():
                if not isinstance(method, dict):
                    raise InvalidResponse()
                # Browsers ask with OPTIONS before a request and send no sign-in with it.
                if (
                    verb != "OPTIONS"
                    and text_field(method.get("authorizationType")) == "NONE"
                    and method.get("apiKeyRequired") is not True
                ):
                    routes.append(f"{verb} {text_field(entry.get('path'))}")
    return sorted(routes)


def _is_guarded(api: dict) -> bool:
    """Private APIs answer only in a VPC, and a resource policy may refuse everybody else."""
    kinds = (api.get("endpointConfiguration") or {}).get("types") or []
    return "PRIVATE" in kinds or bool(api.get("policy"))


def _http_routes(client: Any, api: dict) -> list[str]:
    routes = []
    for page in client.get_paginator("get_routes").paginate(ApiId=api["ApiId"]):
        for route in items(page, "Items"):
            key = text_field(route.get("RouteKey"))
            if api.get("ProtocolType") == "WEBSOCKET" and key != "$connect":
                continue  # Only the first message of a connection can be authorized.
            if (
                route.get("AuthorizationType", "NONE") == "NONE"
                and route.get("ApiKeyRequired") is not True
            ):
                routes.append(key)
    return sorted(routes)


def _read_api(
    context: ScanContext, name: str, identifier: str, kind: str, stages: Any, routes: Any
) -> CollectionResult:
    """Stages gives the name of each stage and whether it writes an access log."""
    api = Resource(
        service="apigateway",
        resource_type="api",
        account_id=context.account_id,
        region=context.region,
        resource_id=f"{name}/{identifier}",  # Names are not unique.
        resource_arn=f"arn:{context.partition}:apigateway:{context.region}::/{kind}/{identifier}",
    )
    result, deployed = CollectionResult([api]), True

    def unlogged() -> list[str]:
        nonlocal deployed
        logged = stages()
        deployed = bool(logged)
        return sorted(stage for stage, log in logged.items() if not log)

    collect_fact(result, api, "unlogged_stages", "GetStages", unlogged)
    # Without a stage nobody can call the API.
    collect_fact(result, api, "open_routes", "GetRoutes", lambda: routes() if deployed else [])
    return result


def _rest(context: ScanContext) -> CollectionResult:
    def listed(client: Any) -> Iterator[Any]:
        for page in client.get_paginator("get_rest_apis").paginate():
            yield from items(page, "items")

    def read(client: Any, api: Any) -> CollectionResult:
        try:
            if not isinstance(api, dict):
                raise InvalidResponse()
            identifier, name = text_field(api.get("id")), text_field(api.get("name"))
        except AWS_ERRORS as error:
            return CollectionResult(issues=[CollectionIssue(None, "GetApis", error_message(error))])

        def stages() -> dict[str, bool]:
            response = client.get_stages(restApiId=identifier)
            if not isinstance(response, dict):
                raise InvalidResponse()
            return {
                text_field(stage.get("stageName")): bool(
                    (stage.get("accessLogSettings") or {}).get("destinationArn")
                )
                for stage in response.get("item") or []
            }

        return _read_api(
            context,
            name,
            identifier,
            "restapis",
            stages,
            lambda: [] if _is_guarded(api) else _rest_routes(client, api),
        )

    return read_region(
        context, "apigateway", "API Gateway", "GetApis", listed, read, at_once=_AT_ONCE
    )


def _http(context: ScanContext) -> CollectionResult:
    def listed(client: Any) -> Iterator[Any]:
        for page in client.get_paginator("get_apis").paginate():
            yield from items(page, "Items")

    def read(client: Any, api: Any) -> CollectionResult:
        try:
            if not isinstance(api, dict):
                raise InvalidResponse()
            identifier, name = text_field(api.get("ApiId")), text_field(api.get("Name"))
        except AWS_ERRORS as error:
            return CollectionResult(issues=[CollectionIssue(None, "GetApis", error_message(error))])

        def stages() -> dict[str, bool]:
            pages = client.get_paginator("get_stages").paginate(ApiId=identifier)
            return {
                text_field(stage.get("StageName")): bool(
                    (stage.get("AccessLogSettings") or {}).get("DestinationArn")
                )
                for page in pages
                for stage in items(page, "Items")
            }

        return _read_api(
            context, name, identifier, "apis", stages, lambda: _http_routes(client, api)
        )

    return read_region(
        context, "apigatewayv2", "API Gateway", "GetApis", listed, read, at_once=_AT_ONCE
    )


def collect_apigateway(context: ScanContext) -> CollectionResult:
    result = _rest(context)
    if context.region is not None:
        result.add(_http(context))
    return result
