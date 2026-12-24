"""Account metadata and the shared AWS session for a scan."""

from __future__ import annotations

from dataclasses import dataclass, field
from threading import RLock
from typing import TYPE_CHECKING, Any

from awsherlock.measurement import ScanMeasurements
from awsherlock.identity_config import IdentityOptions

if TYPE_CHECKING:
    from boto3.session import Session
    from botocore.client import BaseClient
    from botocore.config import Config

# Contexts of several regions share one session, and boto3 sessions are not thread-safe.
_SESSION_LOCK = RLock()


@dataclass(frozen=True)
class ScanContext:
    """In-memory context; the session must not be included in reports."""

    account_id: str
    caller_arn: str
    partition: str
    profile: str | None
    region: str | None
    session: Session = field(repr=False, compare=False)
    client_config: Config | None = field(default=None, repr=False, compare=False)
    identity_options: IdentityOptions | None = field(default=None, repr=False, compare=False)
    measurements: ScanMeasurements | None = field(default=None, repr=False, compare=False)
    trail_status_cache: dict[tuple[str, str, str, str], dict[str, bool]] | None = field(
        default=None, repr=False, compare=False
    )
    trail_selector_cache: dict[tuple[str, str, str, str], dict] | None = field(
        default=None, repr=False, compare=False
    )
    _clients: dict[tuple[str, tuple[tuple[str, object], ...]], BaseClient] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )
    _client_lock: Any = field(default_factory=RLock, init=False, repr=False, compare=False)

    def client(self, service_name: str, **options: object) -> BaseClient:
        """Use the authenticated session with scan-specific request configuration."""
        if self.client_config is not None:
            options.setdefault("config", self.client_config)
        key = (service_name, tuple(sorted(options.items())))
        with self._client_lock:
            client = self._clients.get(key)
            if client is None:
                with _SESSION_LOCK:
                    client = self.session.client(service_name, **options)
                if self.measurements is not None:
                    self.measurements.instrument(client, self.account_id, self.caller_arn)
                self._clients[key] = client
            return client
