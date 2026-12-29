"""Read the list of trusted certificates once instead of for every connection.

The AWS SDK reads the same file again for each new connection. With OpenSSL 3.0 that takes a third of
a second of computing time, so a scan with thirty connections kept several processors busy for its
whole duration. Nothing about the checking changes: every connection still verifies the certificate
and the name of the server, against the same list as before.
"""

import ssl
from threading import Lock
from typing import Any

_LOCK = Lock()
_SHARED: dict[object, ssl.SSLContext] = {}


def _reads_once(context: ssl.SSLContext) -> ssl.SSLContext:
    read, done, lock = context.load_verify_locations, set(), Lock()

    def load_verify_locations(cafile: Any = None, capath: Any = None, cadata: Any = None) -> None:
        key = cafile, capath, cadata
        with lock:
            if key not in done:
                read(cafile, capath, cadata)
                done.add(key)  # Not after a failure: then the next connection has to fail too.

    context.load_verify_locations = load_verify_locations  # type: ignore[method-assign]
    return context


def read_certificates_once() -> None:
    """Clients that trust the same file share it. All others keep what the SDK gives them."""
    from botocore import httpsession

    session = httpsession.URLLib3Session
    original = getattr(session, "_get_ssl_context", None)
    if original is None or getattr(original, "reads_once", False):
        return  # Done already, or this SDK works in another way and is left alone.

    def _get_ssl_context(self: Any) -> ssl.SSLContext:
        verify = getattr(self, "_verify", None)
        proxy = getattr(self, "_proxy_config", None)
        # A certificate of the client or no checking would change the shared one for everybody.
        if not verify or getattr(self, "_cert_file", True) or getattr(proxy, "settings", True):
            return original(self)
        trusted = httpsession.get_cert_path(verify)
        with _LOCK:
            if trusted not in _SHARED:
                _SHARED[trusted] = _reads_once(original(self))
            return _SHARED[trusted]

    _get_ssl_context.reads_once = True  # type: ignore[attr-defined]
    session._get_ssl_context = _get_ssl_context
