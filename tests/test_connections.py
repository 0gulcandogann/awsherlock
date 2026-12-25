"""Reading the certificates once must not make AWSherlock trust anybody more than before."""

import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import socket
import ssl
from threading import Thread

import _socket
import pytest

from awsherlock.aws import connections

httpsession = pytest.importorskip("botocore.httpsession")
SDK = httpsession.URLLib3Session._get_ssl_context


@pytest.fixture
def session(monkeypatch):
    monkeypatch.setattr(httpsession.URLLib3Session, "_get_ssl_context", SDK)
    monkeypatch.setattr(connections, "_SHARED", {})
    connections.read_certificates_once()
    return httpsession.URLLib3Session


def context(made):
    return made._manager.connection_pool_kw["ssl_context"]


def test_the_same_file_is_shared_and_still_checked(session):
    first, second = context(session()), context(session())
    assert first is second and first.verify_mode == ssl.CERT_REQUIRED


def test_everything_else_keeps_its_own(session, tmp_path):
    other = tmp_path / "other.pem"
    shared = context(session())
    own = [
        context(session(verify=str(other))),
        context(session(verify=False)),
        context(session(client_cert="client.pem")),
        context(session(proxies_config={"proxy_ca_bundle": "x"})),
    ]
    assert len({id(entry) for entry in [shared, *own]}) == 5


def test_it_is_put_in_once_and_only_where_the_sdk_fits(session, monkeypatch):
    now = session._get_ssl_context
    connections.read_certificates_once()
    assert session._get_ssl_context is now
    monkeypatch.delattr(session, "_get_ssl_context")
    connections.read_certificates_once()
    assert not hasattr(session, "_get_ssl_context")


def test_a_file_is_read_once_and_a_broken_one_fails_every_time(tmp_path):
    class Context:
        read = 0

        def load_verify_locations(self, *where):
            self.read += 1
            if where[0] == "broken":
                raise OSError("broken")

    inner = Context()
    once = connections._reads_once(inner)
    for _ in range(3):
        once.load_verify_locations("good", None, None)
    assert inner.read == 1
    for _ in range(2):
        with pytest.raises(OSError):
            once.load_verify_locations("broken", None, None)
    assert inner.read == 3


def certificate(tmp_path, name, host):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    named = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    made = (
        x509.CertificateBuilder()
        .subject_name(named)
        .issuer_name(named)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([host]), critical=False)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / f"{name}.pem"
    path.write_bytes(
        made.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


@pytest.fixture
def serve(monkeypatch):
    """A server with TLS on this computer. Only for it, tests may connect."""
    monkeypatch.setattr(socket.socket, "connect", _socket.socket.connect)
    running = []

    class Answer(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_):
            pass

    def start(path):
        server = HTTPServer(("127.0.0.1", 0), Answer)
        secured = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        secured.load_cert_chain(path)
        server.socket = secured.wrap_socket(server.socket, server_side=True)
        Thread(target=server.serve_forever, daemon=True).start()
        running.append(server)
        return f"https://127.0.0.1:{server.server_port}/"

    yield start
    for server in running:
        server.shutdown()
        server.server_close()


def ask(made, url):
    from botocore.awsrequest import AWSRequest

    return made.send(AWSRequest("GET", url).prepare()).status_code


def test_only_the_right_server_is_trusted(session, serve, tmp_path):
    here = certificate(tmp_path, "good", _address("127.0.0.1"))
    good = serve(here)
    trusting = session(verify=str(here))
    assert ask(trusting, good) == 200
    assert ask(session(verify=str(here)), good) == 200  # Another client, the same context.
    refused = httpsession.SSLError
    with pytest.raises(refused):  # Nobody vouches for it in the list of the SDK.
        ask(session(), good)
    with pytest.raises(refused):  # The context was used before, and still refuses a stranger.
        ask(trusting, serve(certificate(tmp_path, "stranger", _address("127.0.0.1"))))
    named = certificate(tmp_path, "elsewhere", _address("10.9.8.7"))
    with pytest.raises(refused):  # Trusted, but it is made for another address.
        ask(session(verify=str(named)), serve(named))


def _address(text):
    from cryptography import x509

    return x509.IPAddress(ipaddress.ip_address(text))
