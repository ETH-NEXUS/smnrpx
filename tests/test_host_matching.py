"""Run inside the application image with pytest installed; requires nginx and OpenSSL 3.5+."""

from contextlib import contextmanager
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import time

from box import Box
from jinja2 import Environment, FileSystemLoader
import pytest

from smnrpx.configuration import apply_defaults, find_domain_errors
from smnrpx.domains import get_certificates, get_default_servers
from smnrpx.nginx_runtime import render_smnrp_conf


pytestmark = pytest.mark.skipif(shutil.which("nginx") is None, reason="requires nginx")

REPO = Path(__file__).resolve().parents[1]


def _openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    root = tmp_path_factory.mktemp("pki")
    for ca in ("ca", "other-ca"):
        _openssl(
            "req", "-x509", "-nodes", "-days", "1", "-newkey", "rsa:2048", "-subj", f"/CN={ca}",
            "-keyout", root / f"{ca}.key", "-out", root / f"{ca}.crt",
        )
        client = root / f"{ca}-client"
        _openssl(
            "req", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=client",
            "-keyout", f"{client}.key", "-out", f"{client}.csr",
        )
        _openssl(
            "x509", "-req", "-days", "1", "-in", f"{client}.csr", "-out", f"{client}.crt",
            "-CA", root / f"{ca}.crt", "-CAkey", root / f"{ca}.key", "-CAcreateserial",
        )
    return root


def _free_ports(count: int) -> list[int]:
    sockets = [socket.socket() for _ in range(count)]
    try:
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


@contextmanager
def _nginx(root: Path, pki: Path, domains: dict, nginx: dict | None = None):
    config = {"domains": domains, "nginx": nginx or {}}
    assert find_domain_errors(config) == []
    cfg = apply_defaults(Box(config))
    for host in get_certificates(cfg):
        live = root / "live" / host
        live.mkdir(parents=True)
        shutil.copy(pki / "ca.crt", live / "fullchain.pem")
        shutil.copy(pki / "ca.key", live / "privkey.pem")
    for domain_name in domains:
        web_root = root / "web_root" / domain_name
        web_root.mkdir(parents=True)
        (web_root / "index.html").write_text(f"block {domain_name}", encoding="utf-8")
    challenges = root / "certbot" / ".well-known" / "acme-challenge"
    challenges.mkdir(parents=True)
    (challenges / "token").write_text("challenge", encoding="utf-8")

    env = Environment(loader=FileSystemLoader(str(REPO / "templates")), trim_blocks=True, lstrip_blocks=True)
    rendered = render_smnrp_conf(cfg, env, certrequest=False)
    for source, target in {
        "/etc/letsencrypt/live": root / "live",
        "/etc/letsencrypt/dhparams.pem": REPO / "nginx/dhparams.pem",
        "/web_root": root / "web_root",
        "/var/www/certbot": root / "certbot",
    }.items():
        rendered = rendered.replace(source, str(target))
    config_file = root / "nginx.conf"
    config_file.write_text(
        f"pid {root}/nginx.pid;\nerror_log {root}/error.log;\nevents {{}}\nhttp {{ access_log off;\n{rendered}\n}}\n",
        encoding="utf-8",
    )
    check = subprocess.run(
        ["nginx", "-t", "-p", str(root), "-c", str(config_file)], capture_output=True, text=True
    )
    assert check.returncode == 0, check.stderr
    assert "conflicting server name" not in check.stderr

    process = subprocess.Popen(
        ["nginx", "-p", str(root), "-c", str(config_file), "-g", "daemon off; master_process off;"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    try:
        deadline = time.monotonic() + 5
        for port in {server["port"] for server in get_default_servers(Box({**config, "nginx": {}}))}:
            while True:
                assert process.poll() is None, process.communicate()[1]
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
                    break
                except OSError:
                    assert time.monotonic() < deadline, "nginx did not start"
                    time.sleep(0.02)
        yield
    finally:
        process.terminate()
        process.communicate(timeout=5)


def _tls_context(client: Path | None = None) -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if client:
        context.load_cert_chain(f"{client}.crt", f"{client}.key")
    return context


def _exchange(connection, host: str, path: str) -> tuple[int, str]:
    connection.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    response = b""
    while chunk := connection.recv(65536):
        response += chunk
    return int(response.split()[1]), response.decode()


def _http(port: int, host: str, path: str = "/") -> tuple[int, str]:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        return _exchange(connection, host, path)


def _connect_tls(port: int, context: ssl.SSLContext, sni: str | None, session=None) -> ssl.SSLSocket:
    connection = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        return context.wrap_socket(connection, server_hostname=sni, session=session)
    except ssl.SSLError:
        connection.close()
        raise


def _https(port: int, sni: str | None, host: str, client: Path | None = None) -> tuple[int, str]:
    with _connect_tls(port, _tls_context(client), sni) as tls:
        return _exchange(tls, host, "/")


@pytest.fixture(scope="module")
def virtual_hosts(pki, tmp_path_factory):
    http, https = _free_ports(2)
    ports = {"http": http, "https": https}
    domains = {
        "first.example.org": {"cert": "own", "ports": dict(ports), "sans": ["alias.example.org"]},
        "second.example.org": {"cert": "own", "ports": dict(ports)},
        "relaxed.example.org": {
            "cert": "own",
            "ports": dict(ports),
            "sans": ["*.relaxed.example.org"],
            "allow_host_sni_mismatch": True,
        },
    }
    with _nginx(tmp_path_factory.mktemp("hosts"), pki, domains):
        yield http, https


@pytest.mark.parametrize(
    "host, status",
    [
        ("first.example.org", 301),
        ("alias.example.org", 301),
        ("a.relaxed.example.org", 301),
        ("unknown.example.org", 404),
        ("127.0.0.1", 404),
    ],
)
def test_http_serves_only_known_hosts(virtual_hosts, host, status):
    assert _http(virtual_hosts[0], host)[0] == status


@pytest.mark.parametrize(
    "sni, host, status, block",
    [
        ("first.example.org", "first.example.org", 200, "first.example.org"),
        ("alias.example.org", "alias.example.org", 200, "first.example.org"),
        ("relaxed.example.org", "relaxed.example.org", 200, "relaxed.example.org"),
        ("unknown.example.org", "unknown.example.org", 404, None),
        (None, "127.0.0.1", 404, None),
        # A known TLS server name does not make an unknown host valid.
        ("first.example.org", "unknown.example.org", 404, None),
        ("relaxed.example.org", "unknown.example.org", 404, None),
        # A known host still has to match the TLS server name.
        ("first.example.org", "second.example.org", 421, None),
        ("unknown.example.org", "second.example.org", 421, None),
        # allow_host_sni_mismatch still accepts its own hosts with any TLS server name.
        ("unknown.example.org", "relaxed.example.org", 200, "relaxed.example.org"),
        (None, "a.relaxed.example.org", 200, "relaxed.example.org"),
        ("first.example.org", "a.relaxed.example.org", 200, "relaxed.example.org"),
    ],
)
def test_https_serves_only_known_hosts(virtual_hosts, sni, host, status, block):
    actual, response = _https(virtual_hosts[1], sni, host)

    assert actual == status
    assert ("block " in response) == (block is not None)
    if block:
        assert f"block {block}" in response


def test_first_block_serves_unknown_hosts_if_configured(pki, tmp_path):
    http, https = _free_ports(2)
    domains = {"first.example.org": {"cert": "own", "ports": {"http": http, "https": https}}}
    with _nginx(tmp_path, pki, domains, nginx={"reject_unknown_hosts": False}):
        assert _http(http, "unknown.example.org")[0] == 301
        assert "block first.example.org" in _https(https, "unknown.example.org", "unknown.example.org")[1]


def test_blocks_of_one_host_are_separated_by_port(pki, tmp_path):
    http, https, internal, metrics = _free_ports(4)
    domains = {
        "app.example.org": {"cert": "own", "ports": {"http": http, "https": https}},
        "internal": {"server_name": "app.example.org", "ports": {"https": internal}},
        "metrics": {"server_name": "app.example.org", "disable_https": True, "ports": {"http": metrics}},
    }
    with _nginx(tmp_path, pki, domains):
        assert "block app.example.org" in _https(https, "app.example.org", "app.example.org")[1]
        assert "block internal" in _https(internal, "app.example.org", f"app.example.org:{internal}")[1]
        assert "block metrics" in _http(metrics, f"app.example.org:{metrics}")[1]
        # The key of a block is only a host name if there is no server_name.
        assert _https(internal, "internal", "internal")[0] == 404
        status, response = _http(http, "app.example.org", "/path?a=b")
        assert status == 301
        assert "Location: https://app.example.org/path?a=b" in response


def test_acme_challenge_is_served_on_the_http_port(pki, tmp_path):
    http, https = _free_ports(2)
    ports = {"http": http, "https": https, "exposed_https": 8443}
    with _nginx(tmp_path, pki, {"app.example.org": {"cert": "own", "ports": ports}}):
        status, response = _http(http, "app.example.org", "/.well-known/acme-challenge/token")
        assert status == 200
        assert response.endswith("challenge")
        assert "Location: https://app.example.org:8443/" in _http(http, "app.example.org")[1]


def test_acme_challenge_is_served_for_all_names_of_the_certificate(pki, tmp_path):
    http, https, internal = _free_ports(3)
    domains = {
        "app.example.org": {"cert": "own", "ports": {"http": http, "https": https}},
        # The name is part of the shared certificate, but this block has no http port.
        "internal": {
            "server_name": "app.example.org",
            "sans": ["internal.example.org"],
            "ports": {"https": internal},
        },
    }
    with _nginx(tmp_path, pki, domains):
        assert _http(http, "internal.example.org", "/.well-known/acme-challenge/token")[0] == 200
        assert _http(http, "internal.example.org", "/.well-known/acme-challenge/other")[0] == 404
        assert _http(http, "internal.example.org")[0] == 404


def test_default_server_keeps_the_header_buffers_of_the_blocks(pki, tmp_path):
    (http,) = _free_ports(1)
    ports = {"http": http}
    domains = {
        "small.example.org": {"disable_https": True, "ports": dict(ports)},
        "large.example.org": {"disable_https": True, "ports": dict(ports), "large_client_header_buffers": "4 32k"},
    }
    with _nginx(tmp_path, pki, domains):
        assert _http(http, "large.example.org", f"/?{'a' * 20000}")[0] == 200


@pytest.fixture(scope="module", params=[False, True], ids=["check-sni", "allow-sni-mismatch"])
def mutual_tls(request, pki, tmp_path_factory):
    # The public block shares the port and comes first, which is where a bypass would start.
    http, https = _free_ports(2)
    ports = {"http": http, "https": https}
    domains = {
        "public.example.org": {"cert": "own", "ports": dict(ports)},
        "secure.example.org": {
            "cert": "own",
            "ports": dict(ports),
            "client_ca": str(pki / "ca.crt"),
            "allow_host_sni_mismatch": request.param,
        },
    }
    with _nginx(tmp_path_factory.mktemp("mtls"), pki, domains):
        yield https


@pytest.mark.parametrize("client, status", [(None, 400), ("other-ca-client", 400), ("ca-client", 200)])
def test_client_ca_requires_a_certificate_of_this_ca(mutual_tls, pki, client, status):
    actual, response = _https(
        mutual_tls, "secure.example.org", "secure.example.org", pki / client if client else None
    )

    assert actual == status
    assert ("block secure" in response) == (status == 200)


@pytest.mark.parametrize("sni", ["public.example.org", "unknown.example.org", None])
@pytest.mark.parametrize("client", [None, "ca-client"])
def test_client_ca_cannot_be_bypassed_with_another_tls_server_name(mutual_tls, pki, sni, client):
    status, response = _https(mutual_tls, sni, "secure.example.org", pki / client if client else None)

    assert status in (400, 421)
    assert "block secure" not in response


@pytest.mark.parametrize("first_sni", ["public.example.org", "unknown.example.org"])
def test_client_ca_cannot_be_bypassed_with_a_resumed_session(mutual_tls, first_sni):
    context = _tls_context()
    with _connect_tls(mutual_tls, context, first_sni) as tls:
        _exchange(tls, first_sni, "/")
        session = tls.session
    with _connect_tls(mutual_tls, context, "secure.example.org", session) as tls:
        status, response = _exchange(tls, "secure.example.org", "/")

    assert status == 400
    assert "block secure" not in response


@pytest.mark.parametrize("legacy_first", [False, True])
def test_tls12_stays_limited_to_the_domains_that_allow_it(pki, tmp_path, legacy_first):
    http, https = _free_ports(2)
    ports = {"http": http, "https": https}
    domains = {
        "strict.example.org": {"cert": "own", "ports": dict(ports)},
        "legacy.example.org": {"cert": "own", "ports": dict(ports), "allow_tls1.2": True},
    }
    if legacy_first:
        domains = dict(reversed(domains.items()))
    results = {}
    with _nginx(tmp_path, pki, domains, nginx={"allow_classical_key_exchange": True}):
        for host in domains:
            context = _tls_context()
            context.maximum_version = ssl.TLSVersion.TLSv1_2
            try:
                with _connect_tls(https, context, host) as tls:
                    results[host] = tls.version()
            except ssl.SSLError:
                results[host] = None

    assert results == {"strict.example.org": None, "legacy.example.org": "TLSv1.2"}
