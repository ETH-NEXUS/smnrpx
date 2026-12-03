"""Run inside the application image with pytest installed; requires nginx and OpenSSL 3.5+."""

from pathlib import Path
import shutil
import socket
import subprocess
import time

from box import Box
from jinja2 import Environment, FileSystemLoader
import pytest

from smnrpx import app
from smnrpx.configuration import apply_defaults


pytestmark = pytest.mark.skipif(shutil.which("nginx") is None, reason="requires nginx")


@pytest.fixture(scope="module", params=[("RSA", False), ("EC", False), ("RSA", True), ("EC", True)])
def tls_server(request, tmp_path_factory):
    key_type, allow_classical = request.param
    root = tmp_path_factory.mktemp("tls")
    certificate = root / "fullchain.pem"
    key = root / "privkey.pem"
    key_args = ["-newkey", "rsa:2048"] if key_type == "RSA" else [
        "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"
    ]
    subprocess.run(
        ["openssl", "req", "-x509", "-nodes", "-days", "1", *key_args,
         "-subj", "/CN=first.example.org", "-keyout", str(key), "-out", str(certificate)],
        check=True, capture_output=True,
    )
    with socket.socket() as http_socket, socket.socket() as https_socket:
        http_socket.bind(("127.0.0.1", 0))
        https_socket.bind(("127.0.0.1", 0))
        http_port = http_socket.getsockname()[1]
        https_port = https_socket.getsockname()[1]

    # Verify the same policy on both the default and a subsequent SNI virtual host.
    domains = {"first.example.org": {}, "second.example.org": {}}
    for domain in domains.values():
        domain.update({
            "cert": "self-signed", "ports": {"http": http_port, "https": https_port},
            "allow_tls1.2": allow_classical,
        })
    cfg = apply_defaults(Box({"domains": domains, "nginx": {"allow_classical_key_exchange": allow_classical}}))
    env = Environment(
        loader=FileSystemLoader(str(Path(__file__).resolve().parents[1] / "templates")),
        trim_blocks=True, lstrip_blocks=True,
    )
    rendered_path = root / "smnrp.conf"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(app, "SMNRP_NGINX_CONFIG", str(rendered_path))
        app._render_final_smnrp_conf(cfg, env)
    rendered = rendered_path.read_text(encoding="utf-8")
    for name in domains:
        rendered = rendered.replace(f"/etc/letsencrypt/live/{name}/fullchain.pem", str(certificate))
        rendered = rendered.replace(f"/etc/letsencrypt/live/{name}/privkey.pem", str(key))
    rendered = rendered.replace(
        "/etc/letsencrypt/dhparams.pem",
        str(Path(__file__).resolve().parents[1] / "nginx/dhparams.pem"),
    )
    config = root / "nginx.conf"
    config.write_text(
        f"pid {root}/nginx.pid;\nerror_log {root}/error.log;\n"
        "events {}\nhttp { access_log off;\n" + rendered + "\n}\n",
        encoding="utf-8",
    )
    subprocess.run(["nginx", "-t", "-p", str(root), "-c", str(config)], check=True, capture_output=True)
    process = subprocess.Popen(
        ["nginx", "-p", str(root), "-c", str(config), "-g", "daemon off; master_process off;"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    try:
        deadline = time.monotonic() + 5
        while True:
            assert process.poll() is None, process.communicate()[1]
            try:
                with socket.create_connection(("127.0.0.1", https_port), timeout=0.1):
                    break
            except OSError:
                if time.monotonic() >= deadline:
                    pytest.fail("nginx did not start")
                time.sleep(0.05)
        yield https_port, allow_classical, key_type
    finally:
        process.terminate()
        process.communicate(timeout=5)


@pytest.mark.parametrize("hostname", ["first", "second"])
@pytest.mark.parametrize(
    "protocol, groups, classical, negotiated",
    [
        ("tls1_3", "X25519MLKEM768", False, "X25519MLKEM768"),
        ("tls1_3", "X25519", True, "X25519"),
        ("tls1_3", "prime256v1", True, "prime256v1"),
        ("tls1_2", "X25519:prime256v1", True, "X25519"),
        # A classical initial key share must not prevent a hybrid retry.
        ("tls1_3", "*X25519:X25519MLKEM768", False, "X25519MLKEM768"),
    ],
)
def test_tls_key_exchange_policy(tls_server, hostname, protocol, groups, classical, negotiated):
    port, allow_classical, _ = tls_server
    succeeds = not classical or allow_classical
    result = subprocess.run(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
         "-servername", f"{hostname}.example.org", f"-{protocol}", "-groups", groups, "-brief"],
        input="", capture_output=True, text=True, timeout=5,
    )
    assert (result.returncode == 0) == succeeds, result.stderr
    if succeeds:
        assert negotiated in result.stderr, result.stderr


def test_tls12_dhe_requires_classical_opt_in(tls_server):
    port, allow_classical, key_type = tls_server
    result = subprocess.run(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
         "-servername", "second.example.org", "-tls1_2", "-cipher", "DHE-RSA-AES256-GCM-SHA384"],
        input="", capture_output=True, text=True, timeout=5,
    )
    assert (result.returncode == 0) == (allow_classical and key_type == "RSA"), result.stderr
