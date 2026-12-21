from pathlib import Path
import re
import subprocess

from box import Box
from jinja2 import Environment, FileSystemLoader
import pytest

from smnrpx.configuration import apply_defaults


def _render_smnrp_conf(
    domains: dict, certrequest: bool = False, with_defaults: bool = False, nginx: dict | None = None
) -> str:
    cfg = Box({"domains": domains})
    if with_defaults:
        cfg = apply_defaults(cfg)
    env = Environment(
        loader=FileSystemLoader(str(Path(__file__).resolve().parents[1] / "templates")),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template("smnrp.conf.j2")
    return template.render(certrequest=certrequest, domains=cfg.domains, nginx=nginx or {})


def _location_block(rendered: str, uri: str) -> str:
    match = re.search(rf"  location {re.escape(uri)} \{{\n(?P<body>.*?)\n  \}}", rendered, re.S)
    assert match is not None
    return match.group("body")


def test_certrequest_skips_disabled_https_domains():
    rendered = _render_smnrp_conf(
        {
            "http-only.example.org": {
                "disable_https": True,
                "sans": [],
                "upstreams": {},
                "locations": [],
            }
        },
        certrequest=True,
    )

    assert "http-only.example.org" not in rendered
    assert "server {" not in rendered


def test_certrequest_mixed_domains_only_renders_https_enabled_domains():
    rendered = _render_smnrp_conf(
        {
            "http-only.example.org": {
                "disable_https": True,
                "sans": [],
                "upstreams": {},
                "locations": [],
            },
            "secure.example.org": {
                "disable_https": False,
                "sans": [],
                "upstreams": {},
                "locations": [],
            },
        },
        certrequest=True,
    )

    assert "http-only.example.org" not in rendered
    assert "server_name secure.example.org;" in rendered
    assert "location /.well-known/acme-challenge/ {" in rendered
    assert rendered.count("server {") == 1


def test_large_client_header_buffers_default_is_rendered():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "sans": [],
            }
        }
    )

    assert "large_client_header_buffers 2 1k;" in rendered


def test_large_client_header_buffers_can_be_configured_per_domain():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "sans": [],
                "large_client_header_buffers": "4 16k",
            }
        }
    )

    assert "large_client_header_buffers 4 16k;" in rendered
    assert "large_client_header_buffers 2 1k;" not in rendered


def test_proxy_auth_request_internal_uri_is_used_directly():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "sans": [],
                "upstreams": {"api": ["api:8000"]},
                "locations": [
                    {
                        "proxy": {
                            "uri": "/",
                            "proto": "http",
                            "upstream": "api",
                            "path": "/",
                            "auth_request": "/auth/check/",
                        }
                    }
                ],
            }
        }
    )

    assert "auth_request /auth/check/;" in rendered
    assert "/__smnrpx_auth_request_proxy_0" not in rendered


def test_proxy_auth_request_external_url_uses_internal_helper_location():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "sans": [],
                "upstreams": {"api": ["api:8000"]},
                "locations": [
                    {
                        "proxy": {
                            "uri": "/",
                            "proto": "http",
                            "upstream": "api",
                            "path": "/",
                            "auth_request": "https://auth.example.org/check",
                        }
                    }
                ],
            }
        }
    )

    assert "location = /__smnrpx_auth_request_proxy_0 {" in rendered
    assert "proxy_pass https://auth.example.org/check;" in rendered
    assert "auth_request /__smnrpx_auth_request_proxy_0;" in rendered
    assert "proxy_pass_request_body off;" in rendered


def test_alias_auth_request_external_url_uses_internal_helper_location():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "sans": [],
                "locations": [
                    {
                        "alias": {
                            "uri": "/files/",
                            "path": "/data/files",
                            "auth_request": "https://auth.example.org/check-files",
                        }
                    }
                ],
            }
        }
    )

    assert "location = /__smnrpx_auth_request_alias_0 {" in rendered
    assert "proxy_pass https://auth.example.org/check-files;" in rendered
    assert "auth_request /__smnrpx_auth_request_alias_0;" in rendered


def test_alias_internal_and_try_files_are_read_from_alias_config():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "sans": [],
                "locations": [
                    {
                        "alias": {
                            "uri": "/media/",
                            "path": "/srv/media",
                            "internal": True,
                            "try_files": True,
                        }
                    }
                ],
            }
        }
    )

    assert "location /media/ {" in rendered
    assert "internal;" in rendered
    assert "alias /srv/media;" in rendered
    assert "try_files $uri $uri/ /index.html;" in rendered


def test_oauth_url_external_applies_auth_request_to_all_locations():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "sans": [],
                "oauth_url": "https://proxy.auth.nexus.ethz.ch/oauth2/",
                "upstreams": {"api": ["api:8000"]},
                "locations": [
                    {
                        "proxy": {
                            "uri": "/",
                            "proto": "http",
                            "upstream": "api",
                            "path": "/",
                        }
                    },
                    {
                        "proxy": {
                            "uri": "/api/",
                            "proto": "http",
                            "upstream": "api",
                            "path": "/",
                        }
                    },
                    {
                        "alias": {
                            "uri": "/files/",
                            "path": "/srv/files",
                        }
                    },
                ],
            }
        }
    )

    assert "location = /__smnrpx_oauth_auth {" in rendered
    assert "proxy_pass https://proxy.auth.nexus.ethz.ch/oauth2/auth;" in rendered
    assert "proxy_set_header Host $http_host;" in rendered
    assert "proxy_set_header X-Real-IP $remote_addr;" in rendered
    assert "proxy_set_header X-Forwarded-Uri $request_uri;" in rendered
    assert "proxy_set_header X-Forwarded-Host $http_host;" in rendered
    assert "location /oauth2/ {" in rendered
    assert "proxy_pass https://proxy.auth.nexus.ethz.ch/oauth2/;" in rendered
    assert (
        "proxy_set_header X-Auth-Request-Redirect $scheme://$http_host$request_uri;"
        in rendered
    )
    assert rendered.count("auth_request /__smnrpx_oauth_auth;") == 3
    assert (
        rendered.count("error_page 401 =302 /oauth2/start?rd=$scheme://$http_host$request_uri;")
        == 3
    )


def test_oauth_url_internal_uses_direct_auth_request_uri():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "sans": [],
                "oauth_url": "/oauth2/",
                "locations": [
                    {
                        "alias": {
                            "uri": "/",
                            "path": "/srv/www",
                        }
                    }
                ],
            }
        }
    )

    assert "auth_request /oauth2/auth;" in rendered
    assert "location = /__smnrpx_oauth_auth {" not in rendered
    assert "location /oauth2/ {" not in rendered
    assert "error_page 401 =302 /oauth2/start?rd=$scheme://$http_host$request_uri;" in rendered


def test_location_auth_request_overrides_global_oauth_url():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "sans": [],
                "oauth_url": "https://proxy.auth.nexus.ethz.ch/oauth2/",
                "upstreams": {"api": ["api:8000"]},
                "locations": [
                    {
                        "proxy": {
                            "uri": "/",
                            "proto": "http",
                            "upstream": "api",
                            "path": "/",
                            "auth_request": "/custom-auth/",
                        }
                    }
                ],
            }
        }
    )

    assert "auth_request /custom-auth/;" in rendered
    assert "auth_request /__smnrpx_oauth_auth;" not in rendered
    assert "error_page 401 =302 /oauth2/start?rd=$scheme://$http_host$request_uri;" not in rendered


def test_allow_tls1_2_enables_tls12_and_tls13():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "sans": [],
                "cert": "self-signed",
                "allow_tls1.2": True,
                "disable_ocsp_stapling": False,
            }
        },
        nginx={"allow_classical_key_exchange": True},
    )

    assert "ssl_protocols TLSv1.2 TLSv1.3;" in rendered
    assert "ssl_protocols TLSv1.3;" not in rendered


@pytest.mark.parametrize("with_defaults", [False, True])
def test_tls_requires_hybrid_key_exchange_by_default(with_defaults):
    rendered = _render_smnrp_conf(
        {"example.org": {"cert": "self-signed"}}, with_defaults=with_defaults
    )

    assert "ssl_protocols TLSv1.3;" in rendered
    assert "ssl_ecdh_curve X25519MLKEM768;" in rendered
    assert "ssl_session_cache shared:le_nginx_SSL_PQ:10m;" in rendered


def test_classical_fallback_applies_to_all_domains_and_keeps_hybrid_preference():
    rendered = _render_smnrp_conf(
        {
            "first.example.org": {"cert": "self-signed"},
            "second.example.org": {"cert": "self-signed"},
        },
        with_defaults=True,
        nginx={"allow_classical_key_exchange": True},
    )

    assert "ssl_ecdh_curve X25519MLKEM768;" not in rendered
    assert rendered.count("ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1:secp384r1;") == 2
    assert rendered.count("ssl_protocols TLSv1.3;") == 2
    assert "ssl_protocols TLSv1.2" not in rendered
    assert "ssl_session_cache shared:le_nginx_SSL:10m;" in rendered


def test_ocsp_stapling_is_enabled_by_default_for_letsencrypt_and_can_be_disabled():
    rendered_default = _render_smnrp_conf(
        {
            "example.org": {
                "sans": [],
                "allow_tls1.2": False,
                "disable_ocsp_stapling": False,
            }
        }
    )
    rendered_disabled = _render_smnrp_conf(
        {
            "example.org": {
                "sans": [],
                "allow_tls1.2": False,
                "disable_ocsp_stapling": True,
            }
        }
    )

    assert "ssl_stapling on;" in rendered_default
    assert "ssl_stapling_verify on;" in rendered_default
    assert "ssl_stapling on;" not in rendered_disabled


def test_host_sni_check_is_rendered_only_in_the_https_server():
    rendered = _render_smnrp_conf({"example.org": {}}, with_defaults=True)
    http_server, https_server = rendered.split("listen 443 ssl;")

    assert "if ($host != $ssl_server_name) {" in https_server
    assert "return 421;" in https_server
    assert "$ssl_server_name" not in http_server
    assert rendered.count("if ($host != $ssl_server_name) {") == 1


def test_host_sni_check_can_be_disabled_per_domain():
    rendered = _render_smnrp_conf(
        {
            "strict.example.org": {},
            "relaxed.example.org": {"allow_host_sni_mismatch": True},
        },
        with_defaults=True,
    )

    assert rendered.count("if ($host != $ssl_server_name) {") == 1
    relaxed = rendered.split("server_name relaxed.example.org;")[-1]
    assert "$ssl_server_name" not in relaxed


def test_host_sni_check_is_not_rendered_without_https():
    rendered_http_only = _render_smnrp_conf(
        {"example.org": {"disable_https": True}}, with_defaults=True
    )
    rendered_certrequest = _render_smnrp_conf(
        {"example.org": {}}, certrequest=True, with_defaults=True
    )

    assert "$ssl_server_name" not in rendered_http_only
    assert "$ssl_server_name" not in rendered_certrequest


def test_host_sni_check_comes_before_redirect_hosts():
    rendered = _render_smnrp_conf(
        {"example.org": {"redirect_www": True}}, with_defaults=True
    )
    https_server = rendered.split("listen 443 ssl;")[1]

    assert https_server.index("if ($host != $ssl_server_name) {") < https_server.index(
        "if ($host = www.example.org) {"
    )


def _assert_security_headers(block):
    for name, value in {
        "Strict-Transport-Security": '"max-age=31536000; includeSubdomains; preload"',
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-Frame-Options": '"SAMEORIGIN"',
        "X-Content-Type-Options": "nosniff",
    }.items():
        assert block.count(f"proxy_hide_header {name};") == 1
        assert block.count(f"add_header {name} ") == 1
        assert f"add_header {name} {value} always;" in block
    assert block.count("proxy_hide_header Cache-Control;") == 1
    assert block.count("add_header Cache-Control ") == 1


def test_server_replaces_security_headers_and_preserves_upstream_cache_policy():
    rendered = _render_smnrp_conf({"example.org": {}})

    _assert_security_headers(rendered)
    assert "map $upstream_http_cache_control $smnrpx_cache_control {" in rendered
    assert 'no-cache="Set-Cookie"' in rendered
    assert "default $upstream_http_cache_control;" in rendered
    assert "add_header Cache-Control $smnrpx_cache_control always;" in rendered
    assert "proxy_hide_header Last-Modified;" not in rendered


@pytest.mark.parametrize("directive", ["proxy_hide_header X-Powered-By", "add_header X-App demo"])
def test_custom_proxy_directives_keep_domain_security_headers(directive):
    proxy = {
        "uri": "/app/",
        "proto": "http",
        "upstream": "app",
        "path": "/",
        "custom": [directive],
    }
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "csp": "default-src 'self'",
                "upstreams": {"app": ["app:8000"]},
                "locations": [{"proxy": proxy}],
            }
        }
    )
    location = _location_block(rendered, "/app/")

    assert f"{directive};" in location
    _assert_security_headers(location)
    assert "proxy_hide_header Content-Security-Policy;" in location
    assert 'add_header Content-Security-Policy "default-src \'self\'" always;' in location
    assert "add_header Cache-Control $smnrpx_cache_control always;" in location


def test_disable_cache_keeps_security_headers_in_location_context():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "sans": [],
                "disable_https": True,
                "upstreams": {"api": ["api:8000"]},
                "locations": [
                    {
                        "proxy": {
                            "uri": "/api/",
                            "proto": "http",
                            "upstream": "api",
                            "path": "/",
                            "disable_cache": True,
                        }
                    }
                ],
            }
        }
    )

    location = _location_block(rendered, "/api/")
    _assert_security_headers(rendered.split("  location /api/ {")[0])
    _assert_security_headers(location)
    assert "proxy_hide_header Content-Security-Policy;" not in location
    assert "proxy_hide_header Last-Modified;" in location
    assert "add_header Last-Modified $date_gmt;" in location
    assert (
        "add_header Cache-Control 'private, no-store, no-cache, must-revalidate, "
        "proxy-revalidate, max-age=0' always;" in location
    )


def test_domain_csp_is_emitted_only_when_defined():
    with_csp = _render_smnrp_conf(
        {
            "example.org": {
                "sans": [],
                "disable_https": True,
                "csp": "default-src 'self'",
            }
        }
    )
    without_csp = _render_smnrp_conf(
        {
            "example.org": {
                "sans": [],
                "disable_https": True,
            }
        }
    )

    assert "proxy_hide_header Content-Security-Policy;" in with_csp
    assert 'add_header Content-Security-Policy "default-src \'self\'" always;' in with_csp
    assert "proxy_hide_header Content-Security-Policy;" not in without_csp
    assert "add_header Content-Security-Policy" not in without_csp


def test_proxy_csp_is_emitted_inside_proxy_location():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "sans": [],
                "disable_https": True,
                "upstreams": {"app": ["app:8000"]},
                "locations": [
                    {
                        "proxy": {
                            "uri": "/app/",
                            "proto": "http",
                            "upstream": "app",
                            "path": "/",
                            "csp": "default-src 'self' https: 'unsafe-inline'",
                        }
                    }
                ],
            }
        }
    )

    location_block = _location_block(rendered, "/app/")

    assert (
        'add_header Content-Security-Policy "default-src \'self\' https: \'unsafe-inline\'" always;'
        in location_block
    )


def test_proxy_csp_overrides_domain_csp_and_preserves_location_security_headers():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "sans": [],
                "disable_https": True,
                "csp": "default-src 'self'",
                "upstreams": {"app": ["app:8000"]},
                "locations": [
                    {
                        "proxy": {
                            "uri": "/app/",
                            "proto": "http",
                            "upstream": "app",
                            "path": "/",
                            "csp": "default-src 'self' https: data: 'unsafe-inline'",
                        }
                    }
                ],
            }
        }
    )

    location_block = _location_block(rendered, "/app/")

    assert rendered.count('add_header Content-Security-Policy "default-src \'self\'" always;') == 1
    assert (
        rendered.count(
            'add_header Content-Security-Policy "default-src \'self\' https: data: \'unsafe-inline\'" always;'
        )
        == 1
    )
    assert 'add_header Content-Security-Policy "default-src \'self\'" always;' not in location_block
    assert (
        'add_header Content-Security-Policy "default-src \'self\' https: data: \'unsafe-inline\'" always;'
        in location_block
    )
    _assert_security_headers(location_block)
    assert "proxy_hide_header Content-Security-Policy;" in location_block
    assert "proxy_hide_header Last-Modified;" not in location_block
    assert "add_header Cache-Control $smnrpx_cache_control always;" in location_block


def test_no_csp_header_is_emitted_without_domain_or_proxy_csp():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "sans": [],
                "disable_https": True,
                "upstreams": {"api": ["api:8000"]},
                "locations": [
                    {
                        "proxy": {
                            "uri": "/api/",
                            "proto": "http",
                            "upstream": "api",
                            "path": "/",
                        }
                    }
                ],
            }
        }
    )

    assert "add_header Content-Security-Policy" not in rendered


def test_absolute_redirect_can_be_disabled_per_domain():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "sans": [],
                "absolute_redirect": False,
            }
        }
    )

    assert "absolute_redirect off;" in rendered
    assert "absolute_redirect on;" not in rendered


def test_absolute_redirect_can_be_enabled_explicitly_per_domain():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "sans": [],
                "absolute_redirect": True,
            }
        }
    )

    assert "absolute_redirect on;" in rendered


def test_redirect_www_adds_generated_server_name_and_https_redirect():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "redirect_www": True,
            }
        },
        with_defaults=True,
    )

    assert "server_name example.org www.example.org;" in rendered
    assert "if ($host = www.example.org) {" in rendered
    assert "return 301 https://example.org$request_uri;" in rendered


def test_redirect_www_uses_exposed_https_port_in_redirect():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "redirect_www": True,
                "ports": {
                    "exposed_https": 8443,
                },
            }
        },
        with_defaults=True,
    )

    assert "return 301 https://example.org:8443$request_uri;" in rendered


def test_redirect_www_uses_http_when_https_is_disabled():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "redirect_www": True,
                "disable_https": True,
            }
        },
        with_defaults=True,
    )

    assert "server_name example.org www.example.org;" in rendered
    assert "return 301 http://example.org$request_uri;" in rendered
    assert "return 301 https://example.org$request_uri;" not in rendered


def test_redirect_from_adds_server_names_and_https_redirects():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "redirect_from": ["old.example.org", "legacy.example.com"],
            }
        },
        with_defaults=True,
    )

    assert "server_name example.org old.example.org legacy.example.com;" in rendered
    assert "if ($host = old.example.org) {" in rendered
    assert "if ($host = legacy.example.com) {" in rendered
    assert rendered.count("if ($host = ") == 2


def test_redirect_from_combines_with_redirect_www():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "redirect_www": True,
                "redirect_from": ["old.example.org"],
            }
        },
        with_defaults=True,
    )

    assert "server_name example.org www.example.org old.example.org;" in rendered
    assert "if ($host = www.example.org) {" in rendered
    assert "if ($host = old.example.org) {" in rendered


def test_redirect_from_uses_http_when_https_is_disabled():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "disable_https": True,
                "redirect_from": ["old.example.org"],
            }
        },
        with_defaults=True,
    )

    assert "server_name example.org old.example.org;" in rendered
    assert "return 301 http://example.org$request_uri;" in rendered
    assert "return 301 https://example.org$request_uri;" not in rendered


def test_redirect_from_uses_exposed_https_port_in_redirect():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "redirect_from": ["old.example.org"],
                "ports": {
                    "exposed_https": 8443,
                },
            }
        },
        with_defaults=True,
    )

    assert "return 301 https://example.org:8443$request_uri;" in rendered


def test_redirect_from_is_not_applied_during_certrequest():
    rendered = _render_smnrp_conf(
        {
            "example.org": {
                "redirect_from": ["old.example.org"],
            }
        },
        certrequest=True,
        with_defaults=True,
    )

    assert "server_name example.org old.example.org;" in rendered
    assert "if ($host = old.example.org) {" not in rendered
    assert "location /.well-known/acme-challenge/ {" in rendered


def _render_csr_conf(domain_name: str, domain: dict) -> str:
    env = Environment(
        loader=FileSystemLoader(str(Path(__file__).resolve().parents[1] / "templates")),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template("csr.conf.j2")
    return template.render(domain_name=domain_name, domain=Box(domain))


def test_csr_numbers_every_alt_name_and_includes_the_common_name():
    rendered = _render_csr_conf(
        "example.org",
        {"sans": ["www.example.org", "old.example.org"]},
    )

    assert "DNS.1 = example.org" in rendered
    assert "DNS.2 = www.example.org" in rendered
    assert "DNS.3 = old.example.org" in rendered


@pytest.mark.parametrize("domain", [{}, {"sans": []}, {"sans": ["www.example.org"]}])
def test_self_signed_certificate_includes_primary_hostname_san(tmp_path, domain):
    config = tmp_path / "csr.conf"
    config.write_text(_render_csr_conf("example.org", domain))
    certificate = tmp_path / "fullchain.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-nodes", "-days", "1",
            "-newkey", "rsa:2048", "-keyout", str(tmp_path / "privkey.pem"),
            "-out", str(certificate), "-config", str(config),
        ],
        check=True,
        capture_output=True,
    )
    result = subprocess.run(
        ["openssl", "x509", "-in", str(certificate), "-noout", "-ext", "subjectAltName"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "DNS:example.org" in result.stdout
    for san in domain.get("sans", []):
        assert f"DNS:{san}" in result.stdout


def test_server_tokens_is_rendered_in_the_http_and_the_https_server():
    rendered = _render_smnrp_conf({"example.org": {}}, with_defaults=True)
    http_server, https_server = rendered.split("listen 443 ssl;")

    assert "server_tokens off;" in http_server
    assert "server_tokens off;" in https_server


def test_server_tokens_is_rendered_in_the_certrequest_server():
    rendered = _render_smnrp_conf({"example.org": {}}, certrequest=True, with_defaults=True)

    assert rendered.count("server_tokens off;") == 1


def test_server_tokens_is_rendered_once_without_https():
    rendered = _render_smnrp_conf({"example.org": {"disable_https": True}}, with_defaults=True)

    assert rendered.count("server_tokens off;") == 1


def _render_nginx_conf(modules: list | None = None, nginx: dict | None = None) -> str:
    env = Environment(
        loader=FileSystemLoader(str(Path(__file__).resolve().parents[1] / "templates")),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template("nginx.conf.j2")
    return template.render(modules=modules, nginx=nginx)


def test_nginx_conf_disables_server_tokens_in_http_block():
    rendered = _render_nginx_conf()
    http_block = rendered.split("http {", 1)[1]

    assert "server_tokens off;" in http_block
    assert http_block.index("server_tokens off;") < http_block.index("include /etc/nginx/conf.d/*.conf;")
