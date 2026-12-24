from pathlib import Path

import pytest
import yamale
from box import Box

from smnrpx import app, configuration, domains
from smnrpx.certificates import compute_certificate_request_hash


def _cfg(blocks: dict, nginx: dict | None = None) -> Box:
    return Box({"domains": blocks, "nginx": nginx or {}})


def _requested_names(cfg: Box) -> dict[str, list[str]]:
    grouped = domains.get_grouped_domains(configuration.apply_defaults(cfg))
    return {group: [spec["domain"] for spec in specs] for group, specs in grouped.items()}


@pytest.fixture
def check_config(monkeypatch):
    schema = yamale.make_schema(str(Path(__file__).resolve().parents[1] / "smnrp_schema.yml"))
    monkeypatch.setattr(configuration.yamale, "make_schema", lambda _: schema)
    return configuration.check_smnrp_config


def test_blocks_of_one_host_share_one_certificate():
    cfg = _cfg(
        {
            "example.org": {"sans": ["www.example.org"]},
            "dmz.example.org": {},
            "internal": {
                "server_name": "dmz.example.org",
                "sans": ["dmz.example.org", "internal.example.org"],
                "ports": {"https": 7443},
            },
        }
    )

    assert domains.get_certificates(cfg)["dmz.example.org"] == {
        "cert": "letsencrypt",
        "sans": ["internal.example.org"],
    }
    assert _requested_names(cfg) == {
        "example.org": ["example.org", "www.example.org", "dmz.example.org", "internal.example.org"]
    }


def test_block_with_server_name_does_not_change_the_certificate_request():
    blocks = {"example.org": {"sans": ["www.example.org"]}, "dmz.example.org": {}}
    internal = {"internal": {"server_name": "dmz.example.org", "ports": {"https": 7443}}}

    before = _requested_names(_cfg(blocks))["example.org"]
    after = _requested_names(_cfg({**blocks, **internal}))["example.org"]

    assert compute_certificate_request_hash(before[0], before[1:]) == compute_certificate_request_hash(
        after[0], after[1:]
    )


def test_certificate_setting_applies_to_all_blocks_of_a_host():
    cfg = _cfg(
        {
            "internal": {"server_name": "app.example.org", "ports": {"https": 7443}},
            "app.example.org": {"cert": "own"},
        }
    )

    assert domains.get_certificates(cfg) == {"app.example.org": {"cert": "own", "sans": []}}
    assert domains.get_grouped_domains(cfg) == {}


def test_http_only_blocks_need_no_certificate():
    cfg = _cfg(
        {
            "app.example.org": {},
            "metrics": {
                "server_name": "app.example.org",
                "sans": ["metrics.example.org"],
                "disable_https": True,
                "ports": {"http": 9090},
            },
        }
    )

    assert _requested_names(cfg) == {"example.org": ["app.example.org"]}


def test_redirects_use_the_server_name():
    cfg = configuration.apply_defaults(
        _cfg({"public": {"server_name": "example.org", "redirect_www": True, "redirect_from": ["example.org"]}})
    )

    assert cfg.domains["public"]["redirect_hosts"] == ["www.example.org"]
    assert cfg.domains["public"]["sans"] == ["www.example.org"]


@pytest.mark.parametrize("order", [1, -1])
def test_only_the_primary_block_listens_on_port_80_by_default(order):
    blocks = {
        "app.example.org": {},
        "internal": {"server_name": "app.example.org", "ports": {"https": 7443}},
        "metrics": {"server_name": "app.example.org", "disable_https": True, "ports": {"http": 9090}},
    }
    listeners = domains.get_listeners(_cfg(dict(list(blocks.items())[::order])))

    assert listeners["app.example.org"] == {
        "host": "app.example.org", "http": 80, "https": 443, "exposed_https": 443,
    }
    assert listeners["internal"] == {
        "host": "app.example.org", "http": None, "https": 7443, "exposed_https": 7443,
    }
    assert listeners["metrics"] == {
        "host": "app.example.org", "http": 9090, "https": None, "exposed_https": None,
    }


def test_first_https_block_is_primary_if_no_key_is_the_host():
    listeners = domains.get_listeners(
        _cfg(
            {
                "public": {"server_name": "app.example.org"},
                "internal": {"server_name": "app.example.org", "ports": {"http": 8080, "https": 7443}},
            }
        )
    )

    assert listeners["public"]["http"] == 80
    assert listeners["internal"]["http"] == 8080
    assert listeners["internal"]["exposed_https"] == 7443


def test_default_servers_cover_every_port_once():
    cfg = _cfg(
        {
            "a.example.org": {},
            "b.example.org": {"allow_tls1.2": True, "large_client_header_buffers": "4 16k"},
            "c.example.org": {"disable_https": True, "ports": {"http": 8080}},
        }
    )

    assert domains.get_default_servers(cfg) == [
        {"port": 80, "certificate": None, "allow_tls12": False, "large_client_header_buffers": "4 8k"},
        {
            "port": 443, "certificate": "a.example.org", "allow_tls12": True,
            "large_client_header_buffers": "4 16k",
        },
        {"port": 8080, "certificate": None, "allow_tls12": False, "large_client_header_buffers": "2 1k"},
    ]


def test_unknown_hosts_can_be_accepted():
    cfg = _cfg({"example.org": {}}, nginx={"reject_unknown_hosts": False})

    assert domains.get_default_servers(cfg) == []


@pytest.mark.parametrize(
    "host, public",
    [
        ("example.org", True),
        ("echo.7f000001.nip.io", True),
        ("xn--bcher-kva.example.com", True),
        ("internal", False),
        ("localhost", False),
        ("foo.local", False),
        ("foo.INTERNAL", False),
        ("dmz.home.arpa", False),
        ("*.example.org", False),
        ("192.168.1.1", False),
        ("under_score.example.org", False),
    ],
)
def test_is_public_domain(host, public):
    assert domains.is_public_domain(host) is public


@pytest.mark.parametrize(
    "blocks, error",
    [
        ({"internal": {}}, "'internal' is not a public domain"),
        ({"internal": {"server_name": "app.local"}}, "'app.local' is not a public domain"),
        (
            {"app.example.org": {}, "internal": {"server_name": "app.example.org"}},
            "port 443 is already used by 'app.example.org'",
        ),
        (
            {"app.example.org": {}, "plain": {"server_name": "app.example.org", "disable_https": True}},
            "port 80 is already used by 'app.example.org'",
        ),
        (
            {
                "app.example.org": {"cert": "own"},
                "internal": {
                    "server_name": "app.example.org", "cert": "self-signed", "ports": {"https": 7443},
                },
            },
            "cert 'self-signed' differs from 'own'",
        ),
        ({"example.org": {"client_ca": "/ca.crt", "disable_https": True}}, "client_ca requires https"),
        # An empty value must not silently disable the client certificate check.
        ({"example.org": {"client_ca": ""}}, "client_ca"),
        ({"example.org": {"client_ca": None}}, "client_ca"),
        ({"example.org": {"server_name": "a b"}}, "server_name"),
        ({"example.org": {"server_name": None}}, "server_name"),
    ],
)
def test_invalid_domain_blocks_stop_the_startup(check_config, capsys, blocks, error):
    with pytest.raises(SystemExit) as exc:
        check_config({"domains": blocks})

    assert exc.value.code == 4
    assert error in capsys.readouterr().out


@pytest.mark.parametrize(
    "blocks",
    [
        {"internal": {"cert": "own"}, "localhost": {"cert": "self-signed"}, "plain": {"disable_https": True}},
        {
            "app.example.org": {"cert": "letsencrypt"},
            "internal": {"server_name": "app.example.org", "client_ca": "/ca.crt", "ports": {"https": 7443}},
            "metrics": {"server_name": "app.example.org", "disable_https": True, "ports": {"http": 9090}},
        },
        # A name without a dot in 'sans' is only left out of the certificate, as before.
        {"app.example.org": {"sans": ["ws"]}},
    ],
)
def test_valid_domain_blocks(check_config, blocks):
    check_config({"domains": blocks, "nginx": {"reject_unknown_hosts": True}})


@pytest.mark.parametrize("server_name", ["${UNSET_HOST}", ""])
def test_block_without_a_resolved_server_name_is_skipped(capsys, server_name):
    config = {"domains": {"example.org": {}, "internal": {"server_name": server_name}}}

    assert list(configuration.drop_unresolved_domains(config)["domains"]) == ["example.org"]
    assert "Skipping domain block 'internal'" in capsys.readouterr().out


def test_self_signed_certificate_is_created_once_per_host(monkeypatch, tmp_path):
    created = []

    class Template:
        def render(self, domain_name, domain):
            created.append((domain_name, domain["sans"]))
            return ""

    monkeypatch.setattr(app, "LIVE", str(tmp_path))
    monkeypatch.setattr(app, "populate_if_not_exists", lambda *_: None)
    monkeypatch.setattr(app.subprocess, "run", lambda *_, **__: None)
    cfg = _cfg(
        {
            "app.example.org": {"cert": "self-signed"},
            "internal": {"server_name": "app.example.org", "sans": ["int.example.org"], "ports": {"https": 7443}},
        }
    )

    app._process_domain_certificates(cfg, Box({"get_template": lambda _: Template()}))

    assert created == [("app.example.org", ["int.example.org"])]
