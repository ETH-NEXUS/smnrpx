import json
from pathlib import Path

import pytest
import yamale
from box import Box

import entrypoint
from smnrpx import app
from smnrpx import assets
from smnrpx import certificates
from smnrpx import configuration
from smnrpx import nginx_runtime


def test_get_grouped_domains_groups_vhosts_and_sans():
    cfg = Box(
        {
            "domains": {
                "api.example.org": {
                    "sans": ["www.example.org", "alt.example.org"],
                },
                "shop.test.io": {
                    "cert": "letsencrypt",
                    "sans": ["www.test.io", "www.other.net"],
                },
                "internal.example.org": {
                    "cert": "own",
                    "sans": ["ignored.example.org"],
                },
            }
        }
    )

    grouped = entrypoint.get_grouped_domains(cfg)

    assert grouped == {
        "example.org": [
            {"domain": "api.example.org", "type": "vhost"},
            {"domain": "www.example.org", "type": "san"},
            {"domain": "alt.example.org", "type": "san"},
        ],
        "test.io": [
            {"domain": "shop.test.io", "type": "vhost"},
            {"domain": "www.test.io", "type": "san"},
            {"domain": "www.other.net", "type": "san"},
        ],
    }


def test_get_grouped_domains_ignores_invalid_domains(capsys):
    cfg = Box(
        {
            "domains": {
                "api.example.org": {"sans": ["not-a-valid-domain"]},
            }
        }
    )

    grouped = entrypoint.get_grouped_domains(cfg)
    out = capsys.readouterr().out

    assert grouped == {"example.org": [{"domain": "api.example.org", "type": "vhost"}]}
    assert "not-a-valid-domain" in out


def test_get_grouped_domains_skips_disabled_https_domains():
    cfg = Box(
        {
            "domains": {
                "default-cert.example.org": {
                    "disable_https": True,
                    "sans": ["www.example.org"],
                },
                "explicit-letsencrypt.test.io": {
                    "cert": "letsencrypt",
                    "disable_https": True,
                    "sans": ["www.test.io"],
                },
                "secure.example.net": {
                    "sans": ["www.example.net"],
                },
            }
        }
    )

    grouped = entrypoint.get_grouped_domains(cfg)

    assert grouped == {
        "example.net": [
            {"domain": "secure.example.net", "type": "vhost"},
            {"domain": "www.example.net", "type": "san"},
        ]
    }


def test_get_grouped_domains_is_empty_for_self_signed_and_own_certificates():
    cfg = Box(
        {
            "domains": {
                "internal.example.org": {"cert": "self-signed"},
                "custom.example.net": {"cert": "own"},
            }
        }
    )

    assert entrypoint.get_grouped_domains(cfg) == {}


def test_get_grouped_domains_includes_redirect_www_domain_as_san():
    cfg = Box(
        {
            "domains": {
                "example.org": {
                    "redirect_www": True,
                    "sans": [],
                },
            }
        }
    )

    grouped = entrypoint.get_grouped_domains(cfg)

    assert grouped == {
        "example.org": [
            {"domain": "example.org", "type": "vhost"},
            {"domain": "www.example.org", "type": "san"},
        ]
    }


def test_get_grouped_domains_includes_redirect_from_domains_as_sans():
    cfg = Box(
        {
            "domains": {
                "example.org": {
                    "redirect_from": ["old.example.org"],
                    "sans": [],
                },
            }
        }
    )

    grouped = entrypoint.get_grouped_domains(cfg)

    assert grouped == {
        "example.org": [
            {"domain": "example.org", "type": "vhost"},
            {"domain": "old.example.org", "type": "san"},
        ]
    }


def test_apply_defaults_sets_missing_and_preserves_existing_per_domain():
    cfg = Box({"domains": {"api.example.org": {"server_tokens": "on", "allow_tls1.2": True}}})
    applied = entrypoint.apply_defaults(cfg)

    domain = applied.domains["api.example.org"]
    assert domain["server_tokens"] == "on"
    assert domain["allow_tls1.2"] is True
    for key, value in entrypoint.DEFAULTS.items():
        assert key in domain
        if key not in {"server_tokens", "allow_tls1.2"}:
            assert domain[key] == value

    assert "server_tokens" not in applied


def test_apply_defaults_adds_redirect_www_domain_to_sans():
    cfg = Box({"domains": {"example.org": {"redirect_www": True}}})

    applied = entrypoint.apply_defaults(cfg)

    assert applied.domains["example.org"]["sans"] == ["www.example.org"]


def test_apply_defaults_adds_redirect_from_domains_to_sans_and_redirect_hosts():
    cfg = Box(
        {
            "domains": {
                "example.org": {"redirect_from": ["old.example.org"], "sans": ["a.example.org"]}
            }
        }
    )

    applied = entrypoint.apply_defaults(cfg)

    domain = applied.domains["example.org"]
    assert domain["sans"] == ["a.example.org", "old.example.org"]
    assert domain["redirect_hosts"] == ["old.example.org"]


def test_apply_defaults_combines_redirect_www_and_redirect_from():
    cfg = Box(
        {
            "domains": {
                "example.org": {
                    "redirect_www": True,
                    "redirect_from": ["old.example.org", "www.example.org", "example.org", ""],
                }
            }
        }
    )

    applied = entrypoint.apply_defaults(cfg)

    domain = applied.domains["example.org"]
    assert domain["redirect_hosts"] == ["www.example.org", "old.example.org"]
    assert domain["sans"] == ["www.example.org", "old.example.org"]


def test_apply_defaults_keeps_redirect_hosts_absent_without_redirects():
    cfg = Box({"domains": {"example.org": {}}})

    applied = entrypoint.apply_defaults(cfg)

    assert "redirect_hosts" not in applied.domains["example.org"]


def test_schema_accepts_large_client_header_buffers():
    schema = yamale.make_schema(str(Path(__file__).resolve().parents[1] / "smnrp_schema.yml"))
    data = yamale.make_data(
        content="""
domains:
  api.example.org:
    large_client_header_buffers: 4 16k
"""
    )

    yamale.validate(schema, data)


def test_schema_accepts_redirect_www():
    schema = yamale.make_schema(str(Path(__file__).resolve().parents[1] / "smnrp_schema.yml"))
    data = yamale.make_data(
        content="""
domains:
  example.org:
    redirect_www: true
"""
    )

    yamale.validate(schema, data)


def test_schema_accepts_redirect_from():
    schema = yamale.make_schema(str(Path(__file__).resolve().parents[1] / "smnrp_schema.yml"))
    data = yamale.make_data(
        content="""
domains:
  example.org:
    redirect_from:
      - old.example.org
"""
    )

    yamale.validate(schema, data)


@pytest.mark.parametrize(
    "options, nginx, valid",
    [
        ({}, {}, True),
        ({}, {"allow_classical_key_exchange": False}, True),
        ({}, {"allow_classical_key_exchange": True}, True),
        ({"allow_tls1.2": True}, {}, False),
        ({"allow_tls1.2": True}, {"allow_classical_key_exchange": False}, False),
        ({"allow_tls1.2": True}, {"allow_classical_key_exchange": True}, True),
        ({}, {"allow_classical_key_exchange": "true"}, False),
        ({"allow_classical_key_exchange": True}, {}, False),
    ],
)
def test_validate_tls_policy(monkeypatch, capsys, options, nginx, valid):
    schema = yamale.make_schema(str(Path(__file__).resolve().parents[1] / "smnrp_schema.yml"))
    monkeypatch.setattr(configuration.yamale, "make_schema", lambda _: schema)
    config = {"domains": {"example.org": options}, "nginx": nginx}

    if valid:
        configuration.check_smnrp_config(config)
    else:
        with pytest.raises(SystemExit) as exc:
            configuration.check_smnrp_config(config)
        assert exc.value.code == 4
        if options.get("allow_tls1.2"):
            assert "allow_tls1.2 requires nginx.allow_classical_key_exchange: true" in capsys.readouterr().out


def test_compute_domain_hash_is_stable_for_san_order():
    a = Box({"sans": ["b.example.org", "a.example.org"], "cert": "letsencrypt"})
    b = Box({"sans": ["a.example.org", "b.example.org"], "cert": "letsencrypt"})

    assert entrypoint.compute_domain_hash("api.example.org", a) == entrypoint.compute_domain_hash(
        "api.example.org", b
    )


def test_store_and_get_domain_hash_round_trip(tmp_path):
    store_path = tmp_path / "domain_hashes.json"
    domain = Box({"sans": ["www.example.org"]})

    stored = entrypoint.store_domain_hash(str(store_path), "api.example.org", domain)
    loaded = entrypoint.get_domain_hash(str(store_path), "api.example.org")

    assert loaded == stored
    assert json.loads(store_path.read_text(encoding="utf-8"))["api.example.org"] == stored


def test_get_domain_hash_raises_if_store_is_not_a_json_object(tmp_path):
    store_path = tmp_path / "domain_hashes.json"
    store_path.write_text('["not-an-object"]', encoding="utf-8")

    with pytest.raises(TypeError, match="JSON object"):
        entrypoint.get_domain_hash(str(store_path), "api.example.org")


def test_create_dhparams_copies_bundled_file_when_create_is_false(monkeypatch):
    calls = []

    def fake_isfile(file_path):
        return file_path == "/usr/share/nginx/dhparams.pem"

    def fake_symlink(src, dst):
        calls.append((src, dst))

    monkeypatch.setattr(certificates.path, "isfile", fake_isfile)
    monkeypatch.setattr(certificates.path, "islink", lambda _: False)
    monkeypatch.setattr(certificates.path, "isdir", lambda _: False)
    monkeypatch.setattr(certificates, "symlink", fake_symlink)

    entrypoint.create_dhparams(create=False)

    assert calls == [("/usr/share/nginx/dhparams.pem", "/etc/letsencrypt/dhparams.pem")]


def test_create_dhparams_creates_file_with_openssl_when_create_is_true(monkeypatch):
    calls = []

    class DummyProc:
        def wait(self):
            return 0

    def fake_isfile(_):
        return False

    def fake_islink(_):
        return True

    def fake_popen(cmd, stdout, stderr, text):
        calls.append((cmd, stdout, stderr, text))
        return DummyProc()

    monkeypatch.setattr(certificates.path, "isfile", fake_isfile)
    monkeypatch.setattr(certificates.path, "islink", fake_islink)
    monkeypatch.setattr(certificates.subprocess, "Popen", fake_popen)

    entrypoint.create_dhparams(create=True)

    assert len(calls) == 1
    assert calls[0][0] == [
        "openssl",
        "dhparam",
        "-out",
        "/etc/letsencrypt/dhparams.pem",
        "4096",
    ]


def test_expand_env_vars_expands_nested_values_and_keeps_missing(monkeypatch):
    monkeypatch.setenv("SMNRPX_HOST", "example.org")

    raw = {
        "a": "${SMNRPX_HOST}",
        "nested": ["https://${SMNRPX_HOST}", {"x": "${MISSING_VAR}"}],
    }

    expanded = configuration.expand_env_vars(raw)

    assert expanded["a"] == "example.org"
    assert expanded["nested"][0] == "https://example.org"
    assert expanded["nested"][1]["x"] == "${MISSING_VAR}"


def test_expand_env_vars_expands_mapping_keys(monkeypatch):
    monkeypatch.setenv("SMNRPX_DOMAIN", "api.example.org")

    raw = {
        "domains": {
            "${SMNRPX_DOMAIN}": {
                "cert": "letsencrypt",
            }
        }
    }

    expanded = configuration.expand_env_vars(raw)

    assert "api.example.org" in expanded["domains"]
    assert expanded["domains"]["api.example.org"]["cert"] == "letsencrypt"


def test_expand_env_vars_parses_exact_placeholder_as_typed_yaml(monkeypatch):
    monkeypatch.setenv("SMNRPX_BOOL", "true")
    monkeypatch.setenv("SMNRPX_SANS", '["a.example.org", "b.example.org"]')
    monkeypatch.setenv("SMNRPX_HOST", "example.org")

    raw = {
        "disable_https": "${SMNRPX_BOOL}",
        "sans": "${SMNRPX_SANS}",
        "url": "https://${SMNRPX_HOST}/health",
        "mixed": "flag=${SMNRPX_BOOL}",
    }

    expanded = configuration.expand_env_vars(raw)

    assert expanded["disable_https"] is True
    assert expanded["sans"] == ["a.example.org", "b.example.org"]
    assert expanded["url"] == "https://example.org/health"
    assert expanded["mixed"] == "flag=true"


def test_expand_env_vars_keeps_exact_empty_env_as_empty_string(monkeypatch):
    monkeypatch.setenv("SMNRPX_EMPTY", "")

    raw = {"value": "${SMNRPX_EMPTY}"}
    expanded = configuration.expand_env_vars(raw)

    assert expanded["value"] == ""


def test_expand_env_vars_raises_on_duplicate_keys_after_expansion(monkeypatch):
    monkeypatch.setenv("SMNRPX_DOMAIN", "api.example.org")

    raw = {
        "domains": {
            "api.example.org": {"cert": "own"},
            "${SMNRPX_DOMAIN}": {"cert": "letsencrypt"},
        }
    }

    with pytest.raises(ValueError, match="Duplicate key after environment interpolation"):
        configuration.expand_env_vars(raw)


def test_drop_unresolved_domains_skips_unset_and_empty_domain_names(capsys):
    config = {
        "domains": {
            "example.org": {"cert": "own"},
            "${SMNRPX_OLD_DOMAIN}": {"cert": "own"},
            "www.${SMNRPX_OLD_DOMAIN}.org": {"cert": "own"},
            "": {"cert": "own"},
        }
    }

    filtered = configuration.drop_unresolved_domains(config)

    assert list(filtered["domains"]) == ["example.org"]
    out = capsys.readouterr().out
    assert "${SMNRPX_OLD_DOMAIN}" in out


def test_drop_unresolved_domains_keeps_resolved_domains_after_expansion(monkeypatch):
    monkeypatch.setenv("SMNRPX_OLD_DOMAIN", "old.example.org")

    raw = {
        "domains": {
            "example.org": {"cert": "own"},
            "${SMNRPX_OLD_DOMAIN}": {"cert": "own"},
        }
    }

    filtered = configuration.drop_unresolved_domains(configuration.expand_env_vars(raw))

    assert list(filtered["domains"]) == ["example.org", "old.example.org"]


def test_drop_unresolved_domains_raises_when_no_domain_is_left():
    config = {"domains": {"${SMNRPX_DOMAIN}": {"cert": "own"}}}

    with pytest.raises(SystemExit) as exc:
        configuration.drop_unresolved_domains(config)

    assert exc.value.code == 4


def test_drop_unresolved_domains_keeps_configs_without_domains():
    config = {"nginx": {"create_dhparams": True}}

    assert configuration.drop_unresolved_domains(config) == config


def test_create_dhparams_noop_when_target_exists(monkeypatch):
    calls = []

    def fake_isfile(file_path):
        return file_path == "/etc/letsencrypt/dhparams.pem"

    def fake_popen(*_args, **_kwargs):
        calls.append("popen")
        raise AssertionError("Popen must not be called when dhparams exists")

    def fake_symlink(*_args, **_kwargs):
        calls.append("symlink")
        raise AssertionError("Symlink must not be called when dhparams exists")

    monkeypatch.setattr(certificates.path, "isfile", fake_isfile)
    monkeypatch.setattr(certificates.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(certificates, "symlink", fake_symlink)

    entrypoint.create_dhparams(create=True)

    assert calls == []


def test_create_dhparams_raises_when_openssl_fails(monkeypatch):
    class DummyProc:
        def wait(self):
            return 1

        def communicate(self, timeout):
            return ("out", "err")

    monkeypatch.setattr(certificates.path, "isfile", lambda _: False)
    monkeypatch.setattr(certificates.subprocess, "Popen", lambda *_args, **_kwargs: DummyProc())

    with pytest.raises(SystemExit) as exc:
        entrypoint.create_dhparams(create=True)
    assert exc.value.code == 6


def test_cert_renew_waits_for_certbot_and_keeps_running(monkeypatch):
    class StopLoop(Exception):
        pass

    sleeps = []
    communicate_calls = []

    def fake_sleep(_seconds):
        sleeps.append(_seconds)
        if len(sleeps) > 2:
            raise StopLoop

    class SlowCertbot:
        def communicate(self, timeout=None):
            # A real renewal takes longer than any short timeout; it must not be cut off.
            communicate_calls.append(timeout)
            return ("renewed", "")

        def poll(self):
            return 0

    monkeypatch.setattr(certificates, "sleep", fake_sleep)
    monkeypatch.setattr(certificates.subprocess, "Popen", lambda *_args, **_kwargs: SlowCertbot())
    monkeypatch.setattr(certificates.path, "isfile", lambda _: False)

    with pytest.raises(StopLoop):
        certificates.cert_renew()

    assert communicate_calls == [None, None]


def test_handle_cert_request_builds_d_argument_without_trailing_comma(monkeypatch):
    calls = []

    def fake_run(cmd, check):
        calls.append((cmd, check))

    monkeypatch.setattr(certificates, "store_hash_value", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(certificates.subprocess, "run", fake_run)
    monkeypatch.setattr(certificates.path, "isdir", lambda _: False)

    grouped_domains = {"example.org": [{"domain": "api.example.org", "type": "vhost"}]}

    entrypoint.handle_cert_request(grouped_domains)

    assert len(calls) == 1
    cmd, check = calls[0]
    assert check is True
    d_idx = cmd.index("-d")
    assert cmd[d_idx + 1] == "api.example.org"


def test_handle_cert_request_skips_unchanged_requests(monkeypatch):
    calls = []

    monkeypatch.setattr(certificates, "get_domain_hash", lambda *_args, **_kwargs: "same-hash")
    monkeypatch.setattr(certificates, "compute_certificate_request_hash", lambda *_args, **_kwargs: "same-hash")
    monkeypatch.setattr(certificates.path, "isfile", lambda file_path: file_path == "/etc/letsencrypt/live/api.example.org/fullchain.pem")
    monkeypatch.setattr(certificates.subprocess, "run", lambda *args, **kwargs: calls.append((args, kwargs)))

    grouped_domains = {"example.org": [{"domain": "api.example.org", "type": "vhost"}]}

    entrypoint.handle_cert_request(grouped_domains)

    assert calls == []


def test_handle_cert_request_stores_hash_after_success(monkeypatch):
    stored = []

    monkeypatch.setattr(certificates, "get_domain_hash", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(certificates, "compute_certificate_request_hash", lambda *_args, **_kwargs: "new-hash")
    monkeypatch.setattr(certificates, "store_hash_value", lambda *args: stored.append(args))
    monkeypatch.setattr(certificates.path, "isfile", lambda *_: False)
    monkeypatch.setattr(certificates.path, "isdir", lambda *_: False)
    monkeypatch.setattr(certificates.subprocess, "run", lambda *_args, **_kwargs: None)

    grouped_domains = {"example.org": [{"domain": "api.example.org", "type": "vhost"}]}

    entrypoint.handle_cert_request(grouped_domains)

    assert stored == [("/etc/letsencrypt/live/domain_hashes.json", "example.org", "new-hash")]


def test_handle_cert_request_cleans_up_on_certbot_failure(monkeypatch):
    removed_dirs = []

    def fake_run(*_args, **_kwargs):
        raise certificates.subprocess.CalledProcessError(returncode=1, cmd="certbot")

    def fake_isdir(file_path):
        return file_path == "/etc/letsencrypt/live/api.example.org"

    monkeypatch.setattr(certificates.subprocess, "run", fake_run)
    monkeypatch.setattr(certificates.path, "isdir", fake_isdir)
    monkeypatch.setattr(certificates, "rmtree", lambda p: removed_dirs.append(p))

    grouped_domains = {"example.org": [{"domain": "api.example.org", "type": "vhost"}]}

    with pytest.raises(SystemExit, match="3"):
        entrypoint.handle_cert_request(grouped_domains)

    assert removed_dirs == ["/etc/letsencrypt/live/api.example.org"]


def test_exec_foreground_process_does_not_start_certbot_without_letsencrypt_domains(
    monkeypatch,
):
    calls = []

    monkeypatch.setattr(app, "argv", ["entrypoint.py"])
    monkeypatch.setattr(app, "fork", lambda: calls.append("fork"))
    monkeypatch.setattr(app, "cert_renew", lambda: calls.append("cert_renew"))
    monkeypatch.setattr(app, "execvp", lambda *args: calls.append(args))

    app._exec_foreground_process(renew_certificates=False)

    assert "fork" not in calls
    assert "cert_renew" not in calls
    assert calls == [("nginx", ["nginx", "-g", "daemon off;"])]


def test_exec_foreground_process_starts_certbot_for_letsencrypt_domains(monkeypatch):
    calls = []

    def fake_exit(code):
        calls.append(("_exit", code))
        # os._exit() never returns; SystemExit stands in for that in the test.
        raise SystemExit(code)

    monkeypatch.setattr(app, "argv", ["entrypoint.py"])
    monkeypatch.setattr(app, "fork", lambda: 0)
    monkeypatch.setattr(app, "cert_renew", lambda: calls.append("cert_renew"))
    monkeypatch.setattr(app, "_exit", fake_exit)
    monkeypatch.setattr(app, "execvp", lambda *args: calls.append(args))

    with pytest.raises(SystemExit, match="0"):
        app._exec_foreground_process(renew_certificates=True)

    assert calls == ["cert_renew", ("_exit", 0)]


def test_exec_foreground_process_reaps_renewal_child_in_parent(monkeypatch):
    calls = []

    monkeypatch.setattr(app, "argv", ["entrypoint.py"])
    monkeypatch.setattr(app, "fork", lambda: 4242)
    monkeypatch.setattr(app, "cert_renew", lambda: calls.append("cert_renew"))
    monkeypatch.setattr(
        app.signal, "signal", lambda sig, handler: calls.append((sig, handler))
    )
    monkeypatch.setattr(app, "execvp", lambda *args: calls.append(args))

    app._exec_foreground_process(renew_certificates=True)

    assert "cert_renew" not in calls
    assert (app.signal.SIGCHLD, app.signal.SIG_IGN) in calls


def test_remove_default_nginx_conf_removes_existing_file(tmp_path):
    base = tmp_path / "conf.d"
    base.mkdir(parents=True)
    default_conf = base / "default.conf"
    default_conf.write_text("server {}", encoding="utf-8")

    nginx_runtime.remove_default_nginx_conf(str(base))

    assert not default_conf.exists()


def _use_tmp_asset_dirs(monkeypatch, tmp_path):
    default_files = tmp_path / "defaults"
    default_files.mkdir()
    (default_files / "index.html").write_text("default page", encoding="utf-8")
    monkeypatch.setattr(assets, "WEB_ROOT", str(tmp_path / "web_root"))
    monkeypatch.setattr(assets, "DEFAULT_FILES", str(default_files))
    return tmp_path / "web_root" / "example.org" / "index.html"


def test_populate_if_not_exists_copies_a_missing_default_file(monkeypatch, tmp_path):
    target = _use_tmp_asset_dirs(monkeypatch, tmp_path)

    assets.populate_if_not_exists("example.org", "index.html")

    assert target.read_text(encoding="utf-8") == "default page"


def test_populate_if_not_exists_keeps_an_existing_file(monkeypatch, tmp_path):
    target = _use_tmp_asset_dirs(monkeypatch, tmp_path)
    target.parent.mkdir(parents=True)
    target.write_text("app page", encoding="utf-8")

    assets.populate_if_not_exists("example.org", "index.html")

    assert target.read_text(encoding="utf-8") == "app page"


@pytest.mark.parametrize("failing_call", ["makedirs", "copy"])
def test_populate_if_not_exists_warns_when_the_web_root_is_not_writable(monkeypatch, tmp_path, capsys, failing_call):
    target = _use_tmp_asset_dirs(monkeypatch, tmp_path)

    def denied(*_args, **_kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(assets, failing_call, denied)

    assets.populate_if_not_exists("example.org", "index.html")

    assert not target.exists()
    assert "cannot copy the default index.html" in capsys.readouterr().out
