import re

from box import Box

from smnrpx.constants import DEFAULTS, DOMAIN_REGEX, NON_PUBLIC_SUFFIXES, PUBLIC_DOMAIN_REGEX


def get_host(domain_name: str, domain) -> str:
    # A domain block is identified by its key. The key is also the host name, unless
    # 'server_name' is set, which allows several blocks for the same host.
    return domain.get("server_name") or domain_name


def is_public_domain(host: str) -> bool:
    # Whether Let's Encrypt could issue a certificate, judged by the name alone.
    return bool(PUBLIC_DOMAIN_REGEX.match(host)) and not host.lower().endswith(NON_PUBLIC_SUFFIXES)


def get_www_redirect_domain(domain_name: str, domain) -> str | None:
    if not domain.get("redirect_www", False):
        return None
    if domain_name.startswith("www."):
        return None
    return f"www.{domain_name}"


def get_redirect_hosts(domain_name: str, domain) -> list[str]:
    # Host names that are served by this vhost but answered with a redirect to it,
    # generated from 'redirect_www' and listed in 'redirect_from'.
    redirect_hosts = []
    www_redirect_domain = get_www_redirect_domain(domain_name, domain)
    if www_redirect_domain:
        redirect_hosts.append(www_redirect_domain)

    for redirect_host in domain.get("redirect_from", []) or []:
        if not redirect_host or redirect_host == domain_name:
            continue
        if redirect_host not in redirect_hosts:
            redirect_hosts.append(redirect_host)

    return redirect_hosts


def get_effective_sans(domain_name: str, domain) -> list[str]:
    sans = list(domain.get("sans", []) or [])
    for redirect_host in get_redirect_hosts(domain_name, domain):
        if redirect_host not in sans:
            sans.append(redirect_host)
    return sans


def get_certificates(cfg) -> dict[str, dict]:
    # One certificate per https host: blocks of the same host share it, with the SANs of all of them.
    certificates = {}
    for domain_name, domain in cfg["domains"].items():
        if domain.get("disable_https", False):
            continue
        host = get_host(domain_name, domain)
        sans = get_effective_sans(host, domain)
        if host not in certificates:
            certificates[host] = {"cert": domain.get("cert"), "sans": sans}
            continue
        certificate = certificates[host]
        certificate["cert"] = certificate["cert"] or domain.get("cert")
        for san in sans:
            if san != host and san not in certificate["sans"]:
                certificate["sans"].append(san)

    for certificate in certificates.values():
        certificate["cert"] = certificate["cert"] or "letsencrypt"
    return certificates


def get_listeners(cfg) -> dict[str, dict]:
    # The host and ports of every domain block. A port is None if the block does not listen on it.
    # Only the primary https block of a host redirects from port 80 by default: the one that has
    # the host as its key, otherwise the first one.
    primary_blocks = {}
    for domain_name, domain in cfg["domains"].items():
        host = get_host(domain_name, domain)
        if not domain.get("disable_https", False) and (host not in primary_blocks or domain_name == host):
            primary_blocks[host] = domain_name

    listeners = {}
    for domain_name, domain in cfg["domains"].items():
        host = get_host(domain_name, domain)
        ports = domain.get("ports") or {}
        if domain.get("disable_https", False):
            listeners[domain_name] = {
                "host": host,
                "http": ports.get("http") or 80,
                "https": None,
                "exposed_https": None,
            }
            continue
        is_primary = primary_blocks[host] == domain_name
        https = ports.get("https") or 443
        listeners[domain_name] = {
            "host": host,
            "http": ports.get("http") or (80 if is_primary else None),
            "https": https,
            "exposed_https": ports.get("exposed_https") or (443 if is_primary else https),
        }
    return listeners


def _header_buffer_size(value: str) -> int:
    match = re.fullmatch(r"\s*\d+\s+(\d+)([kKmM]?)\s*", value)
    if not match:
        return 0
    return int(match.group(1)) * {"": 1, "k": 1024, "m": 1024 * 1024}[match.group(2).lower()]


def get_default_servers(cfg) -> list[dict]:
    # One catch-all per port for the hosts that match no domain block. Nginx takes some settings
    # from this server before it knows the host, so it must not be stricter than the blocks on its port.
    if not (cfg.get("nginx") or {}).get("reject_unknown_hosts", True):
        return []

    servers = {}
    for domain_name, listener in get_listeners(cfg).items():
        domain = cfg["domains"][domain_name]
        for scheme in ("http", "https"):
            port = listener[scheme]
            if port is None:
                continue
            server = servers.setdefault(
                port,
                {"port": port, "certificate": None, "allow_tls12": False, "large_client_header_buffers": ""},
            )
            buffers = domain.get("large_client_header_buffers") or DEFAULTS["large_client_header_buffers"]
            if scheme == "https":
                server["certificate"] = server["certificate"] or listener["host"]
                server["allow_tls12"] = server["allow_tls12"] or domain.get("allow_tls1.2", False)
            elif listener["https"]:
                # The http server of an https block only redirects, with the nginx default.
                buffers = "4 8k"
            largest = server["large_client_header_buffers"]
            if not largest or _header_buffer_size(buffers) > _header_buffer_size(largest):
                server["large_client_header_buffers"] = buffers
    return list(servers.values())


def get_grouped_domains(cfg: Box):
    # Collect all LetsEncrypt vhosts and SANs, grouped by main domain.
    cert_domain_specs = []
    grouped_domains = {}
    for host, certificate in get_certificates(cfg).items():
        if certificate["cert"] == "letsencrypt":
            cert_domain_specs.append({"domain": host, "type": "vhost"})
            for san in certificate["sans"]:
                cert_domain_specs.append({"domain": san, "type": "san"})

    main = None
    for domain_spec in cert_domain_specs:
        match = DOMAIN_REGEX.match(domain_spec["domain"])
        if not match:
            print(f"⚠️ '{domain_spec['domain']}' is not a correct domain name, ignoring")
            continue

        if domain_spec["type"] == "vhost":
            main = match.group("main")

        if main is None:
            continue

        if main not in grouped_domains:
            grouped_domains[main] = []

        grouped_domains[main].append(domain_spec)

    return grouped_domains
