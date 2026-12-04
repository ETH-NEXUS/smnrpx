# Base image pinned by digest; OS packages are updated during each build.
# The tag fixes only the major version (nginx 1.x); the digest pins the exact
# image. Dependabot keeps the digest fresh as 1.x minor/patch releases land
# (see .github/dependabot.yml and the README).
FROM nginx:1@sha256:6a3df739b6312289e87d70947d900669c1b3087474ece5814b9c01bbf2e6dde3 AS base

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
  PIP_NO_CACHE_DIR=1 \
  PYTHONUNBUFFERED=1

# All following commands are done as root
USER root

# Define a volume for /etc/letsencrypt
# to make sure the requested certificates
# are persistent
VOLUME /etc/letsencrypt

# Upgrade OS packages, install requirements, and clean apt metadata in the same layer.
#   apache2-utils -> htpasswd (basic-auth files)
#   certbot       -> Let's Encrypt certificate requests/renewals (webroot)
#   python3/pip   -> run the smnrpx entrypoint
# (openssl for dhparams/self-signed certs is already provided by the base image)
RUN apt-get update \
  && apt-get upgrade -y \
  && apt-get install -y --no-install-recommends \
    apache2-utils \
    certbot \
    python3 \
    python3-pip \
  && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /tmp/* /var/tmp/*

# Fail the build if nginx's linked TLS library cannot enforce hybrid key exchange.
RUN printf '%s\n' 'events {}' \
    'http { server { listen 127.0.0.1:9443 ssl; ssl_reject_handshake on; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768; } }' \
    > /tmp/pqc-check.conf \
  && nginx -t -c /tmp/pqc-check.conf \
  && rm /tmp/pqc-check.conf

# Create runtime directories
RUN mkdir -p \
  /etc/letsencrypt \
  /usr/share/nginx/html/error \
  /var/lib/letsencrypt \
  /var/log/nginx \
  /var/www/certbot \
  /web_root

# Copy an initial index html to the webroot
# normaly you would mount a directory
# to the webroot what will shadow this default
COPY ./nginx/index.html /usr/share/nginx/index.html
COPY ./nginx/background.jpg /usr/share/nginx/background.jpg
COPY ./nginx/favicon.ico /usr/share/nginx/favicon.ico
COPY ./nginx/dhparams.pem /usr/share/nginx/dhparams.pem

# Copy the errorpages
COPY ./nginx/errorpages/* /usr/share/nginx/html/error/.

# Install python dependencies
COPY ./pyproject.toml /tmp/smnrpx/pyproject.toml
RUN pip install --break-system-packages --prefer-binary --root-user-action ignore /tmp/smnrpx \
  && rm -rf /tmp/smnrpx /root/.cache/pip

# Create an smnrp user and group
RUN groupadd --gid 1000 smnrp \
  && useradd --uid 1000 --gid 1000 -m smnrp

# Copy the entrypoint
COPY ./entrypoint.py /entrypoint.py
COPY ./smnrpx /smnrpx
COPY ./smnrp_reset /smnrp_reset
COPY ./templates /templates
COPY ./smnrp_schema.yml /smnrp_schema.yml
RUN echo "" > /etc/nginx/nginx.conf
RUN chmod 755 /entrypoint.py /smnrp_reset

# let the smnrp user own the needed files and dirs
RUN chown -R smnrp:smnrp \
  /entrypoint.py \
  /smnrpx \
  /smnrp_reset \
  /etc/nginx/conf.d \
  /etc/nginx/nginx.conf \
  /var/cache/nginx \
  /var/lib/letsencrypt \
  /var/www \
  /etc/letsencrypt \
  /web_root \
  /var/log \
  /run

# Execute as user smnrp
USER smnrp

# Start the entrypoint
ENTRYPOINT [ "/entrypoint.py" ]

# Variant for host networking, where the host's privileged-port restrictions
# apply. The regular image intentionally remains unchanged.
FROM base AS net-bind

USER root
RUN apt-get update \
  && apt-get install -y --no-install-recommends libcap2-bin \
  && setcap 'cap_net_bind_service=+ep' /usr/sbin/nginx \
  && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /tmp/* /var/tmp/*
USER smnrp

# Keep an unprivileged, capability-free image as the default build target.
FROM base AS standard
