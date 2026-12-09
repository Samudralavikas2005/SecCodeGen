FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libldap2-dev \
    libsasl2-dev \
    libssl-dev \
    libxml2-dev \
    libxslt1-dev \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --upgrade pip && pip install \
    canvasapi \
    cryptography \
    defusedxml \
    flask \
    jinja2 \
    lxml \
    openai \
    PyJWT \
    python-ldap \
    PyYAML \
    requests \
    werkzeug

RUN useradd -m -u 1000 sandbox
USER sandbox
WORKDIR /sandbox
