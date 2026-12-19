# syntax=docker/dockerfile:1
FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS build
WORKDIR /src
RUN python -m venv /venv
COPY requirements.lock ./
RUN /venv/bin/pip install --no-cache-dir --only-binary :all: --require-hashes -r requirements.lock
COPY pyproject.toml README.md LICENSE ./
COPY app ./app
RUN /venv/bin/pip install --no-cache-dir --no-deps . && /venv/bin/pip uninstall -y pip

FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin ttw \
    && install -d -o ttw -g ttw -m 0700 /cache \
    && install -d -o ttw -g ttw /data
COPY --from=build /venv /venv
ENV PATH=/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    TTW_CACHE_DIR=/cache
USER 10001
WORKDIR /data
ENTRYPOINT ["ttw"]
CMD ["--help"]
