# syntax=docker/dockerfile:1
# ---------- build stage ----------
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml README.md ./
COPY src/ ./src/

RUN pip install --no-cache-dir --upgrade pip build \
    && python -m build --wheel --outdir /dist

# ---------- runtime stage ----------
FROM python:3.12-slim AS runtime

# Create an unprivileged user to run the scanner.
RUN groupadd --gid 10001 logsentry \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin logsentry

COPY --from=builder /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl \
    && rm -rf /tmp/*.whl

# Drop privileges; LogSentry only ever reads logs and writes reports.
USER 10001:10001
WORKDIR /data

ENTRYPOINT ["logsentry"]
CMD ["--help"]
