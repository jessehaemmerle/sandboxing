# syntax=docker/dockerfile:1
#
# Two images from one file:
#   gateway   the web application users talk to (no file parsing, tiny)
#   analyzer  everything that touches untrusted files (no network at runtime)

FROM python:3.13-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin app
WORKDIR /opt/mailsandbox


FROM base AS gateway
COPY pyproject.toml ./
COPY mailsandbox ./mailsandbox
RUN pip install . && install -d -o app -g app -m 700 /data
ENV DATA_DIR=/data
VOLUME /data
USER app
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/static/style.css', timeout=3).status == 200 else 1)"]
# No access log: the service is anonymous, so neither client addresses nor
# the ids of analyses (which act as their access keys) are written anywhere.
CMD ["uvicorn", "mailsandbox.gateway.app:app_factory", "--factory", "--host", "0.0.0.0", "--port", "8080", "--no-server-header", "--no-access-log"]


FROM base AS analyzer
# Poppler renders PDFs, LibreOffice renders Office documents – both only ever
# run inside the per-upload job, in a container without network access.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      poppler-utils \
      libreoffice-writer-nogui libreoffice-calc-nogui libreoffice-impress-nogui \
      fonts-dejavu-core fonts-liberation \
 && rm -rf /var/lib/apt/lists/*
# The code comes after the system packages, so a code change does not make
# Docker download LibreOffice again.
COPY pyproject.toml ./
COPY mailsandbox ./mailsandbox
RUN pip install '.[analyzer]' && install -d -o app -g app -m 700 /work
# SANDBOX_NETWORK_ISOLATED is deliberately NOT set here: only the deployment
# (docker-compose.yml) knows whether this container really has no network.
ENV WORK_DIR=/work
USER app
EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8081/health', timeout=8).status == 200 else 1)"]
CMD ["uvicorn", "mailsandbox.analyzer_service:app", "--host", "0.0.0.0", "--port", "8081", "--no-server-header", "--no-access-log"]
