FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/cloudon-one/git-security-scanner-public" \
      org.opencontainers.image.version="3.0.0"
RUN apk upgrade --no-cache && apk add --no-cache git python3 ca-certificates \
    && mkdir /reports && chown 1000:1000 /reports
COPY --chmod=755 .tools/${TARGETARCH}/gitleaks .tools/${TARGETARCH}/trivy /usr/local/bin/
COPY --chmod=644 git-audit-script.py gitleaks.toml /app/
COPY --chmod=755 run_scans.sh /app/
ENV HOME=/tmp REPO_PATH=/scan REPORTS_DIR=/reports
USER 1000:1000
WORKDIR /app
ENTRYPOINT ["/app/run_scans.sh"]
CMD ["all"]
