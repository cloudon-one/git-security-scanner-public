FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b AS python
# The scanner only imports the standard library. Omit pip and package installers.
RUN rm -rf /usr/local/lib/python*/site-packages /usr/local/lib/python*/ensurepip /usr/local/bin/pip*

FROM alpine/git@sha256:9715cfe170c5ace9f686bf65e325bca30296b8ad7ba20a910e4db2df17a224d5 AS runtime
# Keep Git, certificates and their signed Alpine packages. No shell is needed at runtime.
RUN mkdir -p /reports && chown 1000:1000 /reports \
    && apk add --no-cache --no-network ca-certificates-bundle git alpine-release \
    && apk del --no-network alpine-baselayout apk-tools busybox git-lfs gpg less \
       musl-utils openssh patch perl tig

FROM scratch
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/cloudon-one/git-security-scanner-public" \
      org.opencontainers.image.version="3.0.0"
COPY --from=runtime / /
COPY --from=python /usr/local/ /usr/local/
COPY --chmod=755 .tools/${TARGETARCH}/gitleaks .tools/${TARGETARCH}/trivy /usr/local/bin/
WORKDIR /app
# The runtime package cleanup removes /tmp. Empty COPY sources can lose its permissions.
RUN ["/usr/local/bin/python3", "-I", "-c", "import os; os.makedirs('/tmp', exist_ok=True); os.chmod('/tmp', 0o1777)"]
COPY --chmod=644 git-audit-script.py gitleaks.toml /app/
ENV HOME=/tmp REPO_PATH=/scan REPORTS_DIR=/reports PATH=/usr/local/bin:/usr/bin:/bin
USER 1000:1000
HEALTHCHECK --interval=60s --timeout=10s CMD ["/usr/local/bin/python3", "-I", "-c", "import subprocess; subprocess.run(['gitleaks','version'],check=True); subprocess.run(['trivy','version'],check=True)"]
ENTRYPOINT ["/usr/local/bin/python3", "-I", "/app/git-audit-script.py"]
CMD ["all"]
