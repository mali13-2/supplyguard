# SupplyGuard dynamic-analysis sandbox.
# Installs ONE package with no network, as an unprivileged user, on a
# read-only file system, and records system calls with strace.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends strace nodejs npm \
 && rm -rf /var/lib/apt/lists/*

# Common build back-ends, so source packages can be built with no network.
RUN pip install --no-cache-dir setuptools wheel hatchling flit-core poetry-core setuptools-scm pdm-backend

RUN useradd -m -u 1000 sandbox
COPY trace_install.sh /usr/local/bin/trace_install.sh
RUN sed -i 's/\r$//' /usr/local/bin/trace_install.sh && chmod 755 /usr/local/bin/trace_install.sh

ENV npm_config_update_notifier=false npm_config_audit=false npm_config_fund=false \
    PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
USER sandbox
WORKDIR /tmp
ENTRYPOINT ["/usr/local/bin/trace_install.sh"]
