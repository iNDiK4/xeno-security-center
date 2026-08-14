FROM python:3.12-slim

WORKDIR /app

# System deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap arp-scan iproute2 net-tools \
    curl \
    ca-certificates \
    gnupg \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Install Nuclei v3.11.1 (pinned version, official release asset)
RUN curl -sSL https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip -o /tmp/nuclei.zip \
    && unzip -o /tmp/nuclei.zip -d /usr/local/bin/ \
    && chmod +x /usr/local/bin/nuclei \
    && rm -f /tmp/nuclei.zip

# Install Trivy from official apt repo (safe channel, post supply-chain incident)
RUN curl -fsSL https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor -o /usr/share/keyrings/trivy.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | tee /etc/apt/sources.list.d/trivy.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends trivy \
    && rm -rf /var/lib/apt/lists/*

# Pinned, checksum-verified discovery and software-supply-chain engines.
ARG HTTPX_VERSION=1.9.0
ARG NAABU_VERSION=2.3.7
ARG SYFT_VERSION=1.50.0
ARG GRYPE_VERSION=0.116.1
RUN set -eux; \
    curl -fsSLO "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_amd64.zip"; \
    curl -fsSLO "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_checksums.txt"; \
    grep "httpx_${HTTPX_VERSION}_linux_amd64.zip" "httpx_${HTTPX_VERSION}_checksums.txt" | sha256sum -c -; \
    unzip -qo "httpx_${HTTPX_VERSION}_linux_amd64.zip" httpx -d /tmp; mv /tmp/httpx /usr/local/bin/pd-httpx; \
    curl -fsSLO "https://github.com/projectdiscovery/naabu/releases/download/v${NAABU_VERSION}/naabu_${NAABU_VERSION}_linux_amd64.zip"; \
    curl -fsSLO "https://github.com/projectdiscovery/naabu/releases/download/v${NAABU_VERSION}/naabu-linux-amd64-checksums.txt"; \
    grep "naabu_${NAABU_VERSION}_linux_amd64.zip" "naabu-linux-amd64-checksums.txt" | sha256sum -c -; \
    unzip -qo "naabu_${NAABU_VERSION}_linux_amd64.zip" naabu -d /usr/local/bin; \
    curl -fsSLO "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz"; \
    curl -fsSLO "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_checksums.txt"; \
    grep "syft_${SYFT_VERSION}_linux_amd64.tar.gz" "syft_${SYFT_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "syft_${SYFT_VERSION}_linux_amd64.tar.gz" -C /usr/local/bin syft; \
    curl -fsSLO "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz"; \
    curl -fsSLO "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_checksums.txt"; \
    grep "grype_${GRYPE_VERSION}_linux_amd64.tar.gz" "grype_${GRYPE_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "grype_${GRYPE_VERSION}_linux_amd64.tar.gz" -C /usr/local/bin grype; \
    chmod +x /usr/local/bin/pd-httpx /usr/local/bin/naabu /usr/local/bin/syft /usr/local/bin/grype; \
    rm -f ./*.zip ./*.tar.gz ./*_checksums.txt

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
