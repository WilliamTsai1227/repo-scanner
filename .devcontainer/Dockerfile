# 陌生 repo 掃描環境：GuardDog（惡意程式碼／套件）+ OSV-Scanner（依賴 CVE）+ Semgrep（程式碼漏洞）
# 版本都釘死；要升級就改下面的 ARG 再重建。

# ---- OSV-Scanner：用 go install 建置，模組雜湊由 sum.golang.org 驗證 ----
FROM golang:1.26-bookworm AS osv
ARG OSV_SCANNER_VERSION=v2.7.1
ENV GOTOOLCHAIN=auto CGO_ENABLED=0
RUN go install github.com/google/osv-scanner/v2/cmd/osv-scanner@${OSV_SCANNER_VERSION}

# ---- 掃描環境 ----
FROM python:3.12-slim-bookworm
ARG GUARDDOG_VERSION=3.2.0
ARG SEMGREP_VERSION=1.187.0

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates file jq less \
 && rm -rf /var/lib/apt/lists/*

# GuardDog 會釘自己要的 semgrep 版本，所以兩者各裝在自己的 pipx venv，互不衝突。
ENV PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin
RUN pip install --no-cache-dir pipx \
 && pipx install "guarddog==${GUARDDOG_VERSION}" \
 && pipx install "semgrep==${SEMGREP_VERSION}" \
 && rm -rf /root/.cache

COPY --from=osv /go/bin/osv-scanner /usr/local/bin/osv-scanner
COPY scan.sh /usr/local/bin/scan
RUN chmod 0755 /usr/local/bin/scan

# 非 root 使用者；/scan 是 clone 下來的 repo 放的地方（docker volume，不落在 Mac 磁碟上）
RUN useradd -m -s /bin/bash scanner \
 && mkdir -p /scan/repos /reports \
 && chown -R scanner:scanner /scan /reports \
 && chown -R scanner:scanner /opt/pipx/venvs/guarddog/lib/python3.12/site-packages/guarddog/analyzer/metadata/resources
# ↑ GuardDog 啟動時會更新「熱門套件清單」（偵測 typosquatting 用），只開放這一個資料夾可寫
USER scanner
ENV SEMGREP_SEND_METRICS=off GIT_TERMINAL_PROMPT=0
WORKDIR /scan
