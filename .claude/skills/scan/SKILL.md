---
name: scan
description: 用 repo-scanner 容器（GuardDog + OSV-Scanner + Semgrep）靜態掃描一個陌生 repo 或本機資料夾，並判讀結果、排除誤報。使用者打 /scan、或問某個 repo / 專案「有沒有毒、木馬、惡意程式、安不安全」時使用。
argument-hint: <GitHub網址 | 本機資料夾路徑> [--deps] [--semgrep] [--all]
---

# /scan：掃描陌生 repo

目標：$ARGUMENTS

ROOT 是放 `repo-scan` 的 repo-scanner 資料夾，也就是這個 skill 資料夾的上三層。skill 可能是透過 symlink 被載入的，所以要先解開連結再往上找：

```bash
ROOT="$(cd "<本 skill 的 Base directory>" && cd "$(pwd -P)/../../.." && pwd)"; ls "$ROOT/repo-scan"
```

## 規則

- **絕對不要執行被掃描 repo 裡的任何程式**：不要 `npm install`、`pip install`、`go build`、不要跑它的腳本。
- 不要把 GitHub 網址的 repo clone 到 Mac 上。`repo-scan` 會在容器裡 clone。
- 用繁體中文回報。

## 步驟

1. **確認 Docker 可用**：執行 `docker info >/dev/null 2>&1`。如果失敗，請使用者先跑 `colima start`，然後停下來。

2. **執行掃描**：`cd ROOT && ./repo-scan $ARGUMENTS`
   - 本機資料夾可以給絕對路徑、相對於目前目錄的路徑，或 repo-scanner 上一層的資料夾名（例如 `ARTEX`）。
   - 如果沒有給目標，就問使用者要掃什麼。
   - timeout 設 600000。有 `--deps` 或 `--all` 時，依賴很多的話可能要好幾分鐘，請用背景執行。
   - 第一次執行時，如果還沒有映像，會先建置（約 5 分鐘）。

3. **讀報告**：從輸出的「報告資料夾：/reports/<名稱>-<時間>」找到對應的 `ROOT/scan-reports/<名稱>-<時間>/`，先讀 `SUMMARY.txt`。

4. **判讀 GuardDog**（有 🔴🟠🟡 時才做）：讀 `guarddog-source.txt`，針對每一條 high 和 medium 的發現，打開原始檔案看前後文。
   - 本機資料夾：直接讀那個資料夾在本機上的檔案 `<資料夾>/<位置>`。
   - GitHub 網址：檔案在 docker volume 裡，用下面的指令讀：
     `docker run --rm -v repo-scanner-repos:/scan repo-scanner:local sed -n '<起>,<迄>p' /scan/repos/<名稱>/<位置>`
   - 逐條判斷它是**真的會被執行的可疑程式**，還是**誤報**。誤報通常是字串、文件、測試資料、mock 資料，或資安工具本身的偵測規則。
   - low 的發現數量多時，抽幾條看就好。

5. **判讀其他報告**：
   - `osv.txt`：整理 Critical / High 的數量和主要套件。說清楚這代表「依賴該更新了」，不代表有毒。
   - `binaries.txt`（有的話）：列出這些執行檔，說明它們可能是什麼、為什麼要特別小心。
   - `semgrep.txt`（有的話）：挑出嚴重的幾條重點說明。

6. **回報給使用者**：
   - 第一行直接給結論：沒發現惡意行為／有可疑之處／有明確的惡意程式。
   - 真正需要注意的問題，附上檔案位置。
   - 排除掉的誤報（一句話說明為什麼是誤報）。
   - 報告資料夾的路徑。
   - 提醒：靜態掃描沒抓到問題，不等於絕對安全；要執行的話，請放在隔離環境裡。

7. **清除 clone**（只在目標是 GitHub 網址時做）：判讀完、回報之前，執行 `cd ROOT && ./repo-scan --clean <名稱>`，把 docker volume 裡的 clone 刪掉，避免越存越多。報告留在 `scan-reports/`，不受影響。
   - 如果使用者說之後還要追問細節，就先不要刪，並告訴他可以之後再跑 `./repo-scan --clean <名稱>`。
   - 手動跑 `repo-scan` 留下的 clone，超過 7 天會在下次掃描時自動清掉。
