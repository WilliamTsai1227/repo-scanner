# repo-scanner

在隔離容器裡掃陌生 repo：GuardDog（惡意程式碼）、OSV-Scanner（依賴漏洞）、Semgrep（程式碼漏洞）。
只讀檔案，不會執行 repo 裡的程式。

## 用法

```bash
cd repo-scanner
./repo-scan https://github.com/someone/project   # 掃 GitHub 上的專案
./repo-scan ~/code/myproject                     # 掃本機資料夾（只把它唯讀掛進容器）
./repo-scan ARTEX                                # 相對路徑：目前目錄或 repo-scanner 的上一層
./repo-scan ARTEX --all                          # 完整掃描（較慢）
./repo-scan --list                               # 看 volume 裡還留著哪些 clone
./repo-scan --clean career-ops                   # 刪掉某個 clone（不加名稱 = 全部刪）
```

或在 Claude Code 裡打：`/scan https://github.com/someone/project`

## 清理

GitHub repo 會 clone 到 docker volume `repo-scanner-repos`（不在 Mac 檔案系統上）。
`/scan` 判讀完會自動刪掉；手動掃描留下的 clone 超過 7 天，下次掃描時會自動清掉（可用 `PRUNE_DAYS=3 ./repo-scan ...` 調整）。

## 看結果

報告在 `scan-reports/`，先看 `SUMMARY.txt`。

- 🔴🟠🟡 GuardDog：可能有問題，要看片段確認（誤報很常見）
- 🟠 OSV：依賴該更新了，不代表有毒
- ✅ 這些規則沒抓到問題（不等於絕對安全）
