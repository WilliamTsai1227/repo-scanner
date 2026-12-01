#!/usr/bin/env bash
# scan — 靜態掃描一個 repo（只讀檔案，不會執行 repo 裡的任何程式）
#
#   scan <git網址 | 資料夾路徑> [--deps] [--semgrep] [--all]
#
#   預設          GuardDog 原始碼惡意行為掃描 + OSV-Scanner 依賴漏洞
#   --deps        另外用 GuardDog 下載並檢查每一個依賴套件（慢，需要網路）
#   --semgrep     另外跑 Semgrep 程式碼漏洞掃描（適合你自己寫或要貢獻的程式）
#   --all         以上全部
#
# 範例：
#   scan https://github.com/someone/project
#   scan /workspace/ARTEX            # 掃 Mac 上已經有的資料夾（唯讀掛載）
#   scan /workspace/ARTEX --all
set -uo pipefail

usage() { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

target="" deps=0 sg=0
for a in "$@"; do
  case "$a" in
    --deps) deps=1 ;;
    --semgrep) sg=1 ;;
    --all) deps=1; sg=1 ;;
    -h|--help) usage 0 ;;
    -*) echo "未知參數：$a" >&2; usage 1 ;;
    *) [ -z "$target" ] && target="$a" || { echo "只能指定一個目標" >&2; exit 1; } ;;
  esac
done
[ -n "$target" ] || usage 1

c() { printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
info() { c 36 "[*] $*"; }
warn() { c 33 "[!] $*"; }

# ---- 取得要掃描的資料夾 ----
if [[ "$target" =~ ^(https?://|git@|ssh://) ]]; then
  name="$(basename "${target%.git}")"
  dir="/scan/repos/$name"
  if [ -d "$dir/.git" ]; then
    info "已存在 $dir，直接重新掃描（要重新 clone 請先 rm -rf $dir）"
  else
    info "clone $target → $dir"
    # 關掉 hooks、不抓 submodule、不下載 LFS 大檔：clone 階段不讓 repo 有機會執行任何東西
    GIT_LFS_SKIP_SMUDGE=1 git -c core.hooksPath=/dev/null -c protocol.file.allow=never \
      clone --depth 1 --no-recurse-submodules "$target" "$dir" || { warn "clone 失敗"; exit 1; }
  fi
else
  dir="$(cd "$target" 2>/dev/null && pwd)" || { warn "找不到資料夾：$target"; exit 1; }
  name="$(basename "$dir")"
fi

out="/reports/${name}-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
info "目標：$dir"
info "報告：$out（主機上在 repo-scanner/scan-reports/ 底下）"

summary=()
note() { summary+=("$1"); }

# 找檔案時跳過 node_modules / vendor / .git
has() { find "$dir" \( -name node_modules -o -name vendor -o -name .git \) -prune -o "$@" -print -quit 2>/dev/null | grep -q .; }
list() { find "$dir" \( -name node_modules -o -name vendor -o -name .git \) -prune -o "$@" -print 2>/dev/null; }

# ---- 1. GuardDog：原始碼裡的惡意行為 ----
# gd_run <生態系> <scan|verify> <目標> <報告檔名> <顯示名稱>
# GuardDog 的規則分兩類：threat-*（惡意行為特徵，看這個）與 capability-*（程式「能做」什麼，
# 例如連網、讀檔，正常程式也一堆，只當參考）。這裡用 risk_score 分級，並把 threat 列成可讀報告。
gd_run() {
  local eco="$1" cmd="$2" tgt="$3" tag="$4" label="$5"
  local j="$out/guarddog-$tag.json" t="$out/guarddog-$tag.txt" e="$out/guarddog-$tag.err"
  info "GuardDog $eco $cmd ${label} …"
  guarddog "$eco" "$cmd" "$tgt" --output-format json >"$j" 2>"$e"
  if ! jq -e . "$j" >/dev/null 2>&1; then
    note "⚠️  GuardDog $label：執行出錯 → $(basename "$e")"; return
  fi
  rm -f "$e"   # 結果正常就不留 stderr（裡面多半是 INFO 雜訊）
  local n lv
  n=$(jq '[.. | objects | select(.threat_rule? != null)] | length' "$j")
  # 用 risk_score.score（0–10）分級；label 實際值是 no_risks_detected / low / suspicious / high_risk
  local top
  top=$(jq -r '[.. | objects | .risk_score?.score? // empty] | max // 0' "$j")
  lv=$(jq -n --argjson s "$top" 'if $s >= 7 then 3 elif $s >= 5 then 2 elif $s > 0 then 1 else 0 end')
  # 列出分數 ≥ 5 的套件（--deps 時才有意義）
  local hot
  hot=$(jq -r '[.[]? | select((.result.risk_score.score? // 0) >= 5)
               | "\(.dependency)@\(.version)(\(.result.risk_score.score))"] | join(", ")' "$j" 2>/dev/null)
  jq -r '[.. | objects | select(.threat_rule? != null)]
         | sort_by({"critical":0,"high":1,"medium":2,"low":3}[.severity] // 9)[]
         | "[\(.severity)] \(.threat_rule)\n  位置：\(.threat_location)\n  說明：\(.threat_description)\n  片段：\(.threat_match)\n"' \
     "$j" >"$t"
  [ -s "$t" ] || rm -f "$t"
  local extra=""; [ -n "$hot" ] && extra="｜要看的套件：$hot"
  case "$lv" in
    3) note "🔴 GuardDog $label：高風險（分數 $top/10），$n 個威脅特徵 → $(basename "$t")$extra" ;;
    2) note "🟠 GuardDog $label：中風險（分數 $top/10），$n 個威脅特徵 → $(basename "$t")$extra" ;;
    *)   if [ "$n" -gt 0 ]; then note "🟡 GuardDog $label：低風險，$n 個威脅特徵（常是誤報，建議看一下）→ $(basename "$t")"
         else note "✅ GuardDog $label：沒發現威脅特徵"; fi ;;
  esac
}
# 掃本機資料夾時 GuardDog 不分生態系（npm/pypi/go 套的是同一組原始碼規則，結果完全相同），掃一次就好。
gd_run npm scan "$dir" source "原始碼"

# ---- 1b. GuardDog --deps：逐一下載依賴套件來檢查 ----
if [ $deps -eq 1 ]; then
  gd_verify() {
    local rel="${2#$dir/}"
    gd_run "$1" verify "$2" "verify-$1-$(echo "$rel" | tr '/' '_')" "依賴 $rel"
  }
  while IFS= read -r p; do gd_verify npm "$p"; done < <(list -name package.json)
  while IFS= read -r p; do gd_verify pypi "$p"; done < <(list -name 'requirements*.txt')
  while IFS= read -r p; do gd_verify go "$p"; done < <(list -name go.mod)
fi

# ---- 2. OSV-Scanner：依賴已知漏洞 ----
info "OSV-Scanner …"
osv-scanner scan source -r "$dir" --format table >"$out/osv.txt" 2>&1
rc=$?
osv-scanner scan source -r "$dir" --format json >"$out/osv.json" 2>/dev/null
case $rc in
  0) note "✅ OSV-Scanner：依賴沒有已知漏洞" ;;
  1) n=$(jq '[.results[]?.packages[]?.vulnerabilities[]?] | length' "$out/osv.json" 2>/dev/null || echo "?")
     note "🟠 OSV-Scanner：發現 $n 個已知漏洞 → osv.txt" ;;
  128) note "➖ OSV-Scanner：沒找到 lockfile / 依賴清單" ;;
  *) note "⚠️  OSV-Scanner：執行出錯 (code $rc)，看 osv.txt" ;;
esac

# ---- 3. Semgrep：程式碼漏洞（選用）----
if [ $sg -eq 1 ]; then
  info "Semgrep p/default …"
  semgrep scan --config p/default --metrics=off --quiet \
    --json -o "$out/semgrep.json" --text-output "$out/semgrep.txt" "$dir" >/dev/null 2>"$out/semgrep.err"
  if [ -s "$out/semgrep.json" ]; then
    n=$(jq '.results | length' "$out/semgrep.json" 2>/dev/null || echo "?")
    note "🔵 Semgrep：$n 個發現 → semgrep.txt（多數是程式品質／漏洞，不代表惡意）"
  else note "⚠️  Semgrep：執行出錯，看 semgrep.err"; fi
fi

# ---- 4. 額外快速檢查：repo 裡夾帶的執行檔 ----
bins="$out/binaries.txt"
list -type f -size +0 -exec file {} + 2>/dev/null \
  | grep -E "ELF|Mach-O|PE32|MS-DOS executable|shared object|dylib" >"$bins"
if [ -s "$bins" ]; then note "🔴 夾帶 $(wc -l <"$bins" | tr -d ' ') 個編譯好的執行檔 → binaries.txt"
else note "✅ 沒有夾帶編譯好的執行檔"; rm -f "$bins"; fi

# ---- 總結 ----
printf '%s\n' "${summary[@]}" >"$out/SUMMARY.txt"
echo; c 1 "======== 總結：$name ========"
printf '  %s\n' "${summary[@]}"
echo; c 2 "報告資料夾：$out"
c 2 "提醒：沒有紅燈不等於絕對安全，只代表這些規則沒抓到；陌生專案還是在隔離環境裡執行。"
