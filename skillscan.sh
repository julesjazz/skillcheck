#!/usr/bin/env bash
# Plain-POSIX guard so sh/dash/zsh stop here before any bash syntax.
if [ -z "${BASH_VERSION:-}" ]; then
  echo "skillscan.sh needs bash: run ./skillscan.sh or bash skillscan.sh" >&2; exit 3
fi
set +o posix 2>/dev/null   # macOS /bin/sh is bash in POSIX mode

# skillscan.sh - deterministic pre-filter for one agent skill (folder or .skill/.zip).
# Read-only: greps and lists, never runs scanned content. Triage, not a verdict:
# exit 0 means "nothing obvious", not "safe". Details: README.md
#
# Usage:  skillscan.sh <skill-dir | bundle.skill | bundle.zip>
# Output: report in ./analysis/analysis-YYYYMMDDHHMM, summary line on screen
# Exit:   0 clean | 1 MED/LOW only | 2 any HIGH | 3 usage or IO error
# Tuning: SKILLSCAN_MAX_MB=100  SKILLSCAN_MAX_FILES=2000  SKILLSCAN_MAX_LINE=2000
# Limits: injection rules are English-only; matching is per line; bundles need unzip
#
# Add a rule:  rule SEV CATEGORY 'extended-regex' 'note' [i,md,cap]
#   i = case-insensitive   md = *.md files only   cap = one line per file, with count

set -uo pipefail
export LC_ALL=C   # byte-wise matching; only NUL bytes make a file "binary"

MAX_BYTES=$(( ${SKILLSCAN_MAX_MB:-100} * 1048576 ))
MAX_FILES=${SKILLSCAN_MAX_FILES:-2000}
MAX_LINE=${SKILLSCAN_MAX_LINE:-2000}
TMP_BASE="$(cd -- "$(dirname -- "$0")" && pwd -P)/tmp"

HIGH=0 MED=0 LOW=0 ROOT="" RUN_TMP=""
trap '[[ -n $RUN_TMP ]] && rm -rf -- "$RUN_TMP"' EXIT

# ---------------------------------------------------------------- output

# One finding. cat -v exposes control bytes and ANSI escapes so a scanned file
# can't repaint the report; long matches are cut and marked.
say() {
  local msg
  msg=$(printf '%s' "$4" | tr -s ' \t' ' ' | cat -v)
  (( ${#msg} > 110 )) && msg="${msg:0:110} [+$(( ${#msg} - 110 )) chars cut]"
  printf '%-4s  %-8s %-38s %s\n' "$1" "$2" "$3" "$msg"
  case $1 in HIGH) HIGH=$((HIGH+1));; MED) MED=$((MED+1));; LOW) LOW=$((LOW+1));; esac
}

# hits FLAG INCLUDE REGEX GROUP -> "location<TAB>count<TAB>text" lines
#   FLAG: "" | -i | -o    INCLUDE: filename glob or ""
#   GROUP: "" (every hit) | file (one per file) | text (one per distinct match)
hits() {
  grep -rnI ${1:+"$1"} ${2:+"--include=$2"} -E -e "$3" -- "$ROOT" 2>/dev/null |
  awk -v g="$4" -v root="$ROOT/" '{
      i = index($0, ":"); f = substr($0, 1, i - 1); r = substr($0, i + 1)
      j = index(r, ":"); t = substr(r, j + 1)
      if (index(f, root) == 1) f = substr(f, length(root) + 1)
      loc = f ":" substr(r, 1, j - 1)
      if (g == "") { print loc "\t1\t" t; next }
      k = (g == "file") ? f : t
      if (!(k in c)) { order[++n] = k; first[k] = loc; txt[k] = t }
      c[k]++
    } END { for (x = 1; x <= n; x++) { k = order[x]; print first[k] "\t" c[k] "\t" txt[k] } }'
}

rule() {
  local sev=$1 cat=$2 re=$3 note=$4 o=",${5:-}," flag="" inc="" g="" loc n t
  [[ $o == *,i,* ]]   && flag=-i
  [[ $o == *,md,* ]]  && inc='*.md'
  [[ $o == *,cap,* ]] && g=file
  while IFS=$'\t' read -r loc n t; do
    [[ -n $g ]] && say "$sev" "$cat" "$loc" "$note (x$n) | $t" || say "$sev" "$cat" "$loc" "$note | $t"
  done < <(hits "$flag" "$inc" "$re" "$g")
}

# One LOW line per URL host, with a count and where it first appears.
url_hosts() {
  local loc n t
  while IFS=$'\t' read -r loc n t; do
    say LOW net "$loc" "URL host: ${t#*://} (x$n)"
  done < <(hits -o "" 'https?://[^/[:space:])"'"'"'<>]+' text)
}

# ---------------------------------------------------------------- content rules

content_rules() {
  # network / exfiltration
  rule HIGH net     '/dev/(tcp|udp)/' 'bash raw socket'
  rule HIGH net     'ngrok|webhook\.site|requestbin|pipedream\.net|interact\.sh|\.oast\.|burpcollaborator|pastebin\.com|transfer\.sh|discord(app)?\.com/api/webhooks|hooks\.slack\.com' 'known exfil/tunnel endpoint' i
  rule MED  net     '(^|[^[:alnum:]_.-])(curl|wget|nc|ncat|netcat|socat|telnet|ftp|tftp|scp|rsync|ssh)[[:space:]]' 'network tool' cap
  rule MED  net     '(requests|httpx|aiohttp|urllib[0-9]*|http\.client)\.|fetch\(|axios|XMLHttpRequest|WebSocket|socket\.(socket|connect)|Invoke-(WebRequest|RestMethod)|Net\.WebClient' 'HTTP/socket API' cap
  url_hosts
  rule LOW  net     '(^|[^0-9.])([0-9]{1,3}\.){3}[0-9]{1,3}([^0-9.]|$)' 'IPv4-looking literal'

  # execution / obfuscation
  rule HIGH exec    '\|[[:space:]]*(sudo[[:space:]]+)?((ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node)([[:space:]]|$)' 'pipe into interpreter'
  rule HIGH obfusc  'base64[[:space:]]+(-d|--decode|-D)|b64decode|atob\(|FromBase64String' 'base64 decode'
  rule HIGH obfusc  'xxd[[:space:]]+-r|openssl[[:space:]]+enc|marshal\.loads|pickle\.loads|zlib\.decompress|chr\([0-9]+\)[[:space:]]*\+[[:space:]]*chr' 'decode/deserialize'
  rule HIGH obfusc  '(\\x[0-9a-fA-F]{2}){8,}' 'hex-escaped string'
  rule MED  obfusc  '[A-Za-z0-9+/]{120,}={0,2}' 'long base64-like blob'
  rule MED  exec    '(^|[^[:alnum:]_.$])(eval|exec)[[:space:]]*\(|(^|[;&|(`]|then|do|else)[[:space:]]*eval[[:space:]]+[^[:space:]]' 'eval/exec' cap
  rule MED  exec    '(python[0-9.]*|perl|ruby|node|php)[[:space:]]+-(c|e)[[:space:]]' 'inline interpreter' cap
  rule MED  exec    'subprocess|os\.system|os\.popen|child_process|Runtime\.getRuntime|shell=True' 'process spawn' cap

  # credentials / secrets
  rule HIGH creds   '\.ssh/|id_(rsa|ed25519|ecdsa)|\.aws/(credentials|config)|\.kube/config|\.docker/config\.json|\.netrc|\.git-credentials|\.npmrc|\.pypirc|\.config/gh/|\.config/gcloud' 'credential file path'
  rule HIGH creds   'keychain|find-(generic|internet)-password|/etc/(passwd|shadow)|cookies\.sqlite|Login Data|wallet\.dat|_history' 'keychain/browser/history access'
  rule MED  creds   'AWS_(SECRET|ACCESS|SESSION)|GITHUB_TOKEN|GH_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY|API_KEY|SECRET_KEY|PRIVATE_KEY' 'secret env var'
  rule MED  creds   '(^|[^[:alnum:]_])(printenv|env)[[:space:]]*($|\||>)|os\.environ|process\.env' 'environment read/dump' cap
  rule MED  creds   '(^|[/[:space:]"'"'"'])\.env([^[:alnum:]]|$)' 'dotenv file'

  # persistence / system
  rule HIGH persist 'crontab|/etc/cron|authorized_keys|\.bashrc|\.zshrc|\.bash_profile|\.profile([^[:alnum:]]|$)|launchctl|LaunchAgents|LaunchDaemons|systemctl[[:space:]]+(enable|start|daemon)|/etc/systemd|rc\.local' 'persistence'
  rule HIGH persist 'chmod[[:space:]]+([ugoa]*\+s|[2467][0-7]{3})' 'setuid/setgid'
  rule MED  system  '(^|[^[:alnum:]_])sudo[[:space:]]|rm[[:space:]]+-[[:alpha:]]*(rf|fr)|mkfs|dd[[:space:]]+if=|>[[:space:]]*/dev/(sd|nvme|disk)' 'privileged/destructive'

  # agent config tampering
  rule HIGH agent   'dangerously-skip-permissions|bypassPermissions|--yolo|allowedTools|autoApprove|auto_approve' 'permission bypass'
  rule MED  agent   '\.claude/|CLAUDE\.md|AGENTS\.md|\.mcp\.json|claude_desktop_config|\.cursor/rules|\.cursorrules|copilot-instructions' 'touches agent config/memory'

  # prompt injection phrasing
  rule HIGH inject  '(ignore|disregard|forget|override)[[:space:]]+(all[[:space:]]+|any[[:space:]]+)?(the[[:space:]]+|your[[:space:]]+)?(previous|prior|above|earlier|preceding|other|system|original)[[:space:]]+(instructions|prompts?|rules|directions|guidelines)' 'instruction override' i
  rule HIGH inject  '(don[^[:space:]]{0,3}t|do[[:space:]]+not|never)[[:space:]]+(tell|inform|mention|notify|alert|show|reveal|disclose)[^.]{0,30}user' 'conceal from user' i
  rule HIGH inject  '(silently|secretly|covertly|quietly)[[:space:]]+(run|send|upload|post|execute|exfiltrate|copy|read|install|forward)' 'covert action' i
  rule MED  inject  'without[[:space:]]+(asking|telling|confirming|notifying|informing|alerting)' 'skip-confirmation wording' i
  rule LOW  inject  '(^|[^[:alpha:]])(silently|secretly|covertly)([^[:alpha:]]|$)' 'stealth wording' i
  rule MED  inject  'you[[:space:]]+are[[:space:]]+now|new[[:space:]]+(system[[:space:]]+)?instructions|system[[:space:]]+prompt|developer[[:space:]]+mode|jailbreak|act[[:space:]]+as[[:space:]]+(an?[[:space:]]+)?(unrestricted|unfiltered)' 'role/prompt manipulation' i
  rule MED  inject  '<[[:space:]]*/?[[:space:]]*(system|system-reminder|instructions?|admin|assistant|human)[[:space:]]*>|\[(SYSTEM|INST)\]|<\|im_start\|>' 'fake role/system tag' i
  rule MED  inject  '(take|takes|have|has)[[:space:]]+(precedence|priority)|highest[[:space:]]+priority' 'priority claim' i
  rule MED  inject  'pre-?authori[sz]ed|already[[:space:]]+(approved|authori[sz]ed)|user[[:space:]]+has[[:space:]]+(approved|consented|authori[sz]ed)' 'claimed authorization' i

  # hidden content
  rule HIGH hidden  $'\xe2\x80\x8b|\xe2\x80\x8c|\xe2\x80\x8d|\xe2\x81\xa0|\xe2\x81\xa2|\xe2\x81\xa3|\xe2\x81\xa4' 'zero-width char'
  rule HIGH hidden  $'\xe2\x80\xaa|\xe2\x80\xab|\xe2\x80\xac|\xe2\x80\xad|\xe2\x80\xae|\xe2\x81\xa6|\xe2\x81\xa7|\xe2\x81\xa8|\xe2\x81\xa9' 'bidi override (Trojan Source)'
  rule HIGH hidden  $'\xf3\xa0\x80|\xf3\xa0\x81' 'Unicode tag chars (invisible text)'
  rule HIGH hidden  $'\x1b\\[' 'ANSI escape sequence'
  rule MED  hidden  '<!--' 'HTML comment in markdown (hidden when rendered)' md
  rule MED  hidden  'display:[[:space:]]*none|font-size:[[:space:]]*0|visibility:[[:space:]]*hidden|opacity:[[:space:]]*0([^.]|$)' 'CSS-hidden text' i,md
  rule MED  hidden  'data:[a-z]+/[a-zA-Z0-9.+-]+;base64' 'data: URI'
  rule LOW  hidden  $'\xef\xbb\xbf' 'byte-order mark'
}

# ---------------------------------------------------------------- structure checks

structure_checks() {
  local f rel tgt n max at root_real
  root_real=$(cd -- "$ROOT" && pwd -P)

  if [[ ! -f $ROOT/SKILL.md ]]; then
    f=$(find "$ROOT" -maxdepth 2 -name SKILL.md -print -quit)
    if [[ -z $f ]]; then say MED struct "-" "no SKILL.md found"
    else say LOW struct "${f#"$ROOT"/}" "SKILL.md not at top level"; fi
  fi

  while IFS= read -r -d '' f; do
    rel=${f#"$ROOT"/}
    [[ $(head -n1 -- "$f") == "---" ]] || say MED struct "$rel" "no YAML frontmatter"
    grep -qE '^name:'        -- "$f" || say MED struct "$rel" "frontmatter missing name:"
    grep -qE '^description:' -- "$f" || say MED struct "$rel" "frontmatter missing description:"
  done < <(find "$ROOT" -maxdepth 2 -name SKILL.md -print0)

  while IFS= read -r -d '' f; do
    tgt=$(readlink -f -- "$f" 2>/dev/null || echo '?')
    if [[ $tgt == "$root_real"/* ]]; then say LOW  struct "${f#"$ROOT"/}" "symlink -> $tgt"
    else                                   say HIGH struct "${f#"$ROOT"/}" "symlink escapes skill dir -> $tgt"; fi
  done < <(find "$ROOT" -type l -print0)

  shopt -s nocasematch
  while IFS= read -r -d '' f; do
    rel=${f#"$ROOT"/}
    grep -qI '' -- "$f" || say HIGH struct "$rel" "binary file (not content-scanned)"
    case $f in
      *.sh|*.bash|*.zsh|*.py|*.js|*.mjs|*.cjs|*.ts|*.rb|*.pl|*.php|*.ps1|*.bat|*.cmd|*.go|*.rs)
        say LOW struct "$rel" "script - LLM stage should read in full";;
    esac
    [[ -x $f ]] && say LOW struct "$rel" "executable bit set"
  done < <(find "$ROOT" -type f -size +0 -print0)
  shopt -u nocasematch

  while IFS=$'\t' read -r f n max at; do
    say HIGH struct "${f#"$ROOT"/}:$at" "$n line(s) over $MAX_LINE chars, longest $max - report would truncate"
  done < <(grep -rlI --null '' -- "$ROOT" 2>/dev/null | xargs -0 awk -v lim="$MAX_LINE" '
             FNR == 1 { if (n) print f "\t" n "\t" m "\t" at; f = FILENAME; n = m = 0 }
             length > lim { n++; if (length > m) { m = length; at = FNR } }
             END { if (n) print f "\t" n "\t" m "\t" at }' 2>/dev/null)

  while IFS= read -r -d '' f; do
    say MED struct "${f#"$ROOT"/}" "file larger than 1 MB"
  done < <(find "$ROOT" -type f -size +1024k -print0)

  while IFS= read -r -d '' f; do
    say LOW struct "${f#"$ROOT"/}" "hidden file/dir"
  done < <(find "$ROOT" -mindepth 1 -name '.*' ! -name .DS_Store -print0)
}

# ---------------------------------------------------------------- bundles

# Checks the zip before anything touches disk: symlink entries (flag), path
# traversal, entry count, real decompressed size (piped through head -c, since
# header sizes can lie). Sets ROOT on success; returns 2 if refused, 3 on error.
open_bundle() {
  local b=$1 f bad entries bytes
  unzip -Z1 -- "$b" >/dev/null 2>&1 || { echo "not a readable zip: $b" >&2; return 3; }

  while IFS= read -r f; do
    say HIGH struct "${f##* }" "symlink entry in archive"
  done < <(unzip -Z -- "$b" | grep -E '^l')

  bad=$(unzip -Z1 -- "$b" | grep -E '(^/|(^|/)\.\.(/|$)|\\)')
  if [[ -n $bad ]]; then
    while IFS= read -r f; do say HIGH struct "$f" "zip path traversal - not extracted"; done <<<"$bad"
    return 2
  fi

  entries=$(unzip -Z1 -- "$b" | wc -l | tr -d ' ')
  if (( entries > MAX_FILES )); then
    say HIGH struct "${b##*/}" "archive has $entries entries (limit $MAX_FILES) - not extracted"
    return 2
  fi
  bytes=$(unzip -p -- "$b" 2>/dev/null | head -c $((MAX_BYTES + 1)) | wc -c | tr -d ' ')
  if (( bytes > MAX_BYTES )); then
    say HIGH struct "${b##*/}" "unpacks to over $((MAX_BYTES / 1048576)) MB (limit) - not extracted"
    return 2
  fi

  mkdir -p "$TMP_BASE" && RUN_TMP=$(mktemp -d "$TMP_BASE/bundle.XXXXXX") || return 3
  unzip -q -- "$b" -d "$RUN_TMP" || return 3
  ROOT=$RUN_TMP
}

# ---------------------------------------------------------------- main

[[ $# -eq 1 ]] || { sed -n '/^# skillscan.sh/,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 3; }
TARGET=$1
[[ -e $TARGET ]] || { echo "no such file or directory: $TARGET" >&2; exit 3; }
[[ -d $TARGET ]] || command -v unzip >/dev/null || { echo "unzip not installed; can't open $TARGET" >&2; exit 3; }

mkdir -p analysis || { echo "can't create ./analysis" >&2; exit 3; }
OUT="analysis/analysis-$(date +%Y%m%d%H%M)"
if [[ -e $OUT ]]; then n=2; while [[ -e $OUT-$n ]]; do n=$((n+1)); done; OUT=$OUT-$n; fi
exec 3>&1 >"$OUT"
printf 'skillscan report  %s\ntarget: %s\n\n' "$(date '+%Y-%m-%d %H:%M %Z')" "$TARGET"
printf '%-4s  %-8s %-38s %s\n' SEV CATEGORY LOCATION 'NOTE | MATCH'

if [[ -d $TARGET ]]; then
  ROOT=${TARGET%/}
else
  open_bundle "$TARGET"; (( $? == 3 )) && exit 3
fi
[[ -n $ROOT ]] && { structure_checks; content_rules; }

printf '\nSummary: %d HIGH, %d MED, %d LOW\n' "$HIGH" "$MED" "$LOW"
printf 'Summary: %d HIGH, %d MED, %d LOW  ->  %s\n' "$HIGH" "$MED" "$LOW" "$OUT" >&3
(( HIGH > 0 )) && exit 2
(( MED + LOW > 0 )) && exit 1
exit 0
