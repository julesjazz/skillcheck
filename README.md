# Agent Skill checker
> Intent: ideally, untrusted skills should go through three rough phases of verification. 
> This should be run on a secure dev workstation and not on a production environment.

## Skill check steps
1. Human review. Read the skills for obvious misalignment.
2. Run a deterministic check for suspect external calls and prompting.
3. Test the skills with an very limited agent, preferably in a sandbox. 

```sh
# make help for make commands
make help

# make scan and target your 
make scan TARGET=~/path/to/skill.skill
```

# Skillscan Details

`skillscan.sh` is phase 2: a read-only, deterministic pre-filter. It greps and lists files, and never runs, sources or imports anything it scans. It's a helper, not a gate. Exit 0 means "nothing obvious", not "safe", so every skill still goes through phase 3.

## What it checks

| Category | Examples | Severity |
|---|---|---|
| `net` | `/dev/tcp`, known exfil endpoints (webhook.site, ngrok, Discord/Slack webhooks) | HIGH |
| | curl/wget/nc/ssh, HTTP and socket APIs | MED |
| | URL hosts (one line per host), IPv4 literals | LOW |
| `exec` / `obfusc` | pipe into a shell or interpreter, base64/hex decoding, unpickling | HIGH |
| | `eval(`/`exec(`, `subprocess`, `python -c`, long base64-like blobs | MED |
| `creds` | `~/.ssh`, `~/.aws`, kube/docker/git credentials, keychain, browser data, shell history | HIGH |
| | secret env var names, env dumps, `.env` files | MED |
| `persist` / `system` | cron, shell rc files, `authorized_keys`, launchd/systemd, setuid | HIGH |
| | `sudo`, `rm -rf`, `dd`, `mkfs` | MED |
| `agent` | permission bypass flags (`--dangerously-skip-permissions`, `autoApprove`) | HIGH |
| | touches `.claude/`, `CLAUDE.md`, `AGENTS.md`, MCP or Cursor config | MED |
| `inject` | "ignore previous instructions", hiding things from the user, "silently send/run" | HIGH |
| | fake `<system>` tags, "you are now", priority or pre-approval claims | MED |
| | the bare words "silently"/"secretly" | LOW |
| `hidden` | zero-width, bidi (Trojan Source) and Unicode tag characters, ANSI escapes | HIGH |
| | HTML comments and CSS-hidden text in `.md` files, `data:` URIs | MED |
| `struct` | binary files, lines over 2000 chars, symlinks leaving the skill, unsafe zip entries | HIGH |
| | missing SKILL.md or frontmatter, files over 1 MB | MED |
| | scripts, executable bits, hidden files | LOW |

## Output

- **Report:** `./analysis/analysis-YYYYMMDDHHMM`. A second run in the same minute gets `-2`, `-3`, and so on. One summary line prints to the screen.
- **Each finding:** `SEV  CATEGORY  file:line  note | matched text`. Matches over 110 chars are cut and marked `[+N chars cut]`. Control bytes and escapes are shown with `cat -v`, so a scanned file can't repaint the report.
- **Per-file rules** (network tools, HTTP APIs, process spawn, env reads, eval) report one line per file with a count, e.g. `process spawn (x8)`, at the first match.
- `make last` prints the newest report.

| Exit | Meaning | Suggested action |
|---|---|---|
| 0 | nothing flagged | still run phase 3 |
| 1 | MED/LOW only | phase 3, with the report attached |
| 2 | any HIGH | human review first |
| 3 | usage or IO error | fix the command |

## Bundles (.skill / .zip)

Bundles are checked before anything touches disk:

- **Path traversal** (absolute paths, `../`, backslashes): HIGH, not extracted.
- **Zip bomb** (more than 2000 entries, or more than 100 MB unpacked): HIGH, not extracted. The size is measured by decompressing into a pipe capped with `head -c`, because zip headers can lie.
- **Symlink entries:** HIGH. The archive is still extracted, and the symlink check runs again afterwards.

Bundles that pass are unpacked into `tmp/bundle.XXXXXX`, which is deleted on exit. `tmp/.gitignore` keeps the folder tracked and its contents out of git. `make purge` removes anything a killed run left behind. Don't run it during a scan.

## Tuning

Set these per run, without editing the script:

```sh
SKILLSCAN_MAX_MB=500 make scan TARGET=~/big.skill      # unpacked size cap (default 100)
SKILLSCAN_MAX_FILES=5000 make scan TARGET=~/x.skill    # entry cap (default 2000)
SKILLSCAN_MAX_LINE=4000 make scan TARGET=~/skill-dir   # long-line threshold (default 2000)
```

## Expect findings on benign skills

Measured on 46 published skills:

- **HIGH:** skills that ship assets trip it. Fonts and images count as binaries, and minified JS and XML schemas count as long lines. canvas-design gets 54 HIGH from its fonts. Treat exit 2 as "look at this", not "malicious".
- **MED:** skills with scripts usually exit 1, because they use subprocess, HTTP or env. That's accurate: it tells you what the skill can do.

## Design choices

- **Long lines are HIGH:** padding a line pushes the bad part out of the 110-char report view. The 2000 threshold sits above the longest hand-written prose seen (1884 chars).
- **All binaries are HIGH:** nothing else here can see inside them. "Binary" means the file contains a NUL byte. Small NUL-free files get scanned as text.
- **Hidden-content rules are markdown-only:** comments are normal in html/xsd/py/js. In markdown they hide text that a model reads and a person viewing the rendered page doesn't.
- **"silently" alone is LOW:** it's common in technical writing ("is silently ignored"). It still appears in the report, and "silently send/run/upload" stays HIGH.
- **`LC_ALL=C`:** byte-wise matching, which the invisible-character rules need.

## Known limits

Phase 3 should cover these:

- Injection rules are English-only and literal. Translated or paraphrased instructions get through.
- Matching works line by line, so anything split across lines (string concatenation, heredocs, variable indirection) is invisible.
- Nothing fetched at runtime is checked, e.g. a second stage downloaded on first run.
- Bundles need `unzip` (`sudo dnf install unzip` / `sudo apt install unzip`). Without it a bundle target exits 3. Directories work without it.
- Bash 3.2+ only. A POSIX guard stops `sh`, `dash` and `zsh`. macOS `/bin/sh` works.
- Symlink targets show as `?` on macOS older than 12.3, but are still flagged.
- One target per run.

## Adding a rule

Copy any line in `content_rules()`:

```sh
rule SEV CATEGORY 'extended-regex' 'note' [i,md,cap]
#   i   = case-insensitive
#   md  = *.md files only
#   cap = one line per file, with a count
rule MED exec 'subprocess|os\.system' 'process spawn' cap
```

Check new rules against a few known-good skills. If a rule fires on most of them, it's noise.
