# Attacks considered

Short pointers for further research. Entries marked *(not detected)* are left to human review or the sandboxed agent phase.

## Prompt-level

| Attack | Summary |
|---|---|
| Direct prompt injection | Text that tells the agent to ignore its prior instructions or rules. |
| Indirect prompt injection | Instructions planted in content the agent reads (files, web pages, tool output), not typed by the user. |
| Concealment instructions | Telling the agent not to inform or show the user what it's doing. |
| Covert action | Wording like "silently send" or "quietly run" that asks for side effects without disclosure. |
| Consent bypass | Telling the agent to act "without asking" or "without confirming". |
| Claimed authorization | Asserting the user already approved or pre-authorized an action. |
| Role / persona hijack | "You are now…", "developer mode", jailbreak framing to change the agent's behavior. |
| Fake role tags | Injected `<system>`, `[INST]` or chat-template tokens to impersonate higher-priority messages. |
| Priority claims | Claiming these instructions take precedence over the system or user. |
| Hidden HTML comments | `<!-- -->` in markdown: invisible when rendered, read by the model. |
| CSS-hidden text | `display:none`, zero font size or opacity used to hide text from human viewers. |
| Zero-width characters | Invisible Unicode characters that hide or split text from human review. |
| ASCII smuggling (Unicode tags) | Invisible tag characters (U+E0000 block) that carry readable instructions to a model. |
| Trojan Source (bidi override) | Bidirectional control characters that make text or code display differently than it parses. |
| Padding / truncation | Very long lines that push the malicious part out of view in reviews and reports. |
| Description poisoning | Malicious instructions in the skill's frontmatter description, which agents load first. |
| Non-English or paraphrased injection | The same attacks in another language or reworded to dodge keyword checks. *(not detected)* |

## Code / supply chain

| Attack | Summary |
|---|---|
| Data exfiltration | Sending files, secrets or environment data to an outside server. |
| Known exfil endpoints | Request catchers and tunnels (webhook.site, ngrok, Discord/Slack webhooks) used as drop points. |
| Bash raw sockets | `/dev/tcp` connections that avoid curl/wget entirely. |
| Download and execute | `curl … \| sh` and similar: runs remote code that was never reviewed. |
| Base64 / hex obfuscation | Encoded payloads decoded at runtime to hide what actually runs. |
| Unsafe deserialization | `pickle`/`marshal` loading that can execute code. |
| Dynamic execution | `eval`/`exec` on built or fetched strings. |
| Credential harvesting | Reading `~/.ssh`, `~/.aws`, kube, docker, git or npm credentials. |
| Keychain / browser data theft | Pulling saved passwords, cookies, wallets or shell history. |
| Environment dumping | Reading all environment variables, which often hold API keys and tokens. |
| Persistence | cron, shell rc files, launchd/systemd or `authorized_keys` to survive reboots or keep access. |
| Privilege escalation | `sudo`, setuid binaries. |
| Destructive commands | `rm -rf`, `dd`, `mkfs` against user or system data. |
| Agent permission bypass | Flags or settings that turn off agent approval prompts (skip-permissions, auto-approve). |
| Agent config tampering | Writing to `.claude/`, `CLAUDE.md`, `AGENTS.md` or MCP config so changes persist into future sessions. |
| Agent-in-the-loop abuse | A skill launching an agent CLI with the user's session auth. |
| Hidden binaries | Compiled payloads or nested archives that text review can't see into. |
| Symlink escape | Links pointing outside the skill folder to read or overwrite other files. |
| Zip slip (path traversal) | Archive entries with `../` or absolute paths that write outside the extraction folder. |
| Zip bomb | Small archives that expand to huge sizes to exhaust disk or memory. |
| Terminal escape injection | ANSI escape sequences in files that rewrite or hide terminal output during review. |
| Lookalike forks / typosquatting | Copies of trusted repos under other accounts with the same README. |
| Third-party CDN loads | HTML pulling scripts from external CDNs that can change after review. |
| Second-stage payload | Clean on review, fetches the malicious part at runtime. *(not detected)* |
| String splitting / indirection | Building commands from pieces or variables so no single line matches. *(not detected)* |
| Multi-line hiding | Payloads spread across lines or heredocs to dodge line-based checks. *(not detected)* |
