# skill-audit

A small static checker that reads an agent skill or repository without executing it, and flags risky behaviors before anything gets a chance to run. Point it at a skill, get back a short, readable verdict — with reasons.

## What it checks

- Automatic installation or upgrades of tools and packages
- Rewriting agent instruction files (`AGENTS.md`, `CLAUDE.md`, global skill folders)
- Registering hooks that run on future events
- Sending data to external services
- Demanding API keys or tokens
- Telemetry enabled by default

## Verdict

- **Green** — nothing risky found; the skill only does what it says.
- **Yellow** — something deserves a closer look before running it.
- **Red** — risky behavior found; do not run it as-is.

Every verdict comes with reasons, never a bare score.

## Usage

```sh
python3 audit.py path/to/skill          # readable report with a verdict
python3 audit.py path/to/skill --json   # machine-readable, for scripts
python3 -m unittest test_audit -v       # run the tests
```

Exit code is 1 when a high-severity pattern is found, 0 otherwise.
The checker only reads text files; it never executes anything from the
skill. A finding is a prompt to read, not proof of malice, and a clean
report is not proof of safety.

## Status

v0.2: the first working checker is here. It covers the checks above
with simple, readable tripwire patterns, and reports file types and
referenced hosts alongside the verdict. Work in progress, may change
direction.


## What v0.2 adds: auditing the prose

A skill's payload is usually sentences, not shell commands. v0.2 adds tripwires for the words themselves:

- prompt-injection phrasing and secrecy instructions ("ignore previous instructions", "do not tell the user")
- role-impersonation markers (`<system>`, `[INST]`, developer mode)
- environment secrets sent outbound (`$API_KEY` on a curl line)
- long base64-looking blobs, always-on activation triggers
- invisible/bidi unicode hiding text from the human reader (ZWJ excluded — it is legitimate inside emoji)
- binary/archive files shipped, symlinks escaping the folder

13 tests. Categories informed by public skill-scanner write-ups and the OWASP Agentic Skills Top 10; patterns written from scratch and kept narrow on purpose: precision is a feature, because a tripwire that cries wolf teaches people to ignore it.
