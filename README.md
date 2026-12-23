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

## Status

Early seed: spec first, code later. Work in progress, may change direction.
