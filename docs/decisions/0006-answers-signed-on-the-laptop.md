# 0006: Decisions are signed on the owner's laptop

- **Status:** accepted
- **Date:** 2026-12-23

## Context

Someone has to say "that was me" or "start refusing". If a host could decide that itself, an intruder on it could too. Logging in to every host to approve things is a chore that gets skipped.

## Decision

The owner's key lives on the laptop. Every decision is an entry in the owner's journal, names one host, and reaches it over any link. The sensor checks the signature before reading anything else.

## Consequences

- A hacked host cannot approve its own intruder.
- Answers arrive when the laptop next connects.
- Losing the laptop means using the recovery code printed at setup.

## Alternatives

- **Buttons in the chat.** Convenient, and whoever takes the chat account can silence a page. The owner chose the command line.
- **Accepting on the host.** Trusts exactly the machine in question.
