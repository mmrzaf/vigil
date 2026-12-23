# 0002: Decide by author, not by user

- **Status:** accepted
- **Date:** 2026-12-23

## Context

On a small server almost everything interesting runs as root. Rules about users or files alone cannot tell a deploy from an intruder, so they are either noisy or blind.

## Decision

Every process carries an author, set where its process tree begins and inherited by every child. Rules and stories are about authors. A change with a good author needs no approval from the owner.

## Consequences

- Deploys, upgrades and the owner's own work are quiet without maintenance windows.
- A compromised author is trusted until noticed. New keys, accounts and public ports send a notice whoever made them.
- Labels have to survive every way of starting a process, and trusted processes must not act for restricted ones. The threat model lists the routes.

## Alternatives

- **A baseline the owner accepts change by change.** Honest on paper. With several deploys a week the owner accepts without reading.
- **Rebuilding the process tree in user space.** Loses short-lived processes and cannot refuse in time.
