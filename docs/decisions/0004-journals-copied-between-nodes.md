# 0004: Nodes copy signed journals to each other, with no central server

- **Status:** accepted
- **Date:** 2026-12-23

## Context

Evidence has to leave a host before an intruder can change it, and someone has to notice when a host goes silent. A central collector does both, but it is a third machine to run, needs a database, and has to be reachable from every host. Some hosts can be dialled only from one side.

## Decision

Every writer keeps a signed, hash-chained journal. Nodes copy journals to each other over SSH, using a key that can run only that. The owner's laptop is a node like any other.

## Consequences

- No new port, no third machine, no database server.
- One connection syncs both ways, whichever side dials.
- A host that cannot reach the message service is covered by one that can.
- Hosts hold each other's history, so a stolen host reveals it.
- With one host and the laptop closed, nobody notices silence. An optional outside ping covers that.

## Alternatives

- **A collector with PostgreSQL.** More to run, and the single place worth attacking.
- **HTTPS between hosts.** Needs a listener, certificates and tokens on every host.
