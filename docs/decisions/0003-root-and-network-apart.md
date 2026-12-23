# 0003: Keep root and the network in different processes

- **Status:** accepted
- **Date:** 2026-12-23

## Context

The sensor needs root. Sending messages, copying journals and calling a model mean parsing data from the internet.

## Decision

The sensor has root and cannot open an internet socket. The node has the network and no privileges. They meet at files and a local socket: the sensor writes a signed journal, the node hands back answers signed by the owner.

## Consequences

- Taking over the node gives no root, and it cannot forge facts or lift rules.
- There are two services to run instead of one.

## Alternatives

- **One root process.** Simpler, and it puts a TLS stack, a JSON parser and a chat client in front of root.
