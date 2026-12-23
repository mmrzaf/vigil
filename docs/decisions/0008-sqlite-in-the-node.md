# 0008: SQLite for the node's store

- **Status:** accepted
- **Date:** 2026-12-23

## Context

A node keeps copies of a few journals and the stories built from them, for up to ten hosts and half a year.

## Decision

One SQLite file per node, through a driver written in Go.

## Consequences

- Nothing to install, back up separately or keep running.
- The store is derived apart from the copied journals, and is rebuilt from them.

## Alternatives

- **PostgreSQL.** Another service on hosts with 2 GB of memory.
- **Files only.** Simple for journals, slow for "who last changed this".
