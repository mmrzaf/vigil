# 0007: Go, with C only in the kernel

- **Status:** accepted
- **Date:** 2026-12-23

## Context

BPF programs are written in C. The rest reads logs, network data and JSON that an attacker can shape, partly as root.

## Decision

The kernel programs are C, compiled ahead of time, and the kernel verifies them when they load. Everything else is Go without cgo. The compiled objects are committed, so building Vigil needs only Go, and a check rebuilds them to prove they match the source.

## Consequences

- One static binary.
- The compiled objects are generated files in the repository. This is the recorded exception to ISO-01.04.01-R04.

## Alternatives

- **C throughout.** Memory errors in root code that reads hostile input.
- **Compiling on the host.** Needs a compiler and headers on every server.
