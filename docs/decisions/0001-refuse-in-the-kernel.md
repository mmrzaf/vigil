# 0001: Refuse in the kernel instead of only reporting

- **Status:** accepted
- **Date:** 2026-12-23

## Context

A monitor that compares the host with a list and sends a message tells the owner about a break-in after it happened. The owner of a few servers has no one on call, so the hours between the message and the reaction belong to the attacker.

## Decision

Vigil refuses actions in the kernel, with BPF programs attached to the Linux security hooks. A host starts out rehearsing, and refuses only after the owner arms it.

## Consequences

- Vigil can break a service. Rehearsal, the 60-second release and per-rule arming exist because of this.
- It needs a kernel with BTF and the BPF security module active, which Debian 13 has.
- The kernel part is written in C and has to be tested on a real kernel.

## Alternatives

- **Detect and print commands.** Safe, and too late.
- **Kill or block after the fact.** Races with the attacker and destroys evidence.
- **AppArmor or SELinux policies.** They decide by program or context, not by who is acting, and someone has to write them.
