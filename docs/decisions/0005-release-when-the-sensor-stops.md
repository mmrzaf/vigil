# 0005: Rules lift when the sensor stops

- **Status:** accepted
- **Date:** 2026-12-23

## Context

The rules live in the kernel and keep working when the sensor is gone. If the sensor crashed while rules were armed, a new deploy or the owner's own login could be refused with nothing left to correct it.

## Decision

A rule refuses only while the sensor has given a sign of life in the last 60 seconds. A sensor that is stopped in order takes its sign of life back at once: logins cannot be labelled without it, and whoever stopped it had the right to.

## Consequences

- A crash, a bad upgrade or an uninstall never leaves a host stuck.
- Whoever can stall the sensor can lift the rules. Services and strangers cannot. Someone acting as the owner can, and another node pages.

## Alternatives

- **Keep refusing.** Safer against the owner's own account being used, and able to lock the owner out of a server.
