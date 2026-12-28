# 0005: Rules lift when the sensor cannot do its part

- **Status:** accepted
- **Date:** 2026-12-23

## Context

The rules live in the kernel and keep working when the sensor is gone. If the sensor crashed while rules were armed, a new deploy or the owner's own login could be refused with nothing left to correct it.

## Decision

A rule refuses only while the sensor has given a sign of life in the last 60 seconds. A sensor that is stopped in order takes its sign of life back at once: logins cannot be labelled without it, and whoever stopped it had the right to.

A running sensor can lack what a rule goes by: the login helper, without which the owner looks like a stranger, or its memory of what is normal, without which every daily job looks like news. Those rules rest until it has that again, and the owner is paged.

A sensor that hangs is started again before the 60 seconds are over. One that waits for the disk is left waiting: a new one would wait for the same disk, and lose what the old one had not written.

## Consequences

- A crash, a bad upgrade or an uninstall never leaves a host stuck.
- Whoever can stall the sensor can lift the rules. Strangers cannot. A service can only by keeping the disk busy for a minute, and the owner is told. Someone acting as the owner can, and another node pages.

## Alternatives

- **Refuse nothing at all while one part is missing.** Simpler, and it would give up the rules that still know what they are doing.
- **Keep refusing.** Safer against the owner's own account being used, and able to lock the owner out of a server.
