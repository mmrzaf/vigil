# 0010: The screen is served to this machine only, without TLS

- **Status:** accepted
- **Date:** 2026-12-24

## Context

`vigil ui` shows a web page to the owner on their own laptop. The iso standard asks browser-facing endpoints for TLS, `Strict-Transport-Security` and `Secure` cookies (ISO-07.05.01-R01, R02, R05). A certificate for a loopback address would have to be made and trusted on the laptop, which is more of a risk than what it protects against.

## Decision

The screen listens on `127.0.0.1` on a port of its own and refuses to listen anywhere else. It speaks plain HTTP. These take the place of TLS:

- The address holds a random key that is new each time. Without it, other accounts on the laptop get nothing.
- The key moves into a cookie that scripts cannot read and that no other site can send (`HttpOnly`, `SameSite=Strict`).
- Requests under any other name than the loopback address are refused, so a page elsewhere cannot point its own name at the screen.
- The page has a strict content policy, loads nothing from outside and cannot change anything. Decisions are signed on the command line.

## Consequences

- The screen cannot be used from another device. That is intended.
- Three rules of the standard are not met, on purpose.

## Alternatives

- **A certificate of our own.** Putting an authority into the browser's trust store is a new way in.
- **A terminal interface.** It cannot show who did what over time as well.
