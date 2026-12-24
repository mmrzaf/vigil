# 0009: The language model writes and never decides

- **Status:** accepted
- **Date:** 2026-12-23

## Context

A model is good at turning facts into a readable paragraph. It can also be wrong with confidence, and much of what Vigil records contains text an attacker chose.

## Decision

A model may put a story into words and answer `vigil ask`. It gets facts with names and addresses replaced, has no tools, and must reply in a fixed form that cites the facts it used. Code checks the citations, and that every path and number in the reply is among the facts. A reply that fails is not shown. Code chooses the facts for a question. Messages go out before the model is asked, and the facts always stand below its words. One client speaks the OpenAI-compatible protocol, and the endpoint is off until configured.

## Consequences

- Vigil works the same without a model.
- The owner authorises the endpoint for redacted facts by configuring it.

## Alternatives

- **Letting the model rate severity.** Not repeatable, and open to injected text.
- **Several provider clients.** One protocol covers local servers and hosted ones.
