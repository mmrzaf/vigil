# Documents

**What Vigil is meant to do**

- [What Vigil does](product.md)
- [Glossary](glossary.md)

**Using it**

- [Running Vigil](operations.md)

**How it is built**

- [Architecture](architecture.md)
- [The kernel part](kernel.md)
- [Threat model](threat-model.md)
- [Working on Vigil](development.md)

**Decisions**

- [0001: Refuse in the kernel instead of only reporting](decisions/0001-refuse-in-the-kernel.md)
- [0002: Decide by author, not by user](decisions/0002-authors-not-users.md)
- [0003: Keep root and the network in different processes](decisions/0003-root-and-network-apart.md)
- [0004: Nodes copy signed journals to each other](decisions/0004-journals-copied-between-nodes.md)
- [0005: Rules lift when the sensor cannot do its part](decisions/0005-release-when-the-sensor-stops.md)
- [0006: Decisions are signed on the owner's laptop](decisions/0006-answers-signed-on-the-laptop.md)
- [0007: Go, with C only in the kernel](decisions/0007-go-and-c.md)
- [0008: SQLite for the node's store](decisions/0008-sqlite-in-the-node.md)
- [0009: The language model writes and never decides](decisions/0009-model-writes-never-decides.md)
- [0010: The screen is served to this machine only, without TLS](decisions/0010-screen-on-this-machine-only.md)
