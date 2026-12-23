# Vigil

**A break-in should fail, not get reported.**

Vigil protects a handful of Linux servers that one person runs. It knows who every process is acting for, refuses what does not belong, and can always tell you who changed what.

*Status: in development. Nothing has been released, and it should not run on a server you care about yet.*

## Documents

| Document | About |
| --- | --- |
| [What Vigil does](docs/product.md) | Behavior, commands and what it leaves out |
| [Glossary](docs/glossary.md) | The words it uses |
| [Architecture](docs/architecture.md) | Parts, journals, links, who writes what |
| [The kernel part](docs/kernel.md) | Authors, rules and hooks |
| [Threat model](docs/threat-model.md) | Attackers, routes and limits |
| [Decisions](docs/decisions/) | Why it is built this way |
| [All documents](docs/README.md) | The index |

## Requirements

64-bit x86 Linux with kernel 6.12 or later, type information (BTF) and the BPF security module active. Debian 13 has all of it. Container-based virtual servers cannot run it.

## Development

`make check` runs every check that needs no virtual machine. This repository has one maintainer; changes are reviewed against the threat model before each release.

## License

[MIT](LICENSE). The kernel programs are licensed MIT or GPL-2.0. See also the [changelog](CHANGELOG.md) and the [security policy](SECURITY.md).
