# Vigil

**A break-in should fail, not get reported.**

Vigil protects a handful of Linux servers that one person runs. It knows who every process is acting for, refuses what does not belong, and can always tell you who changed what.

```text
🛡 web-1 · Break-in stopped
Tried to start “busybox sh -i”, wired to the network. Refused.
Tried to start “kworkerd”, which is not part of its image. Refused.
03:12–03:14
vigil show 4f2a1
```

*Status: 0.1.0, the first release. It is young and has run on one real server so far. Let it watch before you let it refuse.*

## How it works

- **Every process carries its author**, inside the kernel: you, a stranger, a named service, a robot, the system. Children inherit it, and becoming root does not change it. The question is never *which user are you* but *who are you acting for*.
- **What does not belong is refused** there and then: a shell started by a web application, a login with a key you never approved that reaches for `sudo`, a service that writes a cron job. You write no rules. Vigil learns what your servers do, shows it to you, and refuses nothing until you say so.
- **Your servers watch each other.** Each signs a journal of what happened, and they copy it to each other over SSH. No port is opened and no third machine is needed. Whoever takes one server over can neither rewrite its history nor silence it unnoticed.
- **You decide on your laptop.** Answers such as *that was me*, *freeze*, *undo* and *arm* are signed there. A server can pass one on and cannot forge one.
- **It lets go when it fails.** Without a sign of life from Vigil for a minute, every rule lets everything through. A recovery code and the provider's console always get you in.

## Is it any good?

Before a release, Vigil is attacked on a disposable Debian machine and put to ordinary work on it. The results are in [range/results](range/results).

| What | Result |
| --- | --- |
| Attacks on an armed server that failed | 19 of 20 |
| The same attacks that the owner was told of, armed and rehearsing | 20 and 19 of 20 |
| Ordinary work that succeeded without a false alarm, armed and rehearsing | 19 and 19 of 19 |
| Ways for root in a service to get a trusted process to act, or to go for Vigil, closed | 50 of 50 |
| The owner's responses, sabotage of Vigil, and upgrades | 16 of 16 |
| Cost: a build, an idle core, memory | 0.34 % slower, 1.47 %, 52 MB |

The attack that got through on the armed server is a login while the sensor was off; its owner was told once the sensor was back. The one nobody was told of while rehearsing is a service that goes out to the internet for the first time: that is learned.

What it cannot do is listed as carefully: [limits](docs/threat-model.md#limits).

## Try it

It needs 64-bit x86 Linux with kernel 6.12 or later, BTF and the BPF security module: Debian 13 has all of it. [Running Vigil](docs/operations.md) has every step.

```sh
make build && sudo install bin/vigil /usr/bin/vigil
vigil init
systemctl --user enable --now vigil-node
vigil enroll web-1 deploy@web-1.example.com      # shows what it would do
```

## Documents

| Document | About |
| --- | --- |
| [What Vigil does](docs/product.md) | Behavior, commands and what it leaves out |
| [Running Vigil](docs/operations.md) | Setting up, arming, answering, recovering |
| [Architecture](docs/architecture.md) | Parts, journals, links, who writes what |
| [The kernel part](docs/kernel.md) | Authors, rules and hooks |
| [Threat model](docs/threat-model.md) | Attackers, routes and limits |
| [Working on Vigil](docs/development.md) | Tools, checks, the attack range, releases |
| [All documents](docs/README.md) | The index, with the decisions and the glossary |

This repository has one maintainer; changes are reviewed against the threat model before each release.

## License

[MIT](LICENSE). The kernel programs are licensed MIT or GPL-2.0. See also the [changelog](CHANGELOG.md) and the [security policy](SECURITY.md).
