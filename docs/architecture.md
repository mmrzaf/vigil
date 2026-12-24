# Architecture

Vigil is one Go binary, `vigil`, and a set of kernel programs embedded in it.

```text
 host                                                   owner's laptop
┌───────────────────────────────────────────┐          ┌──────────────────────────┐
│ kernel   authors, rules, facts            │          │ vigil (commands)         │
│    ▲ maps        │ ring buffer            │          │   │ signs answers        │
│    │             ▼                        │   ssh    │   ▼                      │
│ vigil sensor   root, no network           │◀────────▶│ vigil node ──▶ vigil ui  │
│    │ signed journal   ▲ signed answers    │          └──────────────────────────┘
│    ▼                  │                   │                    ▲ ssh
│ vigil node     network, no root ──────────┼──▶ Telegram        ▼
└───────────────────────────────────────────┘          another host's vigil node
```

## Parts

| Part | Runs as | Does |
| --- | --- | --- |
| Kernel programs | kernel | Keep authors, refuse, report facts |
| `vigil sensor` | root, no internet sockets | Loads the kernel programs, labels logins, learns habits, rescans the host, writes the host's journal, applies the owner's answers |
| `vigil node` | user `vigil`, no privileges | Copies journals, builds stories, judges, sends messages, notices silence |
| `vigil session` | root, started by PAM | Hands a new login to the sensor and waits for its label |
| `vigil link` | user `vigil`, started by sshd | Joins an SSH connection to the local node |
| `vigil <command>` | the owner | Reads the node's store, signs answers |
| `vigil ui` | the owner, loopback only | The live screen |

The part with root never talks to the internet. The part that talks to the internet has no root, and cannot write the host's journal because it does not hold the key.

## Who writes what

Each piece of state has one writer.

| State | Writer |
| --- | --- |
| Kernel maps: authors, doors, guarded sockets, habits, rules | sensor |
| Host journal, `/var/lib/vigil/journal` | sensor |
| Habits, scan results, earlier versions of doors, `/var/lib/vigil/sensor` | sensor |
| Node journal and store, `/var/lib/vigil/node` | node |
| Owner's journal, `~/.local/share/vigil/owner` | the command that signs, one at a time under a lock |

Stories, receipts and counts in the node's store are derived. They can be rebuilt from the journals.

## Journals

An entry holds a sequence number, the hash of the entry before it, the time and a body, and is signed with its writer's Ed25519 key. A node accepts an entry only when the signature is right and it continues the chain. Two different entries with the same number are proof that a journal was rewritten, and that is a page.

There are three kinds of writer: a host's sensor (facts), a node (receipts for messages it sent) and the owner (answers). The owner's journal names every host and node key, so a node needs only the owner's public key to know whom to believe.

A journal is cut into segments. Old segments are dropped after the retention period, and the hash before the first kept entry is recorded so the chain still verifies.

## Links

Two nodes talk over SSH. The dialling side runs `ssh` with the owner's configuration, and the other side's `authorized_keys` allows that key to run `vigil link` and nothing else. No port is opened, and either side can be the one that dials. Once connected, each side sends what the other lacks and then new entries as they are written.

The sensor signs a short statement of its latest entry every 15 seconds. It travels with the link and is what tells a stopped sensor from a broken connection. A sensor that says it wrote more than anybody gets to see is a page as well.

## From fact to message

1. The kernel reports a fact, or a rescan finds a difference no fact explains.
2. The sensor adds names (which service, which key, which container), removes secrets and appends it to the journal.
3. The node adds it to a story and judges it. Judging is a pure function of the fact. An answer names the last journal entry the owner had seen. What a service did after that is a new story, whichever arrives first and whatever the clocks say.
4. If the verdict calls for a message, the host's own node sends it and writes a receipt. If no receipt appears in time, the next node sends it. Two messages are possible after a broken link; silence is not.

5. If a model is configured, the message gets a few sentences added once it has been sent. See [decision 0009](decisions/0009-model-writes-never-decides.md).

## Comparing with packages

`vigil prove` is an answer like any other: signed on the laptop, carried to the host, and answered with facts in the host's journal. For `--deep` the host sends a short digest of each file its packages delivered. The laptop fetches the packages with its own apt, which checks their signatures, and compares. An intruder who edited the host's own lists cannot edit those.

## Dependency direction

`fact`, `identity`, `answer`, `trust`, `habit`, `judge` and `story` decide and do no input or output. Everything else may depend on them; they depend on nothing but each other. A test enforces this.

## Files and storage

- `/etc/vigil/vigil.toml`: settings. `enroll` writes them; [operations](operations.md#all-settings) lists them.
- `/etc/vigil/env`: secrets, for root and the node.
- `/etc/vigil/links`: the public keys other nodes connect with. Each can run `vigil link` and nothing else.
- `/sys/fs/bpf/vigil`: kernel programs and maps that outlive the sensor.
- The node keeps its store in SQLite.
