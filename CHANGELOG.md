# Changelog

All notable changes to Vigil are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.1] - 2026-12-31

Update the laptop and every server together; the kernel programs and sensor must be installed as a pair.

### Fixed

- Capability checks, socket connections and outbound connections made by a service manager or container runtime while it is still preparing a unit or container are no longer attributed to that unit or container. Container healthchecks and GitMan builds stop appearing as `power:sys_admin`; use by the service's own process is still reported.

## [0.3.0] - 2026-12-30

Update the laptop and every server together; labels and habits survive, and the kernel programs and sensor must be installed as a pair.

`vigil enroll` no longer signs the key and place the server reports. Confirm them for that host with the `vigil key approve ... --host <name>` and `vigil place approve ... --host <name>` commands it prints. An undo order now names the last journal entry the owner had seen, so it restores only what was seen; an undo order signed before 0.3.0 lacks that position and acts on all remembered changes for its author. Changes remembered before 0.3.0 have no position either and count as older than any new order.

### Security

- A stranger may no longer make a hard link to a guarded file from outside the temporary folders.
- Restricted services cannot read Vigil's own private files: the sensor and node keys, `/etc/vigil/env`, and Vigil's state. A guarded service such as the node may still read what it keeps.
- `CAP_SYS_ADMIN`, `CAP_NET_ADMIN` and `CAP_SYS_TIME` are refused as powers of a restricted service, matching the judge and Docker inspection.
- Guarded sockets are protected by path as well as inode: `/run/docker.sock`, containerd's socket, the system bus and Vigil's own sockets cannot be replaced, a renamed socket keeps its class, and the node socket is classified for links.
- A link peer cannot skip a valid range of a journal or exhaust node memory with unbounded journal headers.
- `vigil enroll` no longer approves the server-reported owner key or place, the laptop link key is bound to the host, and a link key must be one plain line.
- Terminal output escapes untrusted names and control characters.

### Fixed

- An orderly stop lets the rules go first, signs the stop and closes the journal; a closed kernel feed stops cleanly instead of leaving rules standing.
- Skipped kernel facts are reported as `SensorBlind`.
- Undo puts back only changes recorded at or before the entry the owner had seen.
- An answered story does not page again when an already-seen fact arrives afterwards or on a new node.
- Silence receipts are keyed by the last signed sign of life, so another node's clock cannot suppress or duplicate a page.

## [0.2.0] - 2026-12-28

Vigil rings less often and for better reasons, after its first days on a real server.

Update every server before you name a deployer: 0.1.0 does not understand that answer.

### Added

- `vigil deployer` names the services that deploy for you. Their deploys are recorded without a message, and what deploying does not need still pages.
- A message when the disk stops answering, with how long it took.

### Changed

- A page is sent once and no longer every six hours. What nobody answered comes back in the daily digest, which then makes a sound.
- A login with your key from a new place waits two minutes for your laptop's own link before it asks whether it was you. If the link arrives, the login counts as yours. Reaching for root still pages at once.
- A shell in a container that does one job and goes is no page, unless the job has a port or power over the host.

### Fixed

- A disk that stops answering no longer gets the sensor restarted.
- Different runs of the same job no longer count as gaining power over the host each time.
- `vigil habits` no longer lists habits you had it forget.

## [0.1.0] - 2026-12-24

The first release. It is young: let it watch for a week before you arm anything, and expect formats and commands to change before 1.0.0.

### Added

- Kernel programs that keep every process's author and refuse what does not belong, with eight rules that rehearse until they are armed.
- A sensor that labels logins, learns habits, finds what changed and who changed it, and writes a signed journal.
- Nodes that copy journals to each other over SSH, tell stories by Telegram or webhook, take turns, and notice silence.
- Commands to look (`show`, `why`, `log`, `doors`, `habits`, `prove`, `ask`, `doctor`), to decide (`mine`, `intruder`, `freeze`, `undo`, `arm`, `allow`, `key`, `place`) and to set up (`init`, `enroll`, `connect`).
- An optional language model that puts stories into words and decides nothing.
- A Debian package and reproducible releases.
- An attack range that attacks a disposable server and does its ordinary work.
