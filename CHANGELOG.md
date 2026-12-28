# Changelog

All notable changes to Vigil are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
