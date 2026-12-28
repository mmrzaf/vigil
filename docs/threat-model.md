# Threat model

## What is protected

The host's integrity: who can log in, what runs, and the record of what happened. Data inside an application is protected only as far as the application protects it.

## Who is expected

| Attacker | Starts with | Meets |
| --- | --- | --- |
| Scanner | Network access | Counted. Nothing else changes |
| Holder of a stolen or added key | A login | `stranger`, unless the key is approved and the place is known |
| Exploiter of a web application | Code running in a service | `shell`, `program`, `doors`, `reach`, `outbound`, `power` |
| Root inside a service | Root, with the service's author | The same rules. Root is not an author |
| Malicious image or package | A deploy or upgrade the owner allowed | Recorded with its author. See the limits |
| Thief of one host | Everything on that host | The other nodes keep its history and notice its silence |

## Getting a trusted process to act

The weakness of any label is a trusted process that does what a restricted one asks. These are the known routes, and what closes each one. `range/range.py laundering` tries them as root inside a compromised service that may run any program it likes.

| Route | Closed by |
| --- | --- |
| Asking systemd to start something, over its socket or the bus | Both are guarded. For root the bus counts as systemd |
| Asking the systemd of an account, `systemd-run --user` | Its sockets are guarded in the same way |
| Asking Docker or containerd | Their sockets are guarded |
| Dropping a unit, a drop-in or a scheduled job, also under `/run` | Their folders are doors |
| Hooks and settings that the system's own jobs run: log rotation, dpkg, ifupdown, udev, tmpfiles, certificate renewal | Doors |
| Replacing a program or a library that somebody trusted will run | `/usr` is closed to services as a whole, and so are dpkg's own files |
| Replacing a script that another service or timer runs from an unusual place | What each service runs is remembered, and is a door for every other |
| What programs keep hidden in the home of somebody who logs in: editors, shells, git | Closed to services, except for caches |
| Changing a file through a second name | A hard link to a door counts as changing it |
| Moving `/etc` away and a copy into its place, or mounting over it | Folders above doors cannot be moved, and mounting is `power` |
| Logging in again locally | The new login is judged by its own key, and loopback is never a known place |
| The owner's terminal multiplexer or key agent | Sockets of programs in the owner's sessions are guarded |
| Typing into the owner's terminal | `power` |
| Injecting into another process | `ptrace` and writes to process memory are `power` |
| Loading kernel code, raw disks, core dump handlers, `binfmt_misc` | `power` for services. Strangers hold no capabilities at all |
| A setuid program, or one with capabilities of its own | A stranger cannot start one, and a service cannot make one |
| Moving to another control group | A login's author does not follow the control group, and moving is `power` |
| Docker's notes about its containers | Closed to services on the host |

## Vigil as a target

| Threat | Answer |
| --- | --- |
| Holding up the disk | The sensor waits and is not restarted. After 60 seconds the rules lift, because logins cannot be labelled meanwhile. They refuse again when the disk answers, and the owner is told how long it took |
| Killing or pausing the sensor, or the node that tells the owner | Refused for services and strangers. Someone trusted can do it: rules lift after 60 seconds at most, and another node pages |
| Removing its programs from the kernel | Refused for services and strangers. The sensor puts them back and pages |
| Taking away the login helper or the sensor's memory | Refused for services and strangers. Someone trusted can do it: the rules that need it rest, and that is a page |
| Coming in while the sensor is off | The login and what it did are found when it is back, by the SSH server's log and by the kernel's buffer |
| Holding the journal back | The sensor signs how far its journal goes. A journal that stops short of that is a page |
| Rewriting history | Signed chain, copied off the host within about a second. A rewrite is a page |
| Changing the journal, or what the sensor and the node keep | Refused for services and strangers, except for the node in its own folder |
| Taking over the node | No privileges, no signing key for facts, cannot lift a rule |
| Forging an answer | Answers are signed on the laptop, name one host, and are used once. Orders expire after an hour |
| Making it refuse the owner | The ways in and the ways to tell the owner do not depend on habits: the SSH server, logins, the node and its links |
| Taking over a link key | It can only copy journals. It reads history and changes nothing |
| Hostile text in logs and names | Treated as data everywhere, cut to length, escaped on output. Printed commands contain only values that were parsed |
| Text aimed at the language model | The model decides nothing, has no tools, and sees placeholders. Its reply must match a schema and cite facts that exist |
| Filling the disk or the buffer | Bounded sizes everywhere. What is dropped is counted and reported |

## Limits

- A kernel exploit defeats it, as does replacing the kernel or booting another system.
- Trust passes through authors. A compromised laptop, deployer or package source acts as the owner allowed it to, and a deployer can use Docker, which is as good as root. New keys, accounts and public ports still send a notice whoever made them.
- Someone who already acts as the owner can stop the sensor and work without rules. The owner is paged.
- Docker access is decided by who asks, not by what is asked.
- An attack that stays inside a service, such as reading its own database or changing its own files, is not refused.
- **Whatever the owner runs acts as the owner.** A program, `Makefile` or script in a folder that a service can write to, run by the owner by hand, does what the service put into it. The same goes for a scheduled job that starts an interpreter with a script as its argument, `sh /srv/app/job.sh`: Vigil remembers programs, not arguments.
- A service that opens no port of its own is starting up for its first minute, and what it does while it starts is not refused then.
- An image build may run any program and talk to anybody. A malicious package in it acts there, and in the image that comes out of it.
- For an hour after a deploy, new programs that are part of the new image are recorded and not refused.
- Moves to other machines on a private network are not refused for services. Only going out to public addresses is.
- Programs in an owner's session that opened their sockets before Vigil came are found when the sensor next looks, at the latest ten minutes after it starts.
- Habits describe what a service did while rehearsing. If it was already compromised, so are its habits. `vigil prove` lists what nothing explains.
- An approved key counts as the owner's at the address the laptop's link comes from. Somebody with a stolen key behind the same address, such as in the same café, is taken for the owner. Loopback never counts, and an address many people share can be marked with `vigil place share`.
- A stolen key used from an address before the laptop comes there is a stranger's until it does, and the owner's from then on, like one used after it.
- A shell in a job is no page when the job has no port and no power over the host. A malicious package in such a job can start one, and what it reaches for after that is judged as always.
- When one server first connects to another, it believes the SSH key it meets and holds the other to it from then on. Somebody in between at that moment could read the copied journals. They could not change an entry or answer for the owner.
- A login waits up to 20 seconds for its label. When the sensor cannot answer in that time, because it hangs or the disk does, the login goes on, and what it does until the sensor finds it is recorded and not refused.
- `vigil prove` believes the host's kernel. `--deep` finds changed files on a host whose lists were edited, and not on one whose kernel lies about files.

## Personal data

Journals hold account names, network addresses, key fingerprints and file paths of the owner's own hosts, for the purpose of saying who did what. They stay on the owner's nodes and are removed after the retention period, 180 days by default. Messages carry the same data to the configured channel. The language model, when configured, receives placeholders instead of names and addresses.
