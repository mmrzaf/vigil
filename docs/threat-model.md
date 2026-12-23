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

The weakness of any label is a trusted process that does what a restricted one asks. These are the known routes and what closes each one.

| Route | Closed by |
| --- | --- |
| Asking systemd to start something | Its private socket and the system bus are guarded |
| Asking Docker or containerd | Their sockets are guarded |
| Dropping a unit, a drop-in or a scheduled job | Their folders are doors |
| Replacing a program root will run | The folders on the path, and the folders deploys are read from, are doors |
| Logging in again locally | The new login is judged by its own key, and loopback is never a known place |
| Attaching to the owner's terminal multiplexer | A stranger reaches only sockets it made itself |
| Injecting into another process | `ptrace` and writes to process memory are refused |
| Loading kernel code, writing raw disks | `power` for services. Strangers hold no capabilities at all |
| A setuid program | A stranger cannot start one |
| Moving to another control group | A login's author does not follow the control group |

## Vigil as a target

| Threat | Answer |
| --- | --- |
| Killing or pausing the sensor | Refused for services and strangers. Someone trusted can do it: rules lift after 60 seconds and another node pages |
| Rewriting history | Signed chain, copied off the host within about a second. A rewrite is a page |
| Taking over the node | No privileges, no signing key for facts, cannot lift a rule |
| Forging an answer | Answers are signed on the laptop, name one host, and are used once |
| Taking over a link key | It can only copy journals. It reads history and changes nothing |
| Hostile text in logs and names | Treated as data everywhere, cut to length, escaped on output. Printed commands contain only values that were parsed |
| Text aimed at the language model | The model decides nothing, has no tools, and sees placeholders. Its reply must match a schema and cite facts that exist |
| Filling the disk or the buffer | Bounded sizes everywhere. What is dropped is counted and reported |

## Limits

- A kernel exploit defeats it, as does replacing the kernel or booting another system.
- Trust passes through authors. A compromised laptop, deployer or package source acts as the owner allowed it to. New keys, accounts and public ports still send a notice whoever made them.
- Someone who already acts as the owner can stall the sensor, wait 60 seconds, and work without rules. The owner is paged.
- Docker access is decided by who asks, not by what is asked.
- An attack that stays inside a service, such as reading its own database, is not refused.
- A trusted scheduled job that runs a script from a service's own data folder can still be made to act for that service. `vigil doctor` lists such jobs where it can see them.
- Habits describe what a service did while rehearsing. If it was already compromised, so are its habits. `vigil prove` lists what nothing explains.

## Personal data

Journals hold account names, network addresses, key fingerprints and file paths of the owner's own hosts, for the purpose of saying who did what. They stay on the owner's nodes and are removed after the retention period, 180 days by default. Messages carry the same data to the configured channel. The language model, when configured, receives placeholders instead of names and addresses.
