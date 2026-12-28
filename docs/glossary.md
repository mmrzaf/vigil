# Glossary

The words Vigil uses, in the code, the commands and the messages. Each concept has one name.

**Host**: a server Vigil protects. *Avoid:* machine, target, endpoint.

**Owner**: the person the host belongs to, known by the key made with `vigil init`. *Avoid:* admin, operator, user.

**Author**: who a process is acting for: the owner, a stranger, a service or the system itself. Becoming root does not change it. *Avoid:* actor, principal, subject.

**Stranger**: the author of a login whose key the owner has not approved, or whose approved key came from a place nobody has confirmed. *Avoid:* attacker, unknown user.

**Robot**: a login that is not a person: a tunnel, a backup, Vigil's own link. It is approved by its key and has habits like a service. *Avoid:* machine user, bot, system account.

**Job**: a container that does one thing and goes. Its habits belong to its image.

**Service**: a systemd unit or a container that runs on the host. *Avoid:* app, workload, process group.

**Deployer**: a service the owner has said changes containers for them, such as a pipeline worker. What deploying takes is then no news. *Avoid:* CI, runner.

**Door**: a file or folder that decides who can get in or what somebody trusted will run later: keys, accounts, sudo rules, login configuration, units, scheduled jobs, programs. *Avoid:* sensitive file, asset.

**Tree**: a folder in which no service has any business, however deep, such as `/usr`.

**Guarded socket**: a local socket that can make a trusted process act for the caller, such as Docker's or systemd's.

**Habit**: something a service has been seen to do and may keep doing: a program it runs, a guarded socket it uses, whether it talks to the internet. *Avoid:* baseline, profile, whitelist.

**Phase**: the part of a service's life a program habit belongs to: while it starts, while it runs, or when it is asked to from outside, as `docker exec` does.

**Settling**: the hour after a service is new or has a new image, in which ordinary news is recorded and not refused.

**Power**: something that gives a service control of the host by itself, such as loading kernel code or mounting.

**Rule**: one kind of refusal the kernel can make. A rule is *off*, *rehearsing* or *armed*. *Avoid:* policy, detection.

**Rehearsing**: a rule records what it would have refused and refuses nothing.

**Armed**: a rule refuses.

**Resting**: a rule is armed and refuses nothing for now, because the sensor does not have what the rule goes by. *Avoid:* disabled, degraded.

**Fact**: one thing that happened on a host, or was refused, with its author. *Avoid:* event, log line, observation.

**Journal**: an append-only, signed and hash-chained list of entries by one writer. *Avoid:* log, audit trail.

**Sensor**: the part of Vigil on a host that has root and no network. It writes the host's journal.

**Node**: the part of Vigil that has network and no root. Hosts run one, and so does the owner's laptop. *Avoid:* agent, collector, hub.

**Link**: the connection over which two nodes copy each other's journals.

**Story**: everything one author did in one go, with one verdict. *Avoid:* incident, alert.

**Verdict**: what a story deserves: *quiet* (recorded), *notice* (a silent message) or *page* (a message that makes a sound).

**Answer**: a decision signed by the owner, such as "that was me" or "arm this rule". *Avoid:* command, approval, acknowledgement.

**Place**: the network a login came from. A place is known once the owner confirms it, and for as long as the laptop's own link comes from there. A login that was there before the link is confirmed when the link arrives. After a restart the laptop has two minutes to come back.

**Proof**: a host compared with its packages. What it cannot explain is a **finding**, and the owner can **vouch** for one.

**Range**: the disposable machine on which Vigil is attacked and put to ordinary work before a release.
