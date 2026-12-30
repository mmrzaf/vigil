# The kernel part

The programs in `bpf/` run inside the kernel as BPF LSM programs. They keep every process's author, make the refusals and report facts. This document is the contract between them and the sensor.

## Authors

An author is `{kind, flags, origin}`, kept in task storage.

- **Inheritance** happens in `task_alloc`, which covers every way of making a task, including kernel worker threads that act for a process.
- **Services** are recognised by control group. When systemd starts a unit, or a container runtime moves a process into a container, the task's author becomes that control group. A login's author never changes this way, so a stranger cannot leave the label behind by moving to another group.
- **Logins** are labelled by the sensor before the session's first command. A PAM session hook hands over the login's process, key and address and waits for the answer.
- **Robots** are logins labelled as services of their own. Their label is fixed and does not follow the control group.
- **A task with no label** takes its thread group leader's. Failing that, it is the service of its control group.

`origin` identifies the login, or the control group of the service. Everything one origin did belongs together.

| Flag | Meaning |
| --- | --- |
| `ARRIVING` | sshd is still setting the session up, as root. Ends at the first program |
| `VIA_RUNTIME` | The process entered a container from outside, as `docker exec` and health checks do. It did not come from the service |
| `ENTERING` | Still the runtime's own process, on its way into a container |
| `ARRANGING` | systemd made the process and still prepares the unit from inside it. Ends at the unit's own program. It goes by who made the process, not by the program's name |
| `FIXED` | The label does not follow the control group |
| `VIGIL` | The sensor itself |

## Phases

What a service does while it starts, while it runs, and when a runtime puts a process into it from outside are three different habits. A shell that starts an application must not make shells normal for the application.

Startup lasts 60 seconds, or until the service opens a port, whichever comes first: before that, nobody can get at it from outside. What is a habit while running is one at startup as well.

## Rules

| Rule | Hooks | Decided by |
| --- | --- | --- |
| `stranger` | `file_open`, `path_*`, `capable`, `bprm_check_security`, `socket_connect`, `socket_sendmsg`, `unix_stream_connect`, `unix_may_send`, `userns_create`, `task_kill`, `ptrace_access_check` | The author is a stranger |
| `shell` | `bprm_check_security` | The program is a shell or an interpreter, and its input or output is an internet socket |
| `program` | `bprm_check_security` | The program is not a habit in this phase, is on a memory filesystem, was changed after the container started, or is handed a connection |
| `doors` | `file_open`, `path_mknod`, `path_mkdir`, `path_symlink`, `path_link`, `path_rename`, `path_unlink`, `path_rmdir`, `path_truncate`, `path_chmod`, `path_chown` | See below |
| `reach` | `unix_stream_connect` | The socket is guarded and not a habit. For root, the system bus counts as systemd: it does what root asks |
| `outbound` | `socket_connect`, `socket_sendmsg` | The service is not known to go out and the address is public |
| `power` | `capable`, `file_open`, `sb_mount`, `move_mount`, `file_ioctl`, `ptrace_access_check` | A strong capability, a raw disk, a kernel setting, another control group, a mount, or typing into a terminal, and not a habit |
| `self` | `task_kill`, `ptrace_access_check`, `file_open`, `unix_stream_connect` | The target is Vigil |

A program that is many tools in one, such as busybox, is told apart by the tool it is asked to be.

## Doors

A door is found in four ways, because a file can be reached in more than one:

- **By folder** (`doors`): every entry of a folder whose entries are doors, by the folder's inode.
- **By name** (`named_doors`): a file by its folder and name, so that it is found again when it is replaced, and before it exists.
- **By inode** (`doors`): the file itself, so that another link to it changes nothing.
- **By tree** (`trees`): folders in which no service has any business, however deep, such as `/usr`. This walks up to the root, so it is only asked about what restricted services change.

Making a hard link to a door counts as changing it. Folders with doors anywhere below them (`above`) cannot be moved or replaced by a service. Vigil's own private files (`self`) cannot be read by services either; the node may read what it keeps, and the owner and the system read everything.

A door's value can carry the number of the only service that runs the program behind it. That service may change it, because it gains nothing by it. The node's folder carries the node's number in the same way.

## What a new version excuses

For an hour after a service is new or has a new image, ordinary news is recorded and not refused: programs, going out, the bus for others than root. A program that is not from the image, runs from memory or is handed a connection is not excused, and neither is anything that gives power over the host.

A control group the sensor has not looked at yet was made a moment ago by systemd or a runtime. What it does is recorded only, and what they do inside it while they still prepare it is not the service's and is left out.

A step of an image build runs what it has just fetched or made, so the rules `program` and `outbound` do not hold it. The others do. It is recognised by its control group, which only Docker makes, and by Docker not listing it.

## Refusing safely

A rule refuses only when it is armed **and** the sensor has given a sign of life in the last 60 seconds. An orderly stop takes the sign of life back at once. If the sensor stalls or is removed, every rule lets everything through. This is deliberate: a tool that can take a server down is worse than the problem it solves.

Some things are never left to habits, because no mistake in learning may lock the owner out or keep them from being told: the programs of the SSH server, the systemd that runs for each account, `vigil-node`, and the links between nodes.

A rule also rests, armed or not, while the sensor does not have what the rule goes by:

- `stranger`, when logins cannot be labelled: the login helper's line is gone from `/etc/pam.d/sshd`, as after an upgrade that brings its own file, the program is gone, or the SSH server does not use PAM. Everybody would be a stranger, the owner too. Sessions without a label are then not held by any other rule either. It refuses again within two seconds of the line being back.
- The rules that go by habits, `program`, `doors`, `reach`, `outbound` and `power`, when the order to arm is older than the sensor's first look at this host. Then its memory was lost or the host was set up anew, and what the host does every day would be refused. They refuse again when the owner arms them again.

Either is a page. The sensor signs which rules rest together with its sign of life, so that `vigil` never calls such a rule armed. Only somebody the owner trusts can bring it about: the files are doors, and Vigil's own are closed.

The programs and maps stay in the kernel while the sensor restarts, so an upgrade loses no labels. The sensor checks that they are still pinned and puts them back if somebody removed them.

## Facts

Facts reach the sensor through a ring buffer that outlives it. A fact holds the rule, whether it was seen, would have been refused or was refused, the author, and up to six ancestors with their programs. When the buffer is full the kernel counts what it dropped, and the sensor records the count and looks at the doors itself.

The same thing by the same author is reported once in ten seconds, and one author cannot use up the buffer. Ordinary activity is not reported. A service starting a program it always starts produces nothing.
