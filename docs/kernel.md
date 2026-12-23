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

A process that entered a container through the runtime, as `docker exec` and health checks do, is marked `VIA_RUNTIME`. It did not come from the service itself.

## Rules

| Rule | Hooks | Decided by |
| --- | --- | --- |
| `stranger` | `file_open`, `inode_*`, `path_*`, `capable`, `bprm_check_security`, `socket_connect`, `socket_sendmsg`, `unix_stream_connect`, `unix_may_send`, `userns_create`, `task_kill`, `ptrace_access_check` | The author is a stranger |
| `shell` | `bprm_check_security` | The program is a shell, and its input or output is an internet socket |
| `program` | `bprm_check_security` | The path is not a habit, is on a memory filesystem, or its inode changed after the container started |
| `doors` | `file_open`, `inode_create`, `inode_link`, `inode_symlink`, `inode_mkdir`, `inode_mknod`, `inode_rename`, `inode_unlink`, `inode_rmdir`, `inode_setattr` | The inode or its folder is in the `doors` map |
| `reach` | `unix_stream_connect` | The socket is in the `guarded` map and is not a habit |
| `outbound` | `socket_connect`, `socket_sendmsg` | The service is marked "never goes out" and the address is public |
| `power` | `capable`, `file_open` | The capability or raw device is not a habit |
| `self` | `task_kill`, `ptrace_access_check`, `bpf`, `file_open` | The target is Vigil |

## Refusing safely

A rule refuses only when it is armed **and** the sensor has given a sign of life in the last 60 seconds. If the sensor stops, stalls or is removed, every rule lets everything through. This is deliberate: a tool that can take a server down is worse than the problem it solves.

The programs and maps stay in the kernel while the sensor restarts, so an upgrade loses no labels.

## Facts

Facts reach the sensor through a ring buffer. A fact holds the rule, whether it was seen, would have been refused or was refused, the author, and up to six ancestors with their programs. When the buffer is full the kernel counts what it dropped, and the sensor records the count.

Ordinary activity is not reported. A service starting a program it always starts produces nothing.
