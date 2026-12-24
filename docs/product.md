# What Vigil does

Vigil protects a handful of Linux servers that one person runs. Its promise is that a break-in fails, and that the owner can always say who changed what.

A monitor that tells you whether your servers work is a different product. Vigil tells you whether they are still yours.

## It knows who is acting

Every process carries its author in the kernel. The author is decided once, at the root of a process tree, and every child inherits it: through `sudo`, through a new shell, through a program that detaches itself.

| Author | How it is decided |
| --- | --- |
| Owner | An SSH login with an approved key from a known place or from where your laptop's Vigil is connected, or the provider's console |
| Stranger | Any other login. Your own key from a place nobody has confirmed counts as one until you say it was you |
| Robot | A login with a key approved for one job, such as a tunnel or a backup. It has habits like a service |
| Service | The systemd unit or container the process was started in |
| System | The kernel, systemd itself and Vigil |

The check is always *who are you*, never *which user are you*. A stranger who becomes root is a stranger.

## It refuses what does not belong

| Rule | Refuses |
| --- | --- |
| `stranger` | A stranger writing outside temporary folders, reading what is not public, gaining privileges, opening connections, or reaching local sockets |
| `shell` | A service starting a shell that is wired to a network connection. Learning never allows this; only your word does |
| `program` | A service starting a program it does not normally run, that runs from memory, or that appeared after the container started |
| `doors` | A service changing a door: what decides who gets in, or what somebody trusted will run, load or act on later |
| `reach` | A service using a guarded socket it does not normally use: Docker's, systemd's, or that of a program in your own session |
| `outbound` | A service that never talks to the internet starting to |
| `power` | A service loading kernel code, mounting, writing to raw disks, changing kernel settings, inspecting other processes or typing into a terminal, when it normally does not |
| `self` | Anyone but the owner and the system interfering with Vigil |

The owner writes no policy. Habits are learned while the rules rehearse, and `vigil arm` shows them before anything is refused. What gives a service control of the host is only learned on the first day, and so is the first shell of a service that is up and running; after that it needs the owner's word.

## It tells you once, as a story

Everything one author did in one go is one story. A story has one verdict, one message that is updated as the story grows, and a new sound only when it gets worse.

- **Quiet:** recorded, and named in the digest when it changed a door.
- **Notice:** a silent message.
- **Page:** a message that makes a sound, repeated every six hours until the owner answers. Whatever Vigil refuses a service is a page: either somebody is inside it, or Vigil is in its way.

Failed break-in attempts are counted in the digest and never sent on their own.

## It answers questions

| Command | Answers |
| --- | --- |
| `vigil` | Is anything waiting for me? |
| `vigil show <story>` | What happened, who did it, and which rule decided? |
| `vigil why <file, port, key or container>` | Who last changed this, when and how? |
| `vigil log <host>` | What happened on this host? |
| `vigil doors <host>` | Who can get in, what is open, what is as good as root? |
| `vigil habits <host>` | What does each service normally do? |
| `vigil prove <host>` | Which programs and doors does nothing explain? `--deep` compares with the packages themselves, not with the host's own lists |
| `vigil ask <question>` | The same journals, in words, if a model is configured. The entries it rests on are always shown |
| `vigil doctor` | Does everything here work, and what is to be done if not? |
| `vigil ui` | All of it on one screen: who did what, and when |

## It lets you decide

Decisions are signed on the owner's laptop and carried to the hosts. A host can pass one on but cannot forge one.

| Command | Decides |
| --- | --- |
| `vigil mine <story>` | That was me. With `--always`, trust that key or place from now on |
| `vigil intruder <story>` | It was not me. Prints how to contain it and what to clean up |
| `vigil freeze <story>` | Pause the author's processes without killing them |
| `vigil undo <story>` | Put back the doors that author changed |
| `vigil arm <host>`, `vigil rehearse <host>` | Start refusing, or go back to recording |
| `vigil allow <host> <service> <habit>`, `vigil forget …` | Accept a habit, or take that back |
| `vigil key`, `vigil place` | Which keys are yours, and where you log in from |
| `vigil prove <host> --accept` | What nothing explains is as it should be |

## What it does not do

- Measure uptime, load, disk, certificates or backups.
- Search logs, capture packets or scan for vulnerabilities.
- Act on its own beyond refusing: it never kills, blocks an address, or restores a file unless the owner signs for it.
- Let a language model decide anything.
- Open a port on a host, or show a web page anywhere but on the owner's laptop.
- Support container-based virtual servers, Kubernetes, or anything but 64-bit x86 Linux with a recent kernel.
