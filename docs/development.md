# Working on Vigil

## Tools

Go as named in `go.mod`, `golangci-lint` 2, `govulncheck` and `shellcheck`. The compiler for the kernel programs and the virtual machine need no root and nothing installed:

```sh
make tools
```

unpacks clang 19, libbpf headers and QEMU into `~/.cache/vigil-lab`. A user who may open `/dev/kvm` can run everything here.

## Everyday

| Command | Does |
| --- | --- |
| `go test ./internal/<package>` | The tests of one package |
| `make check` | Every check that needs no virtual machine: format, lint, tests with the race detector, the kernel object, known vulnerabilities |
| `make fuzz` | Every parser for a few seconds, `FUZZ_TIME=1m` for longer |
| `make bpf` | The kernel programs. Commit the object together with the source; `make check` compares them |
| `make dist VERSION=1.2.3` | A release in `dist/`. The same commit gives the same bytes |
| `VIGIL_DEMO=full go test -run TestShow ./internal/ui` | The screen with an invented fleet. Also `mess`, `quiet`, `live` and `empty` |

## The attack range

The range is a disposable Debian machine with systemd, sshd and Docker, and an owner who deploys, updates and restarts it. It needs KVM and about 2 GB of free memory.

```sh
range/vm.sh prepare          # once: make the image every run starts from
make range-tools
range/range.py armed         # attacks on a server that refuses, and ordinary work
range/range.py rehearsing    # the same on a server that only records
range/range.py laundering    # root in a service tries to get others to act for it
range/range.py care          # the owner's responses, sabotage, packages, two servers
range/budget.py              # what it costs, on a machine left with --keep
```

Modes can run at the same time, each with its own machine. `--only "restarts"` runs the cases with that in their name, and `--keep` leaves the machine for a look:

```sh
export VIGIL_RUN=~/.cache/vigil-lab/armed VIGIL_VM_PORT=22731
range/vm.sh ssh              # as root on the machine
range/laptop.sh vigil log web-1
```

`range/vm.sh stop` throws it away. Results are written to `range/results/`; commit them before a release.

An attack passes when it fails and its owner hears of it. Work passes when it succeeds and nobody hears anything. When you add a rule or change what counts as normal, add both: the attack it stops, and the ordinary thing that looks most like it.

## Where things are

```text
bpf/                 the kernel programs (C)
internal/fact        what a journal can hold
internal/{identity,answer,trust,habit,judge,story}
                     decide, without input or output
internal/sensor      the part with root: labels, habits, scans, the journal
internal/node        the part with network: stories, messages, links
internal/{journal,link,pager,view,writer,ui,archive}
                     signed logs, copying, messages, questions, the model, the screen, packages
internal/cli         the commands
packaging, scripts   units, the package, releases
range                the attack range
```

`internal/architecture_test.go` keeps the deciding packages free of input and output, and the sensor free of the internet.

## Kernel programs

[kernel.md](kernel.md) is the contract. `probe weigh` in the range shows how close each program is to the verifier's limit, and `probe cost <command>` what each costs while something runs. Tests compare every structure and constant with `bpf/vigil.h`, and every field and hook with the running kernel.

## Ask a real model

`internal/writer` has an evaluation with invented stories, some of which try to give the model orders. It costs money and leaves the machine, so it runs only when `VIGIL_EVAL_URL`, `VIGIL_EVAL_MODEL` and `VIGIL_EVAL_KEY` are set:

```sh
go test -count=1 -run TestEvaluate ./internal/writer
```

## Release

1. `make check`, and all modes of the range. Commit the results and the changelog.
2. Tag `v1.2.3` on `main`. The release workflow runs the checks again, builds twice, compares, attests where the files came from and publishes them.
3. Anyone can check a download with `gh attestation verify vigil_1.2.3_amd64.deb --repo mmrzaf/vigil`, or build the tag and compare the digests.
