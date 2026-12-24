# Vigil

Vigil protects a few Linux servers run by one person: it knows who every process acts for, refuses what does not belong, and explains every change. Start with `docs/product.md` (what it does), `docs/architecture.md` (parts and who writes what), `docs/kernel.md` (the contract with the kernel programs) and `docs/threat-model.md`. The words in `docs/glossary.md` are the only names for their concepts.

Follows iso 0.1.0. Conditions that hold: `cli tool`, `persistent state`, `async messaging`, `model-assisted`, `repository`. Exceptions are decision records.

## Commands

- Quick: `go test ./internal/<package>`, `go vet ./...`.
- Full gate without a virtual machine: `make check`.
- Kernel programs: `make bpf` after any change in `bpf/`, and commit the object with the source. `make tools` fetches the compiler without root.
- The attack range needs a virtual machine and about 1.5 GB of free memory: `docs/development.md`.

## Decisions you cannot see in the code

- A rule that could take a server down has to let go by itself. Never add a refusal that ignores the sign of life.
- Test refusals in the attacker's direction too: can a restricted author get a trusted process to do it for them?
- The sensor has root and never gets an internet socket. The node has the network and never gets root. A feature that needs both is split.
- Never claim more than was checked. The words are *refused*, *seen*, *probably* and *unknown*.
- Names, addresses and keys in tests and documents are invented: `web-1`, `shop`, `203.0.113.0/24`.
- Below 1.0.0 a stored or signed format may change. The changelog then says what the owner has to do; there is no silent migration.
