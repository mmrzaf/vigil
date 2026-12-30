# Running Vigil

For the person whose servers it protects. What Vigil does is in [product.md](product.md).

## What a server needs

- 64-bit x86 Linux with kernel 6.12 or later, BTF type information, and `bpf` among the active security modules. Debian 13 has all of it. `cat /sys/kernel/security/lsm` shows the modules; `lsm=` on the kernel command line changes them.
- systemd, and OpenSSH with `UsePAM yes`.
- About 60 MB of memory. A virtual machine is fine. A container-based virtual server is not.

## Set up

On your laptop:

```sh
vigil init
systemctl --user enable --now vigil-node
vigil enroll web-1 deploy@web-1.example.com
```

`enroll` first shows what it would do and changes nothing. With `--confirm` it copies the program over, starts the two services and tests that you can still log in. It uses your own SSH configuration, so ports, jump hosts and keys belong in `~/.ssh/config`. The account needs `sudo` or has to be root. If you have a script of your own that runs a command as root there, `--root <script>` uses it instead of asking for the password.

It changes three things outside Vigil's own folders:

| Where | What |
| --- | --- |
| `/etc/pam.d/sshd` | One *optional* line that tells the sensor who logs in. If it fails, the login goes on |
| `/etc/ssh/sshd_config.d/60-vigil.conf` | Lets the account `vigil` run one command, for the links between nodes |
| Account `vigil` | For the part with network. It has no rights |

The files as they were are kept in `/etc/vigil/before`.

**Write down the recovery code** that `enroll` prints, somewhere other than the laptop. Back up `~/.local/share/vigil/owner.key`: whoever has it speaks for you, and without it you have to enrol every server again.

`enroll` only suggests the key and address it saw on the server. Confirm them for that host alone with the `--host web-1` commands it prints, say which other keys are yours, and look at `vigil doors web-1`.

## Arm a server

A new server rehearses: it records what it would refuse. What a service does on the first day counts as normal, and ordinary things it does later are learned as well. Give it a week, so that weekly jobs have been seen. Then:

```sh
vigil arm web-1
```

shows what would be refused from now on, and what is allowed that you may want to look at. `--confirm` arms it. A single rule can be armed by name: `vigil arm web-1 doors stranger`. `vigil rehearse web-1` goes back at any time.

After a deploy of a new image, new programs of that image are recorded and not refused for an hour. What reaches for control of the host is refused at once.

## Say what deploys

A pipeline uses Docker, writes deployment files and runs scripts all day, and on any other service each of those is how a break-in looks. Say once which service is meant to:

```sh
vigil deployer web-1                 # who deploys, and who might
vigil deployer web-1 pipeline
vigil deployer web-1 pipeline --revoke
```

Its deploys are then recorded and send no message, and an armed server does not refuse them. It still pages for what deploying does not need: a key, an account or a unit, a program from memory or wired to the network, control of systemd, or a container that gets power over the host for the first time. Whoever breaks into a deployer can deploy, so name only what really does.

## When a message comes

Every message ends with a command. `vigil show 4f2a` tells the story, with every process on the way.

| It was | Type |
| --- | --- |
| You, or something that should be so | `vigil mine 4f2a`. With `--always` it is not asked about again |
| Not you | `vigil intruder 4f2a`. It prints how to hold them and what to clean up |

`vigil freeze 4f2a` pauses everything the author runs without ending it, `vigil thaw` lets it go on, and `vigil undo 4f2a` puts back the doors they changed, after showing which.

A page is sent once, and again only when something new happens in the same story. What you have not answered comes back in the daily digest, with a sound. If you switched the digest off, nothing reminds you. Answers are signed on the laptop and take about a second to arrive. A server that is not connected acts on them when it is, but an order such as `freeze` expires after an hour.

## If you are held back yourself

1. With a new key or from a new place, Vigil does not know you yet. From your laptop: `vigil mine <story>`, or `vigil key approve`.
2. Without the laptop, on the server: `vigil recover`, and type the recovery code. It makes your login yours and lifts every rule for an hour.
3. The provider's console is never restricted.

If Vigil itself fails, the rules let go: at once when it is stopped in order, and after 60 seconds when it is not.

## Get told

Messages come from the servers, so that they arrive while your laptop sleeps. On each server, in `/etc/vigil/vigil.toml`:

```toml
[telegram]
chat = "123456789"
```

and in `/etc/vigil/env`, which only root and Vigil can read:

```sh
VIGIL_TELEGRAM_TOKEN=…
```

Then `systemctl restart vigil-node` and `vigil doctor --message`. Several servers can use the same bot and chat: they take turns, and only one tells you.

| Secret | For |
| --- | --- |
| `VIGIL_TELEGRAM_TOKEN` | The bot |
| `VIGIL_WEBHOOK_URL`, `VIGIL_WEBHOOK_SECRET` | A webhook instead of or beside Telegram. Requests carry `X-Vigil-Signature`, an HMAC-SHA256 of the body |
| `VIGIL_PING_URL` | An outside watcher that is called every minute while the sensor lives. It is the only thing that notices when every server is gone at once |
| `VIGIL_MODEL_KEY` | A language model, see below |

## Let two servers watch each other

```sh
vigil connect web-1 db-1 vigil@db-1.example.com
```

makes `web-1` keep a link to `db-1`. Both then hold both histories, and each tells you when the other goes silent. For another port write `ssh://vigil@db-1.example.com:2222`. One link between two servers is enough, whichever way it goes.

## All settings

`vigil.toml` is in `/etc/vigil` on a server and in `~/.config/vigil` on the laptop. A setting that does not exist is an error, not ignored.

| Setting | Meaning | Default |
| --- | --- | --- |
| `name` | The server's name. Missing on the laptop | |
| `owner` | The owner's public key | |
| `zone` | Time zone of messages, such as `Europe/Berlin` | the system's |
| `digest` | When the daily digest is sent, or `off` | `08:00` |
| `keep` | How long journals are kept | `180d` |
| `proxy` | What messages and the model are reached through: `http://`, `socks5://` | |
| `ssh_config` | Another file than the usual `ssh` configuration | |
| `archive_sources` | A file with apt sources for `vigil prove --deep`, for servers with another Debian release than the laptop | the laptop's own |
| `[telegram] chat` | The chat to write to | |
| `[model] url`, `name`, `headers` | A server that speaks the OpenAI protocol, and which model | |
| `[[link]] name`, `ssh` | Another node to connect to. `enroll` and `connect` write these | |

## A language model, if you want one

With `[model]` set, a page that has been sent gets two or three plain sentences added, and `vigil ask "who changed nginx last week?"` works. The model decides nothing. Server names, accounts, addresses, keys and domains are replaced before anything is sent, but the paths and program names in the facts are not. Every path and number in a reply has to be among the facts, or the reply is thrown away.

## Check that it works

`vigil doctor` on the laptop and `sudo vigil doctor` on a server look at everything Vigil needs and say what to do about what is missing.

`vigil prove web-1` compares the programs, units and settings of a server with its packages and lists what nothing explains. `--accept` takes what is listed as known. `--deep` compares with the packages themselves, which the laptop fetches through its own signed apt sources; the first time takes a few minutes.

## Upgrade and remove

Install the new package on the laptop and on each server, or run `vigil enroll` again, which copies the laptop's version over. Labels and habits survive, and the rules let go for the few seconds in between.

To remove it from a server: `sudo vigil setup --remove`, then `vigil remove web-1` on the laptop. This takes the rules out of the kernel and the lines out of PAM and sshd. `/etc/vigil` and `/var/lib/vigil` stay until you delete them. Removing the package does the same on the server. Installing it again starts nothing until you run `vigil enroll`.

## When something is wrong

| You see | It means | Do |
| --- | --- | --- |
| *Vigil was silenced* | The server answers and its sensor does not | `sudo vigil doctor` there. Somebody with root may have stopped it |
| *No sign of life* | Nothing answers | Look at the server from the provider's console |
| *Something is missing* | The sensor runs and its journal cannot be read | `journalctl -u vigil-node` there |
| *The record was damaged* | The journal on the server was changed | The other nodes have the original. The damaged files are kept beside the journal |
| A service is refused something it needs | It never did that while the server rehearsed | `vigil mine <story> --always`, or `vigil allow` |
| Everything is refused after a change | | `vigil rehearse web-1`, then look at the stories |
