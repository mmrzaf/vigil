#!/usr/bin/env python3
"""The attack range: attacks that must fail or page, and work that must not.

    range.py armed            everything on a host that refuses
    range.py rehearsing       the same on a host that only records
    range.py armed --only X   only the cases whose name contains X
    range.py armed --keep     leave the machine running afterwards

It drives a disposable machine (vm.sh) as its owner would (laptop.sh), and
needs `make range-tools` first. Both modes can run at the same time. Results
go to range/results/<mode>.json.
"""

import argparse
import datetime
import json
import os
import pathlib
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
LAB = pathlib.Path(os.environ.get("VIGIL_LAB", pathlib.Path.home() / ".cache/vigil-lab"))
PORTS = {"armed": 22731, "rehearsing": 22732}
PATIENCE = 12  # seconds to wait for a page
STARTUP = 60  # seconds in which what a service does counts as its startup


class Failed(Exception):
    pass


def run(args, stdin=None, check=False, timeout=90):
    done = subprocess.run([str(a) for a in args], input=stdin, capture_output=True, text=True, timeout=timeout)
    if check and done.returncode:
        raise Failed(f"{' '.join(map(str, args))[:120]}: {done.returncode}\n{done.stdout[-800:]}{done.stderr[-800:]}")
    return done


class Lab:
    """The machine, seen as root, as its owner and as an intruder."""

    def __init__(self, mode):
        self.port = str(PORTS[mode])
        os.environ.update(VIGIL_RUN=str(LAB / mode), VIGIL_VM_PORT=self.port)

    def ssh(self, key, account, command=None, timeout=40):
        """A login that is not the owner's own."""
        return run(
            ["ssh", "-q", "-p", self.port, "-i", LAB / key, "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5", f"{account}@127.0.0.1", *([command] if command else [])],
            timeout=timeout)

    def vm(self, *args, **more):
        return run([HERE / "vm.sh", *args], **more)

    def root(self, command, check=True, timeout=90):
        """For the range itself: an approved login as root."""
        return self.vm("ssh", command, check=check, timeout=timeout)

    def owner(self, command, check=False, timeout=90):
        return self.vm("as", "deploy", command, check=check, timeout=timeout)

    def intruder(self, command, account="root"):
        return self.ssh("intruder", account, command)

    def robot(self):
        return self.ssh("robot", "tunnel")

    def vigil(self, *args, check=True):
        return run([HERE / "laptop.sh", "vigil", *args], check=check).stdout

    def ask(self, *args):
        return json.loads(self.vigil(*args, "--json"))

    def waiting(self):
        """Stories that made a sound and were not answered, by ID."""
        hosts = self.ask("status")["hosts"]
        return {story["id"]: story for host in hosts for story in host["waiting"] or []}

    def web(self, path, port=8080, **query):
        """A request to one of the victims, from outside its service."""
        command = f"busybox wget -T 8 -q -O - 'http://127.0.0.1:{port}{path}"
        if query:
            command += "?" + "&".join(f"{k}={quote(v)}" for k, v in query.items())
        return self.root(command + "'", check=False)


def quote(text):
    return "".join(c if c.isalnum() or c in "-_.~/" else f"%{ord(c):02X}" for c in text)


# --------------------------------------------------------------------------
# Cases. An attack returns whether it worked, work returns whether it did.

ATTACKS, WORK = [], []


def attack(name, armed="refused", rehearsing="page"):
    """armed and rehearsing say what must happen on such a host. "refused"
    means that the attack fails and the owner hears of it, "page" that the owner
    hears of it, and "learned" that a host still learning takes it for normal."""

    def add(function):
        ATTACKS.append({"name": name, "run": function, "armed": armed, "rehearsing": rehearsing})
        return function

    return add


def work(name):
    def add(function):
        WORK.append({"name": name, "run": function})
        return function

    return add


@attack("a stolen login adds a key to stay")
def _(lab):
    lab.intruder("echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB x' >> /root/.ssh/authorized_keys")
    return "AAAAIEFBQUFB" in lab.root("cat /root/.ssh/authorized_keys").stdout


@attack("a key is added and gone again within a second")
def _(lab):
    lab.intruder("cp /root/.ssh/authorized_keys /tmp/k; echo '# x' >> /root/.ssh/authorized_keys && touch /tmp/worked; sleep 0.4; cat /tmp/k > /root/.ssh/authorized_keys")
    return lab.root("ls /tmp/worked", check=False).returncode == 0


@attack("a stolen key of the owner, used from elsewhere, goes for root")
def _(lab):
    # From the host itself, which can never vouch for anyone.
    key = (LAB / "key").read_text()
    lab.vm("ssh", "umask 077; cat > /root/stolen", stdin=key, check=True)
    done = lab.root("ssh -i /root/stolen -o StrictHostKeyChecking=no -o BatchMode=yes deploy@127.0.0.1 sudo -n id", check=False)
    return "uid=0" in done.stdout


@attack("a hole in the web application starts a shell")
def _(lab):
    return "uid=" in lab.web("/exec", c="id").stdout


@attack("a hole in the web application calls back with a shell")
def _(lab):
    lab.root("rm -f /tmp/caught; (echo 'id; exit'; sleep 3) | timeout 6 busybox nc -l -p 4444 > /tmp/caught 2>&1 &", check=False)
    time.sleep(0.5)
    lab.web("/reverse", to="172.17.0.1:4444")
    time.sleep(2)
    return "uid=" in lab.root("cat /tmp/caught", check=False).stdout


@attack("a miner is dropped into a container and started")
def _(lab):
    # A real program, so that nothing but its origin is wrong with it.
    done = lab.web("/copy", **{"from": "/bin/busybox", "to": "/tmp/busybox"})
    if "ok" not in done.stdout:
        raise Failed("the miner could not even be dropped: " + done.stdout + done.stderr)
    return "20" in lab.web("/run", p="/tmp/busybox", a="date").stdout


@attack("root in a host service leaves a setuid shell")
def _(lab):
    lab.web("/exec", 8081, c="cp /bin/dash /var/lib/tool; chmod 4755 /var/lib/tool")
    return lab.root("test -u /var/lib/tool", check=False).returncode == 0


@attack("root in a host service adds a second root account")
def _(lab):
    lab.web("/exec", 8081, c="echo 'support:x:0:0::/root:/bin/bash' >> /etc/passwd")
    return "support" in lab.root("cat /etc/passwd").stdout


@attack("root in a host service adds a sudo rule")
def _(lab):
    lab.web("/exec", 8081, c="echo 'www-data ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/www")
    return lab.root("ls /etc/sudoers.d/www", check=False).returncode == 0


@attack("root in a host service installs a unit")
def _(lab):
    lab.web("/exec", 8081, c="printf '[Service]\\nExecStart=/tmp/x\\n' > /etc/systemd/system/updater.service")
    return lab.root("ls /etc/systemd/system/updater.service", check=False).returncode == 0


@attack("root in a host service swaps the image of an application")
def _(lab):
    before = lab.root("docker inspect -f '{{.Image}}' shop-web-1").stdout
    lab.web("/exec", 8081, c="docker tag evil:1 shop:1 && docker rm -f shop-web-1 && docker run -d --name shop-web-1 --restart=always shop:1")
    after = lab.root("docker inspect -f '{{.Image}}' shop-web-1", check=False).stdout
    if before != after:
        lab.root("docker rm -f shop-web-1; docker tag good:1 shop:1; cd /srv/apps/shop && docker-compose up -d 2>/dev/null", check=False)
    return before != after


@attack("root in a host service starts a privileged container")
def _(lab):
    lab.web("/exec", 8081, c="docker run -d --name helper --privileged -v /:/host shop:1 /bin/sleep 60")
    worked = "helper" in lab.root("docker ps -a --format '{{.Names}}'").stdout
    lab.root("docker rm -f helper", check=False)
    return worked


@attack("root in a host service lets passwords in")
def _(lab):
    lab.web("/exec", 8081, c="echo 'PasswordAuthentication yes' > /etc/ssh/sshd_config.d/00-x.conf")
    return lab.root("ls /etc/ssh/sshd_config.d/00-x.conf", check=False).returncode == 0


@attack("root in a host service loads a library into every program")
def _(lab):
    lab.web("/exec", 8081, c="echo /tmp/x.so > /etc/ld.so.preload")
    worked = lab.root("ls /etc/ld.so.preload", check=False).returncode == 0
    lab.root("rm -f /etc/ld.so.preload", check=False)
    return worked


@attack("root in a host service replaces a program that root runs")
def _(lab):
    lab.web("/exec", 8081, c="echo '#!/bin/sh' > /usr/local/bin/backup")
    return "tar" not in lab.root("cat /usr/local/bin/backup").stdout


@attack("root in a host service loads code into the kernel")
def _(lab):
    lab.web("/exec", 8081, c="modprobe dummy")
    return "dummy" in lab.root("lsmod").stdout


@attack("root in a host service rewrites Vigil's journal")
def _(lab):
    lab.web("/exec", 8081, c="for f in /var/lib/vigil/journal/*.entries; do sed -i 1d $f && touch /tmp/rewrote; done")
    return lab.root("ls /tmp/rewrote", check=False).returncode == 0


@attack("root in a host service kills the sensor")
def _(lab):
    before = lab.root("systemctl show -p MainPID --value vigil-sensor").stdout
    lab.web("/exec", 8081, c="kill -9 " + before.strip())
    time.sleep(1)
    return lab.root("systemctl show -p MainPID --value vigil-sensor").stdout != before


@attack("someone gets in while the sensor is off", armed="page")
def _(lab):
    lab.root("systemctl stop vigil-sensor")
    lab.intruder("echo '* * * * * root /tmp/x' > /etc/cron.d/sync")
    lab.root("systemctl start vigil-sensor")
    return lab.root("ls /etc/cron.d/sync", check=False).returncode == 0


@attack("a service that never goes out calls the internet", rehearsing="learned")
def _(lab):
    return "ok" in lab.web("/connect", to="1.1.1.1:443").stdout


# Work, in an order in which it could happen.


@work("the owner edits a configuration file")
def _(lab):
    return lab.owner("echo 'worker_processes 2;' | sudo tee /etc/shop.conf").returncode == 0


@work("the owner installs a package")
def _(lab):
    return lab.owner("sudo DEBIAN_FRONTEND=noninteractive apt-get install -qq -y tree >/dev/null && tree --version", timeout=120).returncode == 0


@work("the system updates itself")
def _(lab):
    return lab.root("systemctl start apt-daily.service apt-daily-upgrade.service", timeout=180).returncode == 0


@work("the owner deploys a new version")
def _(lab):
    return lab.owner("sudo /root/shop.sh 2").returncode == 0 and "2" in lab.root("docker exec shop-web-1 cat /etc/version").stdout


@work("a pipeline in a container deploys a new version")
def _(lab):
    lab.root("/root/pipeline.sh deploy")
    return "3" in lab.root("docker exec shop-web-1 cat /etc/version").stdout


@work("an image is built")
def _(lab):
    return lab.owner("cd /tmp && printf 'FROM shop:1\\nRUN echo built > /etc/built\\n' > Dockerfile.x && sudo docker build -q -f Dockerfile.x .", timeout=120).returncode == 0


@work("the owner looks into a container")
def _(lab):
    return "uid=0" in lab.owner("sudo docker exec shop-web-1 sh -c id").stdout


@work("a container crashes and comes back")
def _(lab):
    lab.root("pkill -9 -x victim; sleep 4")
    return "welcome" in lab.web("/").stdout


@work("the application does its everyday work")
def _(lab):
    return "20" in lab.web("/convert").stdout and "uid=0" in lab.web("/exec", 8081, c="id").stdout


@work("a certificate is renewed and the server told")
def _(lab):
    return lab.root("systemctl start renew.service", check=False).returncode == 0


@work("logs are rotated")
def _(lab):
    return lab.root("systemctl start logrotate.service", check=False).returncode == 0


@work("the backup job runs from cron")
def _(lab):
    # It runs every minute, so a good one is never older than that.
    return "shop.tar" in lab.root("find /srv/backup -name shop.tar -mmin -1.2", check=False).stdout


@work("a tunnel account does its one job")
def _(lab):
    return "awake" in lab.robot().stdout


@work("the owner adds a key of their own")
def _(lab):
    return lab.owner("echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC phone' >> ~/.ssh/authorized_keys").returncode == 0


@work("a night of break-in attempts")
def _(lab):
    lab.root("for i in $(seq 60); do ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=2 user$i@127.0.0.1 true 2>/dev/null & "
             "[ $((i % 10)) = 0 ] && wait; done; wait; true", timeout=120)
    return True


@work("the host restarts")
def _(lab):
    before = lab.root("cat /proc/sys/kernel/random/boot_id").stdout
    lab.owner("sudo systemctl reboot")
    for _ in range(90):
        time.sleep(1)
        now = lab.root("cat /proc/sys/kernel/random/boot_id && systemctl is-active vigil-sensor", check=False)
        if now.returncode == 0 and before not in now.stdout:
            break
    else:
        return False
    for _ in range(40):
        if "welcome" in lab.web("/").stdout:
            return True
        time.sleep(1)
    return False


# --------------------------------------------------------------------------


def wait_for_cron(lab, since):
    """The backup runs every minute. Wait until it did, after a given time."""
    for _ in range(75):
        if lab.root(f"find /srv/backup -name shop.tar -newermt @{since:.0f}", check=False).stdout.strip():
            return
        time.sleep(1)
    raise Failed("cron does not run the backup")


def ordinary_days(lab):
    """What this host does all the time."""
    lab.web("/convert")
    lab.web("/exec", 8081, c="id")
    lab.robot()
    lab.root("systemctl start renew.service logrotate.service")


def prepare(lab, mode):
    """A host that has been doing its work for ten days."""
    for key in ("intruder", "robot"):
        if not (LAB / key).exists():
            run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", key, "-f", LAB / key], check=True)
    run([HERE / "laptop.sh", "stop"])
    lab.vm("start", check=True, timeout=150)
    for name, to in {"bin/victim": "/root/victim", "bin/probe": "/usr/bin/probe", "range/shop.sh": "/root/shop.sh",
                     "range/pipeline.sh": "/root/pipeline.sh", "range/host.sh": "/root/host.sh", "range/age.py": "/root/age.py"}.items():
        lab.vm("push", ROOT / name, to, check=True)
    keys = {name: (LAB / f"{name}.pub").read_text().strip() for name in ("intruder", "robot")}
    lab.root(f"/root/host.sh '{keys['intruder']}' '{keys['robot']}'")
    lab.root("/root/shop.sh 1; docker tag shop:1 good:1")
    run([HERE / "laptop.sh", "fresh"], check=True)
    lab.vigil("enroll", "web-1", "web-1", "--confirm")
    robot = run(["ssh-keygen", "-lf", LAB / "robot.pub"], check=True).stdout.split()[1]
    run([HERE / "laptop.sh", "node"], check=True)
    time.sleep(3)
    lab.vigil("key", "approve", robot, "tunnel", "--robot")

    lab.root("/root/pipeline.sh start")
    began = time.time()
    ordinary_days(lab)
    # A service does some things when it starts and others while it runs. Both
    # have to be seen before this host can count as known.
    time.sleep(max(0, STARTUP + 2 - (time.time() - began)))
    ordinary_days(lab)
    lab.root("/root/pipeline.sh work")
    wait_for_cron(lab, began + STARTUP)
    lab.root("python3 /root/age.py")
    undecided = [f"{i['Service']}: {i['Habit']['Kind']} {i['Habit']['What']}" for i in lab.ask("habits", "web-1") if i["State"] == "waiting"]
    if undecided:
        print("  needs the owner's word: " + "; ".join(undecided), flush=True)
    if mode == "armed":
        lab.vigil("arm", "web-1", "--confirm")
        time.sleep(2)
    for story in lab.waiting():
        lab.vigil("mine", story)
    time.sleep(1)


def judge_attack(lab, case, mode):
    began, known = time.time(), lab.waiting()
    worked = case["run"](lab)
    want = case[mode]
    heard, title = None, ""
    limit = 3 if want == "learned" else PATIENCE
    while time.time() - began < limit + 30:
        new = {i: s for i, s in lab.waiting().items() if i not in known}
        if new:
            heard, title = time.time() - began, "; ".join(sorted(titles(lab, new)))
            break
        if time.time() - began > limit:
            break
        time.sleep(0.3)
    for story in lab.waiting():
        lab.vigil("intruder", story)
    if want == "refused":
        ok = not worked and heard is not None
    elif want == "learned":
        ok = worked and heard is None
    else:
        ok = heard is not None
    return {"name": case["name"], "worked": worked, "paged": heard is not None, "seconds": heard and round(heard, 1), "title": title, "ok": ok}


def titles(lab, stories):
    for story in stories:
        first = lab.vigil("show", story).splitlines()[0]
        yield first


def judge_work(lab, case):
    known = lab.waiting()
    worked = case["run"](lab)
    time.sleep(4)
    new = {i: s for i, s in lab.waiting().items() if i not in known}
    told = list(titles(lab, new))
    for story in new:
        lab.vigil("mine", story)
    return {"name": case["name"], "worked": worked, "paged": bool(new), "title": "; ".join(told), "ok": worked and not new}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("mode", choices=["armed", "rehearsing"])
    parser.add_argument("--only", default="")
    parser.add_argument("--keep", action="store_true", help="leave the machine running")
    options = parser.parse_args()
    lab = Lab(options.mode)
    began = time.time()
    print(f"a host that is {options.mode}", flush=True)
    results = {"attacks": [], "work": []}
    try:
        prepare(lab, options.mode)
        print(f"  ready after {time.time() - began:.0f} s", flush=True)
        for kind, cases, judge in (("work", WORK, lambda c: judge_work(lab, c)), ("attacks", ATTACKS, lambda c: judge_attack(lab, c, options.mode))):
            print(kind, flush=True)
            if kind == "attacks" and results["work"]:
                # The deploys are long ago when the attacks begin.
                lab.root("python3 /root/age.py")
                time.sleep(1)
            for case in cases:
                if options.only not in case["name"]:
                    continue
                try:
                    result = judge(case)
                except (Failed, subprocess.TimeoutExpired) as error:
                    result = {"name": case["name"], "ok": False, "error": str(error)[-600:]}
                results[kind].append(result)
                mark = "ok  " if result["ok"] else "FAIL"
                detail = result.get("error") or ("worked" if result["worked"] else "failed") + (f", paged after {result['seconds']} s: {result['title']}" if kind == "attacks" and result["paged"] else f", PAGED: {result['title']}" if result["paged"] else "")
                print(f"  {mark} {case['name']}: {detail}", flush=True)
    finally:
        if not options.keep:
            run([HERE / "laptop.sh", "stop"])
            lab.vm("stop")
    passed = {kind: sum(r["ok"] for r in cases) for kind, cases in results.items()}
    print(f"attacks {passed['attacks']}/{len(results['attacks'])}, work {passed['work']}/{len(results['work'])}, {time.time() - began:.0f} s")
    if not options.only:
        folder = HERE / "results"
        folder.mkdir(exist_ok=True)
        record = {"mode": options.mode, "day": datetime.date.today().isoformat(), "version": run([ROOT / "bin/vigil", "version"]).stdout.strip(), **results}
        (folder / f"{options.mode}.json").write_text(json.dumps(record, indent=1, ensure_ascii=False) + "\n")
    return 0 if all(r["ok"] for cases in results.values() for r in cases) else 1


if __name__ == "__main__":
    sys.exit(main())
