#!/usr/bin/env python3
"""What Vigil costs a machine: time on a build, processor when idle, memory.

    budget.py    measure on a machine that range.py left running (--keep)

The build compiles many small files, so it starts hundreds of programs and
opens thousands of files, inside a service, which is what the rules look at
hardest. The kernel itself counts how long Vigil's programs ran. Comparing
builds with and without Vigil would mostly show what else the machine was
doing.
"""

import json
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
LAB = pathlib.Path(os.environ.get("VIGIL_LAB", pathlib.Path.home() / ".cache/vigil-lab"))
PORTS = {"armed": 22731, "rehearsing": 22732, "laundering": 22733}

# Idle is two whole minutes: the sensor and the jobs on the machine have work to
# do once a minute, and a shorter look would count it twice or not at all.
BUILDS, FILES, IDLE = 5, 80, 120

INSIDE = r"""
import json, os, re, statistics, subprocess, sys, time
builds, files, idle = map(int, sys.argv[1:])
os.makedirs("/srv/build", exist_ok=True)
for i in range(files):
    with open(f"/srv/build/{i}.c", "w") as f:
        f.write("#include <stdio.h>\nint f%d(int x) { return printf(\"%%d\", x); }\n" % i)
with open("/srv/build/run", "w") as f:
    f.write("#!/bin/sh\ncd /srv/build\nfor f in *.c; do gcc -c $f -o ${f%.c}.o; done\n")
os.chmod("/srv/build/run", 0o755)
with open("/etc/systemd/system/build.service", "w") as f:
    f.write("[Service]\nType=oneshot\nRemainAfterExit=yes\nCPUAccounting=yes\nExecStart=/srv/build/run\n")

def sh(command):
    return subprocess.run(command, shell=True, check=True, capture_output=True, text=True).stdout

def group(unit, name, pattern):
    with open(f"/sys/fs/cgroup/system.slice/{unit}.service/{name}") as f:
        return int(re.search(pattern, f.read())[1])

def spent():
    return sum(group(unit, "cpu.stat", r"usage_usec (\d+)") for unit in units) / 1e6

units = ("vigil-sensor", "vigil-node")
sh("systemctl daemon-reload")
# The first ones teach Vigil the programs, and the machine the files.
for _ in range(2):
    sh("systemctl stop build.service; systemctl start build.service")
time.sleep(2)
took, inside, beside = [], [], []
for _ in range(builds):
    sh("systemctl stop build.service")
    before = spent()
    told = sh("probe cost systemctl start build.service")
    beside.append(spent() - before)
    took.append(int(sh("systemctl show -P CPUUsageNSec build.service")) / 1e9)
    inside.append(float(re.search(r"total ([\d.]+) ms", told)[1]) / 1e3)
time.sleep(5)
before = spent()
time.sleep(idle)
print(json.dumps({
    "build": statistics.median(took), "inside": statistics.median(inside), "beside": statistics.median(beside),
    "idle": (spent() - before) / idle * 100, "memory": {unit: group(unit, "memory.current", r"(\d+)") / 2**20 for unit in units},
}))
"""


def main():
    modes = [mode for mode in PORTS if (LAB / mode / "pid").exists()]
    if not modes:
        sys.exit("no machine is running; start one with: range.py armed --only nothing --keep")
    env = dict(os.environ, VIGIL_RUN=str(LAB / modes[0]), VIGIL_VM_PORT=str(PORTS[modes[0]]))
    done = subprocess.run([str(HERE / "vm.sh"), "ssh", f"python3 - {BUILDS} {FILES} {IDLE}"], input=INSIDE, capture_output=True, text=True, env=env, timeout=600)
    if done.returncode:
        sys.exit(done.stdout + done.stderr)
    got = json.loads(done.stdout.splitlines()[-1])
    result = {
        "build_seconds": round(got["build"], 2),
        "build_slower_percent": round(got["inside"] / (got["build"] - got["inside"]) * 100, 2),
        "beside_the_build_percent": round(got["beside"] / got["build"] * 100, 2),
        "idle_percent_of_a_core": round(got["idle"], 2),
        "memory_mb": {unit: round(mb) for unit, mb in got["memory"].items()},
    }
    print(json.dumps(result, indent=1))
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results/budget.json").write_text(json.dumps(result, indent=1) + "\n")
    within = result["build_slower_percent"] <= 3 and got["idle"] <= 2 and sum(got["memory"].values()) < 100
    print("within the budget" if within else "OVER the budget: 3 % on a build, 2 % of a core when idle, 100 MB")
    return 0 if within else 1


if __name__ == "__main__":
    sys.exit(main())
