#!/usr/bin/env python3
"""Runs in the machine: let ten days pass for the sensor.

What a service does in its first hour, and what a host does on its first day,
is learned. The range cannot wait that long, so it moves the sensor's memory
into the past.
"""
import datetime
import json
import re
import subprocess

STATE = "/var/lib/vigil/sensor/state.json"
subprocess.run(["systemctl", "stop", "vigil-sensor"], check=True)
with open(STATE) as file:
    state = json.load(file)


def earlier(text):
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)", text)
    at = datetime.datetime.fromisoformat(match[1]) - datetime.timedelta(days=10)
    return at.isoformat() + "Z"


state["since"] = earlier(state["since"])
for service in state["habits"]["services"].values():
    for name in ("since", "settling_until"):
        if name in service:
            service[name] = earlier(service[name])
with open(STATE, "w") as file:
    json.dump(state, file)
subprocess.run(["systemctl", "start", "vigil-sensor"], check=True)
