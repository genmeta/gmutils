"""Validate a completed run.sh transcript and export a small audit record."""
from pathlib import Path
import hashlib
import json
import re
import sys

path = Path(sys.argv[1])
lines = path.read_text().splitlines()
phases = {}
packages = []
volumes = {}
reservations = {}
runs = []
phase = None
host = None
for i, line in enumerate(lines, 1):
    if line.startswith("host "):
        _, executable, digest = line.rsplit(" ", 2)
        host = dict(path=executable, sha256=digest, version="99.0.0")
    elif line.startswith("phase="):
        values = dict(word.split("=", 1) for word in line.split())
        assert (values["binary"], values["sha256"]) == (host["path"], host["sha256"])
        phase = values["phase"]
        assert phase not in phases
        phases[phase] = dict(pid=int(values["pid"]), samples=[], requests=[])
    elif line.startswith("identity=") and " volume=" in line:
        facts = dict(word.split("=", 1) for word in line.split())
        volumes[facts["identity"] + "/.volume/" + facts["volume"]] = facts["device"] + ":" + facts["inode"]
    elif line.startswith("volume "):
        _, name, number = line.split()
        assert volumes[name] == number
    elif line.startswith("store alice.dhttp.net/"):
        _, package, version, waz, wasm = line.split()
        packages.append(dict(source="store", id=package, version=version, sha256=waz.split("=")[1],
                             component_sha256=wasm.split("=")[1]))
    elif " UTC external read-only sample " in line:
        phases[phase]["samples"].append(dict(line=i, source="SQLite", count=int(line.split()[-1])))
    elif "worker::supervisor: worker " in line:
        event, fields = line.split(", package: ")
        package, version, run = fields.split(", ")
        stamp = " ".join(line.split()[:2])
        if event.endswith("reserved"):
            assert package not in reservations
            row = dict(phase=phase, package=package, version=version.split()[-1], run_id=run.split()[-1],
                       reserved=stamp, reserved_line=i)
            reservations[package] = row
            runs.append(row)
        else:
            row = reservations[package]
            assert (row["phase"], row["run_id"], row["version"]) == (phase, run.split()[-1], version.split()[-1])
            if event.endswith("entered"):
                assert "entered" not in row
                row.update(entered=stamp, entered_line=i)
            elif event.endswith("cleanup complete"):
                row.update(cleaned=stamp, cleaned_line=i)
                del reservations[package]
    elif phase and (m := re.match(r"^(\S+T\S+) (\w+\.dhttp\.net) (GET|POST|DELETE) (\S+) (\d+) ", line)):
        stamp, name, method, route, status = m.groups()
        obj = json.loads(line[line.index("{"):]) if "{" in line else {}
        phases[phase]["requests"].append(dict(line=i, time=stamp, target=name, method=method,
                                               route=route, status=int(status), **obj))
        if route == "/counter/count" and status == "200":
            phases[phase]["samples"].append(dict(line=i, source="HTTP", target=name, **obj))

assert not reservations and runs and len(volumes) == 4 and len(set(volumes.values())) == 4
assert list(phases) == ["first", "upgrade", "disabled", "reinstall", "batch", "faults", "network"]
assert lines[-1].startswith("PASS ")
assert len([r for r in runs if r["phase"] == "first"]) == 1
assert len({item["pid"] for item in phases.values()}) == len(phases)
assert "pishoo 99.0.0" in lines
assert phases["upgrade"]["samples"][0]["line"] < phases["upgrade"]["requests"][0]["line"]
assert phases["upgrade"]["samples"][0]["count"] > phases["first"]["samples"][-1]["count"]
assert phases["disabled"]["samples"][0]["count"] == phases["upgrade"]["samples"][-1]["count"]
print(json.dumps(dict(transcript_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), host=host,
                      packages=packages, volumes=volumes, runs=runs, phases=phases),
                 ensure_ascii=False, indent=2))
