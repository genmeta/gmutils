"""Build all entry combinations from one guest against the packaged SDK."""
import json
import os
from pathlib import Path
import shutil
import subprocess

here = Path(__file__).resolve().parent
root = here.parents[1]
project = root / "output/counter"
env = dict(os.environ, RUSTUP_TOOLCHAIN="1.97.1", CARGO_NET_OFFLINE="true")
project.mkdir(parents=True, exist_ok=True)
(project / "docs").mkdir(exist_ok=True)
(project / "docs/manual.md").write_text(
    "# NAME\ncounter - count committed ticks\n\n# DESCRIPTION\n"
    "Enable background execution in package details. GET /count reads the last committed value.\n"
)
shutil.copy(here / "counter.rs", project)
paths = {"/count": {"get": {
    "operationId": "count", "summary": "Read a committed count",
    "responses": {"200": {"description": "Count or null before initialization"}},
}}}
for version, features in [
    ("1.0.0", ["worker", "http"]), ("2.0.0", ["worker", "http"]),
    ("3.0.0", ["worker"]), ("1.1.0", ["http"]),
]:
    for name in ("jade.toml", "Cargo.toml", "Cargo.lock"):
        template = (here / (name + ".in")).read_text()
        (project / name).write_text(template.replace("VERSION", version).replace("FEATURES", json.dumps(features)))
    doc = {
        "openapi": "3.1.0",
        "info": {"version": version, "title": "Resident Counter",
                 "description": "Count committed ticks within this identity.", "license": {"name": "MIT"}},
        "paths": paths if "http" in features else {},
    }
    (project / "openapi.json").write_text(json.dumps(doc))
    subprocess.run(["cargo", "metadata", "--locked", "--format-version", "1"],
                   cwd=project, env=env, check=True, stdout=subprocess.DEVNULL)
    subprocess.run([root / "gmutils/target/debug/jade", "build", project],
                   env=env, cwd=project, check=True)
