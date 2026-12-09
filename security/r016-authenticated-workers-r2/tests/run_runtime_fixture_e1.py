"""Run the pinned R2 fixture while routing workers through the explicit E1 launcher."""
import os
import sys
import runpy
import hashlib
from pathlib import Path
from math import prod

root = Path(sys.argv[1]).resolve()
test = Path(sys.argv[2]).resolve()
repo_root = Path(__file__).resolve().parents[3]


def require(ok, message):
    if not ok:
        raise ValueError(message)


require(
    hashlib.sha256((root / "r016/KLASY_R014/gates_r014.py").read_bytes()).hexdigest()
    == "f1d016c995be6580976ba9dcd6cc76da3728f209bddd9ffa5f2cf9e413b49755",
    "fixture hash mismatch",
)
require(
    hashlib.sha256(test.read_bytes()).hexdigest()
    == "7ba8446b8a8c99c7816df9164bc44c73dcec294d6fc03b2efec84f7639921003",
    "original test hash mismatch",
)
os.environ["R016_AUTH_R2_ROOT"] = str(root)
os.environ["P1_E1_RUNTIME_ROOT"] = str(repo_root)
sys.path[:0] = [
    str(root / "r016/CI_GIT"),
    str(root / "r016/KLASY_R014"),
    str(root / "r016/KOD"),
]
import worker_start

worker_start.HERE = repo_root / "security/r016-authenticated-workers-r2/e1_http"
import gates_r014 as g

source = Path(g.__file__).read_text(encoding="utf-8")
original_case = g.case
old = "neighbour=ask('sąsiad-po-zmianie',q(47,1,zeros=5))['result']"
new = "neighbour=ask('sąsiad-po-zmianie',q(47,1,zeros=6))['result']"
require(source.count(old) == 1, "unexpected fixture source")
namespace = {"__name__": "fixture_gate", "__file__": g.__file__}
exec(compile(source.replace(old, new), str(g.__file__) + "#fixture-only", "exec"), namespace)


def widened(name):
    config, job, data = original_case(name)
    schema = config["schema"]
    axis = next(field for field in schema["fields"] if field["path"] == "number.zeros")
    require(
        axis["values"] == [1, 2, 3, 4, 5]
        and schema["validation_sampling"]["calibration"] == [1, 5],
        "unexpected fixture domain",
    )
    axis["values"] = list(range(1, 8))
    schema["validation_sampling"]["calibration"] = [1, 7]
    schema["point_budget"] = prod(len(field["values"]) for field in schema["fields"])
    schema["context"] = hashlib.sha256(
        (schema["context"] + ":r2-independent-test-fixture-1-7").encode()
    ).hexdigest()
    return config, job, data


namespace["case"] = widened
g.shared = namespace["shared"]
sys.argv = [str(test)]
runpy.run_path(str(test), run_name="__main__")
