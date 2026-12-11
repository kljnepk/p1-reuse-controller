"""Assemble the budget variant from verified public R016 sources."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PYTHON = [sys.executable, "-I", "-B", "-S"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, obj):
    Path(path).write_text(json.dumps(obj, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def tree(root):
    root = Path(root)
    result = {}
    for path in root.rglob("*"):
        require(not path.is_symlink(), "Unexpected symbolic link")
        if path.is_file():
            result[path.relative_to(root).as_posix()] = sha(path)
    return result


def map_digest(pins):
    text = "".join(name + "\t" + pins[name] + "\n" for name in sorted(pins))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def run(args, cwd=None):
    subprocess.run([str(x) for x in args], cwd=cwd, check=True)


def assemble_combined(combined, assets, destination):
    """Apply the exact overlay to a fully verified combined parent tree."""
    combined, assets, destination = map(lambda x: Path(x).resolve(), (combined, assets, destination))
    manifest = read(HERE / "manifest.json")
    require(not destination.exists(), "Use a new installation directory")
    require(not destination.is_relative_to(combined) and not destination.is_relative_to(assets),
            "Installation must be outside source trees")
    before = {"r016/" + key: value for key, value in tree(combined / "r016").items()}
    require(len(before) == manifest["parent_count"] and map_digest(before) == manifest["parent_map_sha256"],
            "Combined public R016 inventory mismatch")
    for name, row in manifest["files"].items():
        require(before.get(name) == row["before"], "Patch input differs: " + name)
    require(sha(HERE / "source.patch") == manifest["source_patch_sha256"], "Patch differs")
    for name, pin in manifest["assets"].items():
        require(sha(assets / name) == pin, "Public runtime asset differs: " + name)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="budget-assembly-", dir=destination.parent) as tmp:
        staged = Path(tmp) / "installation"
        runtime = staged / "runtime"
        runtime.mkdir(parents=True)
        shutil.copytree(combined / "r016", runtime / "r016")
        run(["git", "apply", "--check", HERE / "source.patch"], cwd=runtime)
        run(["git", "apply", HERE / "source.patch"], cwd=runtime)
        after = {"r016/" + key: value for key, value in tree(runtime / "r016").items()}
        expected = before | {name: row["after"] for name, row in manifest["files"].items()}
        require(after == expected and len(after) == manifest["result_count"]
                and map_digest(after) == manifest["result_map_sha256"], "Budget overlay result differs")
        for name, pin in manifest["assets"].items():
            target = runtime / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(assets / name, target)
            require(sha(target) == pin, "Copied public runtime asset differs")
        shutil.copyfile(HERE / "run.py", staged / "run.py")
        write(staged / "MANIFEST-SHA256.json", {"files": tree(staged)})
        require(not destination.exists(), "Installation destination appeared")
        staged.rename(destination)
    return {"parent_files": len(before), "result_files": len(after),
            "installed_files": len(read(destination / "MANIFEST-SHA256.json")["files"]),
            "installation_manifest_sha256": sha(destination / "MANIFEST-SHA256.json")}


def assemble(repository, destination):
    repository, destination = Path(repository).resolve(), Path(destination).resolve()
    require(not destination.exists() and not destination.is_relative_to(repository),
            "Use a new installation outside the repository")
    run(PYTHON + [repository / "reproduction/verify.py"], cwd=repository)
    manifest = read(HERE / "manifest.json")
    historical = manifest["historical_parent"]
    r2 = repository / "security/r016-authenticated-workers-r2"
    issue = repository / "variants/issue-01-idempotent-dispatch"
    issue_pins = read(issue / "source-pins.json")
    r2_pins = read(r2 / "manifest.json")
    require(issue_pins["base_commit"] == r2_pins["parent_commit"] == historical, "Historical parents differ")
    require(sha(r2 / "source.patch") == r2_pins["source_patch_sha256"], "R2 patch differs")
    require(set(issue_pins["files"]).isdisjoint(row["path"] for row in r2_pins["files"]),
            "Unexpected overlap of public parent overlays")
    with tempfile.TemporaryDirectory(prefix="budget-public-parent-") as tmp:
        combined = Path(tmp) / "combined"
        run(PYTHON + [issue / "reconstruct.py", "--dest", combined], cwd=repository)
        run(["git", "apply", "--check", r2 / "source.patch"], cwd=combined)
        run(["git", "apply", r2 / "source.patch"], cwd=combined)
        return assemble_combined(combined, repository, destination)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repository", type=Path, default=REPO)
    p.add_argument("--destination", type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(assemble(a.repository, a.destination), sort_keys=True))
