"""Assemble the authenticated R016 security variant without changing its parent checkout."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "manifest.json"
PATCH = HERE / "source.patch"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked_blob(repository, parent, name, expected):
    data = subprocess.check_output(["git", "-C", str(repository), "show", parent + ":" + name])
    if digest(data) != expected:
        raise ValueError("parent hash mismatch: " + name)
    return data


def extract_parent(repository, parent, destination):
    process = subprocess.Popen(
        ["git", "-C", str(repository), "archive", "--format=tar", parent],
        stdout=subprocess.PIPE,
    )
    try:
        with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
            for member in archive:
                name = PurePosixPath(member.name)
                if name.is_absolute() or ".." in name.parts or member.issym() or member.islnk():
                    raise ValueError("unsafe parent archive member: " + member.name)
                target = destination.joinpath(*name.parts)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    source = archive.extractfile(member)
                    if source is None:
                        raise ValueError("missing parent archive body: " + member.name)
                    with target.open("xb") as output:
                        shutil.copyfileobj(source, output)
                    target.chmod(member.mode & 0o777)
                else:
                    raise ValueError("unsupported parent archive member: " + member.name)
    finally:
        if process.stdout is not None:
            process.stdout.close()
    if process.wait() != 0:
        raise RuntimeError("git archive failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args()
    repository = args.repository.resolve()
    destination = args.destination.resolve()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    parent = manifest["parent_commit"]
    if destination.exists() and any(destination.iterdir()):
        raise ValueError("destination must be absent or empty")
    destination.mkdir(parents=True, exist_ok=True)
    for item in manifest["files"]:
        checked_blob(repository, parent, item["path"], item["parent_sha256"])
    if digest(PATCH.read_bytes()) != manifest["source_patch_sha256"]:
        raise ValueError("source.patch hash mismatch")
    extract_parent(repository, parent, destination)
    subprocess.run(["git", "apply", "--check", str(PATCH)], cwd=destination, check=True)
    subprocess.run(["git", "apply", str(PATCH)], cwd=destination, check=True)
    for item in manifest["files"]:
        path = destination / item["path"]
        if digest(path.read_bytes()) != item["result_sha256"]:
            raise ValueError("result hash mismatch: " + item["path"])
    print(json.dumps({"status": "assembled", "variant": manifest["variant"], "parent": parent,
                      "destination": str(destination)}, sort_keys=True))


if __name__ == "__main__":
    main()
