#!/usr/bin/env python3
"""Collects the source code of the copyleft programs in a SecureStor image.

Whoever offers an image also has to offer the source code of the GPL, LGPL,
AGPL and MPL programs in it, for as long as the image is offered. This reads
which Alpine packages an image really contains and saves for each one the
build recipe at the exact commit it was built from, and the source archives
that recipe names, checked against its SHA-512 sums. TruffleHog, which is not
an Alpine package, is saved with the libraries it is built from.

  docker run --rm --entrypoint cat IMAGE /lib/apk/db/installed > api
  docker run --rm --entrypoint cat IMAGE /etc/alpine-release > api.alpine
  scripts/image_sources.py --installed api [more lists] --out DIR
  scripts/image_sources.py --trufflehog 3.100.1 --out DIR

It stops with an error if anything is missing, so an image without its
sources is never published.
"""
import argparse
import hashlib
import http.client
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

COPYLEFT = re.compile(r"\b(A?GPL|LGPL|MPL|EPL|EUPL|CDDL|CPL|OSL|Sleepycat)\b|GPL-", re.I)
# Alpine's own copy of its recipes on GitHub: its GitLab turns away cloud servers
APORTS = "https://api.github.com/repos/alpinelinux/aports/contents/{p}?ref={c}"
DISTFILES = "https://distfiles.alpinelinux.org/distfiles/{r}/{f}"


class Failed(Exception):
    """Something is missing; the message says what."""


def fetch(url):
    """The content of an address, or None if there is nothing there."""
    headers = {"User-Agent": "image-sources"}
    if url.startswith("https://api.github.com/") and os.environ.get("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    for attempt in range(5):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            error = e
        except (OSError, http.client.HTTPException) as e:  # dropped connections
            error = e
        time.sleep(3 * (attempt + 1))
    raise Failed(f"{url}: {error}")


def packages(installed):
    """{(origin, commit): {"names", "version", "license"}} of the copyleft packages."""
    found = {}
    for block in installed.split("\n\n"):
        f = {line[0]: line[2:] for line in block.splitlines() if line[1:2] == ":"}
        # Only the fields before the file list; F, R, a, Z and M repeat
        if "P" not in f or not COPYLEFT.search(f.get("L", "")):
            continue
        key = (f.get("o", f["P"]), f.get("c", ""))
        entry = found.setdefault(key, {"names": [], "version": f["V"], "license": f["L"]})
        entry["names"].append(f["P"])
    return found


def sums(apkbuild):
    """{file: sha512} from a recipe. Read as text: the recipe is never run."""
    m = re.search(r'^sha512sums="(.*?)"', apkbuild, re.S | re.M)
    if not m:
        return {}
    return {name: digest for digest, name in (line.split() for line in m.group(1).splitlines() if line.strip())}


def recipe(path, commit):
    """{file: content} of a recipe's folder at a commit, or None."""
    listing = fetch(APORTS.format(p=urllib.parse.quote(path), c=commit))
    if listing is None:
        return None
    files = {}
    for item in json.loads(listing):
        name = item["name"]
        if "/" in name or name in ("", ".", ".."):
            raise Failed(f"{path}: unexpected file name {name}")
        if item["type"] == "dir":
            files.update({f"{name}/{n}": d for n, d in recipe(f"{path}/{name}", commit).items()})
        elif item["type"] == "file":
            files[name] = fetch(item["download_url"])
    return files


def save_package(origin, commit, release, version, out):
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or not re.fullmatch(r"[A-Za-z0-9._+-]+", origin):
        raise Failed(f"{origin}: not built from a known commit of Alpine")
    files = recipe(f"main/{origin}", commit) or recipe(f"community/{origin}", commit)
    if not files or "APKBUILD" not in files:
        raise Failed(f"{origin}: no recipe at commit {commit}")
    for name, digest in sums(files["APKBUILD"].decode()).items():
        if name not in files:
            if "/" in name:
                raise Failed(f"{origin}: unexpected file name {name}")
            files[name] = (fetch(DISTFILES.format(r=f"v{release}", f=urllib.parse.quote(name)))
                           or fetch(DISTFILES.format(r="edge", f=urllib.parse.quote(name))))
            if files[name] is None:
                raise Failed(f"{origin}: source {name} not found")
        if hashlib.sha512(files[name]).hexdigest() != digest:
            raise Failed(f"{origin}: checksum of {name} differs")
    target = out / "alpine" / f"{origin}-{version}"
    for name, data in files.items():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_bytes(data)


def save_trufflehog(version, out):
    target = out / f"trufflehog-{version}"
    subprocess.run(["git", "clone", "--quiet", "--depth", "1", "--branch", f"v{version}",
                    "https://github.com/trufflesecurity/trufflehog.git", str(target)], check=True)
    subprocess.run(["go", "mod", "vendor"], cwd=target, check=True)
    subprocess.run(["rm", "-rf", str(target / ".git")], check=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--installed", type=Path, nargs="*", default=[], help="package lists, each with its Alpine version in FILE.alpine")
    p.add_argument("--trufflehog", metavar="VERSION")
    p.add_argument("--list", action="store_true", help="only list the packages")
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    found = {}
    for file in a.installed:
        release = ".".join(Path(f"{file}.alpine").read_text().strip().split(".")[:2])
        these = packages(file.read_text())
        if not these:
            raise SystemExit(f"{file}: no copyleft packages, so this is not the package list of an Alpine image")
        for (origin, commit), entry in these.items():
            found.setdefault((origin, commit, release), entry)
    lines = [f"{o} {e['version']}\t{e['license']}\t{' '.join(sorted(e['names']))}\tAlpine {r}\t{c}" for (o, c, r), e in sorted(found.items())]
    if a.list:
        print("\n".join(lines))
        return
    a.out.mkdir(parents=True, exist_ok=True)

    def save(item):
        (origin, commit, release), entry = item
        try:
            save_package(origin, commit, release, entry["version"], a.out)
        except Failed as e:
            # On GitHub, ::error:: shows the line on the page of the pull request
            print(("::error::" if os.environ.get("GITHUB_ACTIONS") else "") + str(e), flush=True)
            return False
        return True

    with ThreadPoolExecutor(6) as pool:
        failed = list(pool.map(save, found.items())).count(False)
    if failed:
        raise SystemExit(f"{failed} of {len(found)} packages have no complete source")
    (a.out / "PACKAGES.tsv").write_text("\n".join(lines) + "\n")
    print(f"sources of {len(found)} packages saved")
    if a.trufflehog:
        save_trufflehog(a.trufflehog, a.out)


if __name__ == "__main__":
    main()
