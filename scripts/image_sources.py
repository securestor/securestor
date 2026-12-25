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
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

COPYLEFT = re.compile(r"\b(A?GPL|LGPL|MPL|EPL|EUPL|CDDL|CPL|OSL|Sleepycat)\b|GPL-", re.I)
# Alpine's own copy of its recipes on GitHub: its GitLab turns away cloud servers
APORTS = "https://github.com/alpinelinux/aports.git"
DISTFILES = "https://distfiles.alpinelinux.org/distfiles/{r}/{f}"


class Failed(Exception):
    """Something is missing; the message says what."""


def fetch(url):
    """The content of an address, or None if there is nothing there."""
    for attempt in range(5):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "image-sources"}), timeout=120) as r:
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


class Recipes:
    """Alpine's build recipes, read with git: one request for all commits,
    without their history, and one for the files of all recipes."""

    def __init__(self, folder, wanted, source=APORTS):
        """wanted: pairs of a package and the commit it was built from"""
        self.repo = Path(folder) / "aports.git"
        self.folder = Path(folder)
        subprocess.run(["git", "init", "--quiet", "--bare", str(self.repo)], check=True)
        for name, value in (("remote.origin.url", source), ("remote.origin.promisor", "true"),
                            ("remote.origin.partialclonefilter", "blob:none"), ("core.symlinks", "false")):
            self.git("config", name, value)
        self.git("fetch", "--quiet", "--no-tags", "--depth=1", "--filter=blob:none", "origin", *sorted({c for _, c in wanted}), tries=5)
        self.paths = {}
        files = set()
        for origin, commit in set(wanted):
            for path in (f"main/{origin}", f"community/{origin}"):
                listing = self.git("ls-tree", "-r", commit, "--", path)
                if listing:
                    self.paths[origin, commit] = path
                    files.update(line.split()[2] for line in listing.splitlines() if line.split()[1] == "blob")
                    break
        # Without this, git would ask for the files one by one
        if files:
            self.git("fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--filter=blob:none", "origin", *sorted(files), tries=5)

    def git(self, *args, tries=1, tree=None):
        command = ["git", f"--git-dir={self.repo}"] + ([f"--work-tree={tree}"] if tree else []) + list(args)
        for attempt in range(tries):
            done = subprocess.run(command, capture_output=True, text=True)
            if done.returncode == 0:
                return done.stdout
            if attempt + 1 < tries:
                time.sleep(5 * (attempt + 1))
        raise Failed(f"git {args[0]}: {done.stderr.strip()[-300:]}")

    def read(self, origin, commit):
        """{file: content} of a package's recipe, or None."""
        path = self.paths.get((origin, commit))
        if not path:
            return None
        with tempfile.TemporaryDirectory(dir=self.folder) as tree:
            self.git("checkout", "--quiet", "--force", commit, "--", path, tries=5, tree=tree)
            top = Path(tree) / path
            return {str(f.relative_to(top)): f.read_bytes() for f in sorted(top.rglob("*")) if f.is_file() and not f.is_symlink()}


def save_package(files, origin, commit, release, version, out):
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

    problems = []

    def problem(text):
        # On GitHub, ::error:: shows the line on the page of the pull request
        print(("::error::" if os.environ.get("GITHUB_ACTIONS") else "") + text, flush=True)
        problems.append(text)

    recipes = {}
    for origin, commit, _ in found:
        if not re.fullmatch(r"[0-9a-f]{40}", commit) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", origin):
            problem(f"{origin}: not built from a known commit of Alpine")
    if not problems:
        with tempfile.TemporaryDirectory() as folder:
            aports = Recipes(folder, [(origin, commit) for origin, commit, _ in found])
            for origin, commit, _ in found:
                recipes[origin, commit] = aports.read(origin, commit)

        def save(item):
            (origin, commit, release), entry = item
            try:
                save_package(recipes[origin, commit], origin, commit, release, entry["version"], a.out)
            except Failed as e:
                problem(str(e))

        with ThreadPoolExecutor(4) as pool:
            list(pool.map(save, found.items()))
    if problems:
        raise SystemExit(f"{len(problems)} of {len(found)} packages have no complete source")
    (a.out / "PACKAGES.tsv").write_text("\n".join(lines) + "\n")
    print(f"sources of {len(found)} packages saved")
    if a.trufflehog:
        save_trufflehog(a.trufflehog, a.out)


if __name__ == "__main__":
    try:
        main()
    except Failed as e:
        raise SystemExit(("::error::" if os.environ.get("GITHUB_ACTIONS") else "") + str(e))
