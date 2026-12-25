#!/usr/bin/env python3
"""Collects the source code of the copyleft programs in a SecureStor image.

Whoever offers an image also has to offer the source code of the GPL, LGPL,
AGPL and MPL programs in it, for as long as the image is offered. This reads
which Alpine packages an image really contains and saves for each one the
build recipe at the exact commit it was built from, and the source archives
that recipe names, checked against its SHA-512 sums. TruffleHog, which is not
an Alpine package, is saved with the libraries it is built from.

  docker run --rm --entrypoint cat IMAGE /lib/apk/db/installed > installed
  scripts/image_sources.py --alpine 3.22 --installed installed --out DIR
  scripts/image_sources.py --trufflehog 3.100.1 --out DIR

It stops with an error if anything is missing, so an image without its
sources is never published.
"""
import argparse
import hashlib
import io
import re
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

COPYLEFT = re.compile(r"\b(A?GPL|LGPL|MPL|EPL|EUPL|CDDL|CPL|OSL|Sleepycat)\b|GPL-", re.I)
APORTS = "https://gitlab.alpinelinux.org/alpine/aports/-/archive/{c}/aports-{c}.tar.gz?path={p}"
DISTFILES = "https://distfiles.alpinelinux.org/distfiles/{r}/{f}"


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
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            error = e
        time.sleep(3 * (attempt + 1))
    raise SystemExit(f"{url}: {error}")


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


def save_package(key, entry, release, out):
    origin, commit = key
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or not re.fullmatch(r"[A-Za-z0-9._+-]+", origin):
        return f"{origin}: not built from a known commit of Alpine"
    target = out / "alpine" / f"{origin}-{entry['version']}"
    for part in ("main", "community"):
        data = fetch(APORTS.format(c=commit, p=urllib.parse.quote(f"{part}/{origin}")))
        if not data:
            continue
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            members = [m for m in tar.getmembers() if m.isfile()]
            if not any(m.name.endswith(f"/{part}/{origin}/APKBUILD") for m in members):
                continue
            for m in members:
                name = Path(m.name.split(f"/{part}/{origin}/", 1)[-1])
                if name.is_absolute() or ".." in name.parts:
                    return f"{origin}: unexpected path in the recipe"
                (target / name).parent.mkdir(parents=True, exist_ok=True)
                (target / name).write_bytes(tar.extractfile(m).read())
        break
    else:
        return f"{origin}: no recipe at commit {commit}"
    for name, digest in sums((target / "APKBUILD").read_text()).items():
        file = target / name
        if not file.exists():
            if "/" in name:
                return f"{origin}: unexpected file name {name}"
            for r in (release, "edge"):
                data = fetch(DISTFILES.format(r=r, f=urllib.parse.quote(name)))
                if data:
                    break
            else:
                return f"{origin}: source {name} not found"
            file.write_bytes(data)
        if hashlib.sha512(file.read_bytes()).hexdigest() != digest:
            return f"{origin}: checksum of {name} differs"
    return None


def save_trufflehog(version, out):
    target = out / f"trufflehog-{version}"
    subprocess.run(["git", "clone", "--quiet", "--depth", "1", "--branch", f"v{version}",
                    "https://github.com/trufflesecurity/trufflehog.git", str(target)], check=True)
    subprocess.run(["go", "mod", "vendor"], cwd=target, check=True)
    subprocess.run(["rm", "-rf", str(target / ".git")], check=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--installed", type=Path)
    p.add_argument("--alpine", help="Alpine version, such as 3.22")
    p.add_argument("--trufflehog", metavar="VERSION")
    p.add_argument("--list", action="store_true", help="only list the packages")
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    if a.trufflehog:
        save_trufflehog(a.trufflehog, a.out)
    if not a.installed:
        return
    found = packages(a.installed.read_text())
    if not found:
        raise SystemExit("no copyleft packages found: this is not the package list of an Alpine image")
    lines = [f"{o} {e['version']}\t{e['license']}\t{' '.join(sorted(e['names']))}\t{c}" for (o, c), e in sorted(found.items())]
    if a.list:
        print("\n".join(lines))
        return
    a.out.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(6) as pool:
        errors = [e for e in pool.map(lambda i: save_package(*i, f"v{a.alpine}", a.out), found.items()) if e]
    if errors:
        print("\n".join(errors), file=sys.stderr)
        raise SystemExit(f"{len(errors)} of {len(found)} packages have no complete source")
    with (a.out / "PACKAGES.tsv").open("a") as f:
        f.write("\n".join(lines) + "\n")
    print(f"sources of {len(found)} packages saved")


if __name__ == "__main__":
    main()
