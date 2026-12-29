#!/usr/bin/env python3
"""Stage release guides and validate the links kept inside binary archives."""

import argparse
from collections import Counter
import hashlib
from pathlib import Path
import re
import shutil
from urllib.parse import quote, unquote, urlsplit


GUIDES = (
    "README.md",
    "CHANGELOG.md",
    "SECURITY.md",
    "benchmarks/README.md",
    "benchmarks/corpus-policy.md",
    "benchmarks/evidence-status.md",
    "docs/agent-workflow.md",
    "docs/apple-firmware.md",
    "docs/apple-platform.md",
    "docs/benchmark-results.md",
    "docs/cli-reference.md",
    "docs/dos.md",
    "docs/dyld-shared-cache.md",
    "docs/engineering-notes-0.2.2.md",
    "docs/gba.md",
    "docs/install.md",
    "docs/kernelcache.md",
    "docs/library-signatures.md",
    "docs/macho-chained-fixups.md",
    "docs/objc-swift-metadata.md",
    "docs/playstation-vita.md",
    "docs/pseudocode-semantics.md",
    "docs/quickstart-agents.md",
    "docs/quickstart.md",
    "docs/release-0.2.2.md",
    "docs/release-0.2.3.md",
    "docs/release-0.2.4.md",
    "docs/release-0.2.5.md",
    "docs/release-0.2.6.md",
    "docs/release-0.2.7.md",
    "docs/wiiu.md",
    "examples/mcp/README.md",
    "skills/zword/SKILL.md",
    "skills/zword/references/cli.md",
    "skills/zword/references/containers.md",
    "skills/zword/references/results.md",
    "skills/zword/references/tools.md",
)
GUIDE_SUPPORT_FILES = (
    "scripts/verify-arm64e-call-coverage.py",
    "scripts/benchmark-macos-sweeps.py",
    "docs/macos-sweeps-acd8fe7.json",
)
LINK = re.compile(r"(?<!\\)\]\((?P<url>[^\s)]+)\)")
FENCE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})(.*)$")
HEADING = re.compile(r"^[ \t]{0,3}#{1,6}[ \t]+(.+?)\s*#*\s*$")


def guide_chunks(text):
    fence = None
    for line in text.splitlines(keepends=True):
        marker = FENCE.match(line)
        if fence is not None:
            yield line, False
            if (marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence)
                    and not marker[2].strip()):
                fence = None
        elif marker:
            fence = marker[1]
            yield line, False
        else:
            yield line, True


def headings(path):
    slugs = set()
    occurrences = Counter()
    for line, prose in guide_chunks(path.read_text(encoding="utf-8")):
        if prose and (match := HEADING.match(line)):
            slug = re.sub(r"[^\w -]", "", match[1].lower()).replace(" ", "-")
            count = occurrences[slug]
            slugs.add(f"{slug}-{count}" if count else slug)
            occurrences[slug] += 1
    return slugs


def guide_destination(root, source, url):
    parts = urlsplit(url)
    if parts.scheme or parts.netloc:
        return None
    path = unquote(parts.path)
    destination = (source.parent / path).resolve() if path else source
    if not destination.is_relative_to(root) or not destination.exists():
        raise ValueError(f"{source.relative_to(root)} has an unresolved link: {url}")
    if parts.fragment and destination.suffix.lower() == ".md":
        if unquote(parts.fragment) not in headings(destination):
            raise ValueError(f"{source.relative_to(root)} links to a missing section: {url}")
    return destination


def verify_links(install, files):
    install = install.resolve()
    members = {path.resolve() for path in files}
    for source in members:
        if source.suffix.lower() != ".md":
            continue
        for line, prose in guide_chunks(source.read_text(encoding="utf-8")):
            if not prose:
                continue
            for match in LINK.finditer(line):
                url = match["url"]
                destination = guide_destination(install, source, url)
                if destination is not None and destination not in members:
                    raise ValueError(f"{source.relative_to(install)} links outside the archive: {url}")


def stage_guides(checkout, install, repository, revision):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("expected a GitHub repository in owner/name form")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("expected a full lowercase source revision")
    selected = set(GUIDES) | set(GUIDE_SUPPORT_FILES) | {"LICENSE"}
    prefix = f"https://github.com/{repository}"

    def rewrite(source, match):
        url = match["url"]
        destination = guide_destination(checkout, source, url)
        if destination is None:
            return match[0]
        relative = destination.relative_to(checkout).as_posix()
        if relative in selected:
            return match[0]
        route = "tree" if destination.is_dir() else "blob"
        parts = urlsplit(url)
        fragment = f"#{parts.fragment}" if parts.fragment else ""
        query = f"?{parts.query}" if parts.query else ""
        return f"]({prefix}/{route}/{revision}/{quote(relative)}{query}{fragment})"

    for name in GUIDES:
        source = checkout / name
        target = install / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = "".join(LINK.sub(lambda match: rewrite(source, match), line) if prose else line
                       for line, prose in guide_chunks(source.read_text(encoding="utf-8")))
        target.write_text(text, encoding="utf-8", newline="\n")
    for source in sorted((checkout / "examples/mcp").glob("*.json")):
        shutil.copyfile(source, install / "examples/mcp" / source.name)
    for name in GUIDE_SUPPORT_FILES:
        target = install / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(checkout / name, target)


def write_member_checksums(install):
    manifest = install / "SHA256SUMS"
    files = sorted(path.relative_to(install).as_posix()
                   for path in install.rglob("*") if path.is_file() and path != manifest)
    rows = []
    for name in files:
        with (install / name).open("rb") as member:
            rows.append(f"{hashlib.file_digest(member, 'sha256').hexdigest()}  {name}\n")
    manifest.write_text("".join(rows), encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("install", type=Path)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    stage_guides(Path(__file__).resolve().parents[1], args.install, args.repository, args.revision)
    write_member_checksums(args.install)


if __name__ == "__main__":
    main()
