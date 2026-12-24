#!/usr/bin/env python3
"""Informational patch coverage of a pull request, from the coverage reports downloaded by the Coverage job."""
import glob
import json
import re
import subprocess
import xml.etree.ElementTree as ET
from collections import defaultdict

TARGET = 80


def added_lines():
    # The checked out ref is the merge commit: its first parent is the base branch tip
    diff = subprocess.run(["git", "diff", "--unified=0", "--no-color", "HEAD^1", "HEAD"], capture_output=True, text=True, check=True).stdout
    files, current = {}, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            current = line[6:] if line.startswith("+++ b/") else None
            if current:
                files[current] = set()
        elif line.startswith("@@") and current:
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
            start, count = int(m[1]), int(m[2]) if m[2] is not None else 1
            files[current].update(range(start, start + count))
    return files


def match(path, diff_files):
    parts = path.replace("\\", "/").split("/")
    for i in range(len(parts)):
        candidate = "/".join(parts[i:])
        if candidate in diff_files:
            return candidate
    return None


def load_reports(diff_files):
    covered = defaultdict(dict)

    def mark(path, line, hit):
        target = match(path, diff_files)
        if target and line in diff_files[target]:
            covered[target][line] = covered[target].get(line, False) or hit

    for report in glob.glob("coverage-reports/*/coverage-final.json"):
        with open(report) as f:
            data = json.load(f)
        for path, entry in data.items():
            for sid, location in entry["statementMap"].items():
                mark(path, location["start"]["line"], entry["s"][sid] > 0)
    for report in glob.glob("coverage-reports/*/coverage.xml"):
        root = ET.parse(report).getroot()
        sources = [s.text for s in root.iter("source") if s.text] or [""]
        for cls in root.iter("class"):
            for source in sources:
                path = f"{source}/{cls.get('filename')}"
                for line in cls.iter("line"):
                    mark(path, int(line.get("number")), int(line.get("hits")) > 0)
    return covered


def area(path):
    return path.split("/")[1] if path.startswith("opencti-platform/") else path.split("/")[0]


def main():
    covered = load_reports(added_lines())
    totals = defaultdict(lambda: [0, 0])
    for path, lines in covered.items():
        totals[area(path)][0] += sum(lines.values())
        totals[area(path)][1] += len(lines)
    relevant = sum(t[1] for t in totals.values())
    print("## Patch coverage (informational)\n")
    if not relevant:
        print("No coverable line was changed by this pull request, or no report was found.")
        return
    hit = sum(t[0] for t in totals.values())
    print(f"**{100 * hit / relevant:.1f}%** of the {relevant} coverable lines added (target {TARGET}%). This does not block the pull request.\n")
    print("| Area | Covered | Coverable | Patch |\n|---|---|---|---|")
    for name, (c, r) in sorted(totals.items()):
        print(f"| {name} | {c} | {r} | {100 * c / r:.1f}% |")


if __name__ == "__main__":
    main()
