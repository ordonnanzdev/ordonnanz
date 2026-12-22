"""Verify the current user's live widget without logging paths or VPN data."""

import os
from pathlib import Path
import subprocess


EXECUTABLE = "/Contents/PlugIns/OrdonnanzWidgets.appex/Contents/MacOS/OrdonnanzWidgets"
CURRENT = "/Applications/ordonnanz.app" + EXECUTABLE


def verify(processes, uid, applications):
    paths = []
    for row in processes.splitlines():
        fields = row.split(None, 1)
        if len(fields) == 2 and fields[0] == str(uid) and fields[1].endswith(EXECUTABLE):
            paths.append(fields[1])
    if not paths:
        raise SystemExit("Widget not running. Display it and repeat the check.")
    if any(path != CURRENT for path in paths):
        raise SystemExit("A widget is running outside the installed ordonnanz app.")
    for pattern in (".ordonnanz-previous-*", ".ordonnanz.previous-*"):
        for backup in applications.glob(pattern):
            if any((app / EXECUTABLE[1:]).is_file() for app in (backup, backup / "ordonnanz.app")):
                raise SystemExit("A legacy widget bundle remains in Applications.")


if __name__ == "__main__":
    output = subprocess.check_output(
        ["/bin/ps", "-axww", "-o", "uid=,comm="], text=True, errors="replace"
    )
    verify(output, os.getuid(), Path("/Applications"))
    print("Live widget path verified. Compare the displayed status and counters with the core.")
