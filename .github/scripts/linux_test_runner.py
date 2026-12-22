#!/usr/bin/env python3
"""Run the Linux tunnel tests with a private network and mount namespace."""

import os
from pathlib import Path
import re
import sys

binary, *args = sys.argv[1:]
if not re.fullmatch(r"(?:daemon_helper|helper_linux|ordonnanz_platform)-[0-9a-f]+", Path(binary).name):
    os.execvp(binary, [binary, *args])

# A new PID namespace also stops orphaned helper processes after test failures.
setup = """
set -eu
mount --make-rprivate /
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /var/lib
mkdir -p /tmp/upper /tmp/work /tmp/home
mount -t overlay overlay -o lowerdir=/etc,upperdir=/tmp/upper,workdir=/tmp/work /etc
if [ -e /etc/resolv.conf ] || [ -L /etc/resolv.conf ]; then mv /etc/resolv.conf /etc/resolv.test-original; fi
printf 'nameserver 192.0.2.53\\n' > /etc/resolv.conf
export HOME=/tmp/home
ip link set lo up
ip link add testuplink type dummy
ip addr add 198.18.0.2/24 dev testuplink
ip link set testuplink up
ip route add default via 198.18.0.254 metric 30000
exec "$@"
"""
os.execvp("sudo", [
    "sudo", "-n", "--", "unshare", "--mount", "--net", "--pid", "--fork",
    "--mount-proc", "sh", "-ec", setup, "test-namespace", binary, *args
])
