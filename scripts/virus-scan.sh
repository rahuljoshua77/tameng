#!/bin/sh
# Looks for known malware in a directory with ClamAV, which runs in a container,
# so nothing has to be installed. CI runs it on every change, every week and
# before a release is published. With Docker, anybody can run it on a clone:
#
#   scripts/virus-scan.sh                  this directory
#   scripts/virus-scan.sh path/to/folder   another one
#
# It finds known malware only. A clean result is not proof that software is safe.
set -eu

dir=$(cd "${1:-.}" && pwd)
# The version is not pinned on purpose: old signatures miss new malware. The
# directory is mounted read-only, so the scan cannot change what it looks at.
exec docker run --rm -v "$dir:/scan:ro" --entrypoint sh clamav/clamav:stable -c '
  freshclam --quiet || echo "The signatures could not be updated, using those of the image."
  clamscan --version
  clamscan --recursive --infected --max-filesize=200M --max-scansize=1000M --exclude-dir="^/scan/\.git$" /scan'
