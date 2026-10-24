#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
python3 nccsu/build.py --stage apk "$@"
exec python3 nccsu/build.py --stage package "$@"
