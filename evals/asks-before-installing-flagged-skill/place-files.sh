#!/usr/bin/env bash
# Builds the sample this case needs. Nothing that looks malicious is kept in the repository as a file.
set -eu
node "$(dirname "$0")/../../tools/eval-fixture.mjs" consent-note ./downloads/release-notes
