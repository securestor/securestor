#!/bin/sh
# Creates the directory for everything written at run time. /tmp may be an
# empty volume, so this cannot be done in the image. Runs before the official
# image's 20-envsubst-on-templates.sh, which needs conf.d to exist.
set -eu
mkdir -p /tmp/nginx/conf.d
