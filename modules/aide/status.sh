#!/bin/sh
[ -e /var/lib/aide/aide.db ] && echo "base présente" || echo "base absente : sudo aideinit"
