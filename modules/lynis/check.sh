#!/bin/sh
lynis audit system --quick --no-colors 2>&1 | tail -25
