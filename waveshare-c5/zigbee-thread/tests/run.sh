#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
cc -std=c11 -Wall -Wextra -Werror -O1 -fsanitize=address,undefined -o /tmp/test_zparse test_zparse.c ../main/zparse.c
/tmp/test_zparse
