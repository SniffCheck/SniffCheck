#!/bin/sh
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${TMPDIR:-/tmp}/sdr_test_spec
cc -O2 -Wall -Wextra -o "$out" "$here/test_spec.c" "$here/../main/spec.c" -lm
"$out"
out2=${TMPDIR:-/tmp}/sdr_test_band
cc -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -o "$out2" "$here/test_band.c" "$here/../main/band.c" "$here/../main/spec.c" -lm
"$out2"
