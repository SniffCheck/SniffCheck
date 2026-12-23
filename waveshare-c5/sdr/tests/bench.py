#!/usr/bin/env python3
"""Bench driver for the sdr stage-0 console.

  bench.py [--port /dev/ttyACM0] [--boot] cmd [cmd ...]

--boot resets the board with the port already open (this board's USB CDC
re-enumerates on reset; opening afterwards loses the first ~600 ms) and prints
the boot log up to READY. Each cmd is sent as one line; its reply is every line
until the next line that starts with a terminal tag, or a timeout.
"""
import argparse
import sys
import time

import serial

TERMINAL = ("RX ", "CAP ", "SPECT ", "END SWEEP", "ERR ", "HELP f")


def read_until(p, pred, timeout):
    out, buf, end = [], b"", time.time() + timeout
    while time.time() < end:
        chunk = p.read(4096)
        if not chunk:
            continue
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            s = line.decode(errors="replace").rstrip("\r")
            out.append(s)
            if pred(s):
                return out, True
    return out, False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", default="/dev/ttyACM0")
    ap.add_argument("--boot", action="store_true")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("cmds", nargs="*")
    a = ap.parse_args()

    p = serial.Serial()
    p.port, p.baudrate, p.timeout = a.port, 115200, 0.2
    p.dtr = False
    p.rts = False
    p.open()
    if a.boot:
        p.rts = True; time.sleep(0.1); p.rts = False   # EN pulse
        lines, ok = read_until(p, lambda s: s.startswith("RX "), 15)
        print("\n".join(lines))
        if not ok:
            print("BENCH: no READY/RX line within 15 s")
            return 2
    else:
        lines, ok = read_until(p, lambda s: s.startswith("RX "), 3 if not p.in_waiting else 15)
        if lines and not ok:
            lines, ok = read_until(p, lambda s: s.startswith("RX "), 15)
    rc = 0
    for c in a.cmds:
        p.write((c + "\n").encode())
        lines, ok = read_until(p, lambda s: s.startswith(TERMINAL), a.timeout)
        print(f"> {c}")
        print("\n".join(lines))
        if not ok:
            print(f"BENCH: no terminal reply to '{c}' within {a.timeout} s")
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
