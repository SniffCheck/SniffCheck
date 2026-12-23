#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
PORT="${PORT:-/dev/ttyACM0}"
TABLE="$HERE/partitions.csv"
LB="${LAUNCHER_BUILD:-$HOME/.cache/sc-launcher}"
SC_BIN="${SC_BIN:-$HOME/.cache/sniffcheck-wsc5/sniffcheck_wsc5.bin}"
SDR_BIN="${SDR_BIN:-$HOME/.cache/sc-sdr/sc_sdr.bin}"

source "$HOME/esp/esp-idf/export.sh" >/dev/null 2>&1
PARTTOOL=(python "$IDF_PATH/components/partition_table/parttool.py" --port "$PORT" --partition-table-file "$TABLE")
ESPTOOL=(python -m esptool --chip esp32c5 -p "$PORT")

python3 "$HERE/tools/partviews.py" check >/dev/null

base() {
    for f in bootloader/bootloader.bin partition_table/partition-table.bin ota_data_initial.bin sc_launcher.bin; do
        [[ -f "$LB/$f" ]] || { echo "missing $LB/$f: build platform-wsc5/launcher first" >&2; exit 1; }
    done
    (cd "$LB" && "${ESPTOOL[@]}" -b 460800 --before default_reset --after hard_reset \
        write_flash @flash_args)
}

bootloader() {
    [[ -f "$LB/bootloader/bootloader.bin" ]] || { echo "missing $LB/bootloader/bootloader.bin" >&2; exit 1; }
    local off
    off=$(python3 -c "import json,sys; print(json.load(open('$LB/flasher_args.json'))['bootloader']['offset'])")
    "${ESPTOOL[@]}" -b 460800 --before default_reset --after hard_reset \
        write_flash --flash_mode dio --flash_freq 80m --flash_size 16MB "$off" "$LB/bootloader/bootloader.bin"
}

app() {
    local slot="$1" bin="$2"
    python3 "$HERE/tools/partviews.py" fit "$slot" "$bin"
    "${PARTTOOL[@]}" write_partition --partition-name="$slot" --input "$bin"
}

eui() { "${PARTTOOL[@]}" write_partition --partition-name=euidb --input "$REPO/data/eui.bin"; }

blank() { "${PARTTOOL[@]}" erase_partition --partition-name="$1"; }

case "${1:-}" in
    base)    base ;;
    bootloader) bootloader ;;
    app)     app "${2:?slot}" "${3:?bin}" ;;
    eui)     eui ;;
    blank)   blank "${2:?slot}" ;;
    migrate)
        base
        app sniffcheck "$SC_BIN"
        app sdr "$SDR_BIN"
        eui
        blank ieee154
        blank spare
        echo "migrated: launcher in factory, SniffCheck in ota_0; a cold boot starts SniffCheck" ;;
    *) sed -n '2,12p' "$0"; exit 2 ;;
esac
