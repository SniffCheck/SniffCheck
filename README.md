# SniffCheck

A small, receive-only RF survey tool. It listens to the radio around you and
tells you, in plain words, what is there: Wi-Fi networks and mesh systems,
Bluetooth devices and trackers, Zigbee and Thread networks, and raw radio
energy. It never transmits at anything it finds. There is no app or account,
and nothing leaves the device.

## Boards

| Board | Folder | What it runs |
|---|---|---|
| Waveshare ESP32-C5 Touch LCD 2.8 | `waveshare-c5/` | **Firmware Modes**: SniffCheck (Wi-Fi + Bluetooth), Zigbee/Thread sniffer, SDR spectrum, and a launcher, on one board |
| NM-CYD-C5 | `nm-cyd-c5/` | SniffCheck (Wi-Fi + Bluetooth), touch UI |
| LilyGO T-Display-S3 | `tdisplay-s3/` | Surveillance detector: follows devices across address changes and builds a timeline of the places you visit |

### Waveshare ESP32-C5: Firmware Modes

The board opens to SniffCheck. **Scan** runs a Wi-Fi + Bluetooth scan.
**Adv scan** and **Learn env** can also take the other radios: turn on
**Extra radios** and the board hops to the SDR app, then to the Zigbee/Thread
app, and back to SniffCheck by itself. The same sniffing screen shows
throughout, and the results open in SniffCheck at the end.

- **Mesh**: Wi-Fi mesh systems (EasyMesh / Multi-AP and 802.11s, or structural
  evidence such as hidden node links), Zigbee and Thread networks, and Bluetooth
  Mesh nodes. Each one shows the evidence behind its label.
- **RF energy**: where the 2.4 and 5 GHz bands are occupied, and what the
  other radios heard there that explains it.
- To cancel a background scan, tap RESET. To pick a mode by hand, go to
  Settings > Device > Other firmware.

## Flashing

Each release carries one merged image per board, flashed at offset 0:

```
esptool.py --chip esp32c5 --port /dev/ttyACM0 write_flash 0x0 sniffcheck-waveshare-c5.bin
esptool.py --chip esp32c5 --port /dev/ttyACM0 write_flash 0x0 sniffcheck-nm-cyd-c5.bin
esptool.py --chip esp32s3 --port /dev/ttyACM0 write_flash 0x0 sniffcheck-tdisplay-s3.bin
```

`SHA256SUMS` lists the checksum of every image.

## Building

ESP-IDF 5.5. Each folder is its own project, for example:

```
cd nm-cyd-c5
idf.py --preview build
```

The ESP32-C5 projects need `--preview`. On the Waveshare board, the four apps
(`launcher`, `wifi-bt`, `zigbee-thread`, `sdr`) build separately and share the
partition table in `waveshare-c5/partitions.csv`. `waveshare-c5/tools/flash_platform.sh`
flashes them into their slots.

## What it will not do

SniffCheck only listens. Encrypted traffic stays encrypted: it reads what
devices broadcast in the clear (names, capabilities, network identifiers) and
nothing that needs a key.

## License

Apache 2.0. See `LICENSE`, `NOTICE` and `CREDITS.md`.
