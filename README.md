# SniffCheck

**Disclaimer:** *This project has nothing in it that hasn't been done before. There are tons of amazing developers out there who have innovated and broke ground in this space well before the idea of SniffCheck was inspired. There was a good amount of AI use in the development of this project and that's not for everyone, please go and support the projects listed in CREDITS.md, they've got great communities around them and really are the ones making a difference in educating the normies on RF awareness. SniffCheck is just our twist and we like it and have learned a ton making it. The goal isn't to steal credit or pretend to be a developer. When I decided to take `B4YC` from being a python program to being a firmware on a microcontroller I reached out to some buddies and used the tools I had to help me make that idea a reality.*

A small, receive-only RF survey tool. It listens to the radio around you and
tells you, in plain words, what is there: Wi-Fi networks and mesh systems,
Bluetooth devices and trackers, Zigbee and Thread networks, and raw radio
energy. It never transmits at anything it finds. There is no app or account,
and nothing leaves the device.

## Note from the author

SniffCheck started as a quick way to do an RF check before connecting to Wi-Fi at places like coffee shops. It lived as a Python script on my Lenovo for months before I started thinking about putting it on a microcontroller.

Up front: there will be no crowdfunding. At some point, I plan to make a self-funded custom PCB, and I will be open sourcing the pcb files once they're done(easyeda is kicking my butt), this project will always be open source.

Some parts of SniffCheck were built with help from friends and AI along the way. Shout out to DCS, Dead Coder Society. Open issues if you find problems or have questions, and take a look at the [Credits](CREDITS.md). The devs listed there are the GOATS of the RF microcontroller world who inspired this project through their work.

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
