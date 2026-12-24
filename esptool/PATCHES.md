# Local patch to the vendored WebSerial ESPTool bundle

The bundle's ESP32-S3 stub slot held a copy of the ESP32-S2 stub, which cannot
run on an S3: flashing failed with `Invalid head of packet (0x47)`. It is
replaced with the S3 stub from esptool 4.7.0
(`esptool/targets/stub_flasher/stub_flasher_32s3.json`). Re-apply this if the
bundle is updated.
