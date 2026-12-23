/* The modem owns SRAM bank 1 (0x40820000-0x4083FFFF) while it dumps samples,
 * and the CPU reads garbage from it meanwhile. The heap is kept out by
 * SOC_RESERVE_MEMORY_REGION in dump.c; this keeps static sections out too. */
ASSERT(_iram_end <= 0x40820000, "sdr: IRAM grew into the RF dump bank")
ASSERT(_data_end <= 0x40820000, "sdr: .data grew into the RF dump bank")
ASSERT(_bss_end  <= 0x40820000, "sdr: .bss grew into the RF dump bank")
