FAULT LINE
RAIJIN CTF · Hardware / Embedded · INSANE

The station went dark during the storm. The telemetry module survived, but its
secure boot chain is stuck in recovery. A technician's old logic capture is the
only record of the last maintenance attempt — and it ends in a debug shell that
cannot reach the vault.

The signing key is still in the protected page. Find the check the technician
missed.

FILES
  fault_line.vcd          Logic-analyzer capture, 8 channels:
                          clk, trig, spi_cs, spi_sck, spi_mosi, spi_miso,
                          glitch, uart_tx. Three boot attempts.
  stm_firmware.bin        Raw 64 KiB flash image for the Kestrel-16 MCU.
  kestrel16_datasheet.md  Complete ISA, memory map, peripherals and errata.
  client.py               Optional line-oriented TCP client.

CONNECTION
  nc <host> <port>
  python3 client.py <host> <port>

The module prints its live clock calibration on connect:

  CAL: 1000 cycles = <n> ns

The production oscillator is trimmed; every connection can have a slightly
different clock. Use this line to convert cycle counts to nanoseconds.

COMMANDS
  CAL                              reprint the calibration line
  BOOT                             normal boot, verbose log
  GLITCH <offset_ns> <width_ns>    inject a crowbar pulse from TRIG
  UPLOAD <hex>                     send a line to the active shell
  DUMP <addr> <len>                read flash (maintenance shell only)
  HELP                             command list

Offset is measured in nanoseconds from the TRIG rising edge. Pulse width must be
between 40 and 80 ns. A pulse that misses has no effect.

The module arms a 30 second tamper lockout after three bad pulses. The lockout
is per source address, not per connection.

FLAG
  RAIJIN{...}

The protected page holds the only valid flag. Nothing else is accepted.
