RAIJIN // STORMGATE
===================

Amanogawa-9 is in STORM_HOLD. Bring the platform to PAD_OPEN and read the
site flag from the maintenance service.

Console: http://<challenge-host>:8080/

Files
-----
Kaminari_Datasheet_v4.2.pdf   partial engineering datasheet
amanogawa_schematic.png       facility schematic and interlock labels
captures/*.cf32               raw complex-float32 IQ, 1 MSa/s, little-endian
firmware/kaminari_node.bin    64 KiB flash dump from a Kaminari node

The captures are opaque. One may be from a different site; verify the CRC
before trusting a frame. The firmware is stripped.
