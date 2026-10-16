# Automotive Hardware Security Research Reference

A practitioner's reference for hardware security researchers working in automotive OEM security teams. Covers exact methodologies, PoC chains, and testing procedures derived from the published work of leading researchers in the field.

---

## Table of Contents

1. [Hardware Protocol Analysis Fundamentals](#1-hardware-protocol-analysis-fundamentals)
2. [Board Reverse Engineering](#2-board-reverse-engineering)
3. [Automotive-Specific Hardware](#3-automotive-specific-hardware)
4. [Firmware Rehosting and Fuzzing (Tobias Scharnowski)](#4-firmware-rehosting-and-fuzzing-tobias-scharnowski)
5. [Secure Boot Bypasses and Hardware Defeats (Dennis Giese)](#5-secure-boot-bypasses-and-hardware-defeats-dennis-giese)
6. [RFID/NFC Wireless Security (Christian Herrmann)](#6-rfidnfc-wireless-security-christian-herrmann)
7. [Bluetooth Security Research](#7-bluetooth-security-research)
8. [CAN Bus and Automotive Protocol Research (Willem Melching)](#8-can-bus-and-automotive-protocol-research-willem-melching)
9. [Automotive Web/API Attack Surface (Sam Curry)](#9-automotive-webapi-attack-surface-sam-curry)
10. [Automotive RF and Head Unit Research (Danilo Erazo)](#10-automotive-rf-and-head-unit-research-danilo-erazo)
11. [Equipment Reference](#11-equipment-reference)
12. [Threat Modeling Integration](#12-threat-modeling-integration)

---

## 1. Hardware Protocol Analysis Fundamentals

### 1.1 UART

**Pin identification workflow:**
1. Locate GND first via continuity to shielding/chassis ground.
2. Power on and measure voltages: TX shows fluctuation at boot (debug output), then stabilizes at VCC level. RX stays at VCC.
3. Common automotive baud rates: 9600, 19200, 38400, 57600, **115200** (most common), 128000, 256000.
4. Measure shortest pulse width on a logic analyzer; baud = 1/pulse_width.

**Getting a shell on automotive ECUs:**
- Many ECUs output debug messages on UART at boot but have RX disabled in production.
- U-Boot prompt: press 's' during boot on Allwinner-based systems (yields `sunxi#` prompt).
- Some Dreame/IoT UART root passwords are derived from the device serial number.
- Active probing: transmit characters at guessed baud rates and watch for echo to confirm RX is live.

**Automotive caveat:** Safety-critical ECUs should only be probed on the bench, never in a running vehicle. Production firmware frequently disables UART; pads remain on the PCB but are electrically inactive.

### 1.2 SPI Flash Reading

**Standard SOIC-8 pinout (dot = pin 1):**

| Pin | Function |
|-----|----------|
| 1   | CS (Chip Select) |
| 2   | MISO (DO) |
| 3   | WP (Write Protect) |
| 4   | GND |
| 5   | MOSI (DI) |
| 6   | CLK |
| 7   | HOLD |
| 8   | VCC |

**In-circuit reading with SOIC-8 clip:**
- Attach clip to flash chip while soldered. Connect to programmer (CH341A, FlashcatUSB, Bus Pirate).
- **Voltage warning:** CH341A drives SPI data lines at 5V by default. Many automotive flash chips run at 1.8V. Use a 1.8V adapter board or perform the 3.3V hardware mod.
- WP and HOLD pins need pull-up resistors to VCC.
- Hold MCU in reset (pull RESET low) during read to prevent bus contention.

**Removed chip reading:**
- Desolder with hot air (350-380C for lead-free solder).
- Place in SOIC-8 socket on programmer board.
- More reliable but risks damage during desoldering.

**Flashrom commands:**
```
flashrom -p ch341a_spi                         # detect chip
flashrom -p ch341a_spi -r dump1.bin            # first read
flashrom -p ch341a_spi -r dump2.bin            # second read
diff dump1.bin dump2.bin                        # verify consistency
flashrom -p ch341a_spi -w firmware.bin          # write
```

**Common automotive SPI flash chips:** Spansion/Infineon S25FL, Macronix MX25L, Winbond W25Q, Micron M25P/N25Q. Typically NOR flash, 1MB-64MB.

### 1.3 I2C / EEPROM Reading

**Address scanning:**
- I2C EEPROMs (24Cxx series) respond at 0x50-0x57 (lower 3 bits set by A0-A2 hardware pins).
- Linux i2c-tools: `i2cdetect -y -r 0` scans bus 0.
- Bus Pirate: I2C mode, then `scan`.

**Reading with Bus Pirate (AT24C256 example):**
```
m -> I2C -> 100kHz      # enter I2C mode
W                        # enable power
P                        # enable pull-ups
[0xA0 0x00 0x00]        # set read pointer to 0x0000 (16-bit address)
[0xA1 r:256]            # read 256 bytes
```

**Automotive EEPROM context:** Immobilizer modules store transponder key codes, security codes, VIN in EEPROM (24C02, 24C04, 24C08, or 93C56/93C66 SPI variants). ECUs use EEPROM for calibration data, learned adaptations, mileage counters.

### 1.4 JTAG

**IEEE 1149.1 signal lines:** TCK (clock), TMS (mode select), TDI (data in), TDO (data out), TRST (reset, optional), GND.

**JTAGulator pin identification workflow:**
1. Connect device GND to JTAGulator GND.
2. Attach channel leads to candidate test points/pads near the MCU.
3. Enter JTAG mode, set target voltage (typically 3.3V for automotive MCUs).
4. Run IDCODE scan -- brute-forces pin assignments and reports JTAG IDCODE.
5. Run BYPASS scan for verification.
6. Cross-reference discovered TDO/TCK/TMS/TDI against MCU datasheet.

**OpenOCD firmware dump (STM32 via SWD):**
```
openocd -f interface/stlink.cfg -f target/stm32f4x.cfg
> init
> reset halt
> flash probe 0
> dump_image firmware.bin 0x08000000 0x100000
> shutdown
```

**Debug protection on automotive MCUs:**
- **STM32:** RDP Level 0 (open), Level 1 (read-protected, mass-erase to unlock), Level 2 (permanently locked).
- **Infineon TriCore:** Flash locked behind user passwords when BSL invoked.
- **NXP S32K3:** Lifecycle-based; debug requires 128-bit application debug key.
- **Renesas RH850:** ICU-M HSM controls debug access. "Programmer disabled" check bypassable via voltage glitching (Melching, 2024).

### 1.5 SWD (Serial Wire Debug)

Two-wire ARM debug: SWDIO (data) + SWCLK (clock) + GND.

**Firmware extraction (STM32):**
```
# OpenOCD one-liner
openocd -f interface/stlink.cfg -f target/stm32f4x.cfg \
  -c "init" -c "reset halt" \
  -c "flash read_bank 0 firmware.bin" \
  -c "shutdown"

# STM32CubeProgrammer CLI
STM32_Programmer_CLI -c port=SWD -r 0x08000000 0x100000 firmware.bin

# J-Link Commander
JLinkExe -device STM32F407VG -if SWD -speed 4000
> connect
> savebin firmware.bin 0x08000000 0x100000
```

### 1.6 CAN Bus Physical Layer

**Differential signaling:**
- Recessive: both lines at ~2.5V (differential = 0V).
- Dominant: CAN_H ~3.5V, CAN_L ~1.5V (differential = 2V).
- Bus termination: 120-ohm at each end. Measure ~60 ohms between CAN_H and CAN_L (bus unpowered).

**OBD-II pinout:** Pin 6 = CAN_H, Pin 14 = CAN_L, Pin 5 = Signal Ground.

**Common transceiver chips:**
- NXP TJA1050/TJA1051: ISO 11898, 8-pin SOIC. Dominant in European vehicles.
- Microchip MCP2551/MCP2562 (CAN FD): Common in North American vehicles.
- TI SN65HVD230/232: 3.3V CAN, common on dev boards.

**Identification on an ECU:** 8-pin SOIC near harness connector. Trace from OBD-II pins 6/14 backward. Part markings: "TJA1050", "MCP2551", "SN65HVD" prefix.

---

## 2. Board Reverse Engineering

### 2.1 Full PCB RE Workflow

**Phase 1 -- Enclosure Opening:**
1. Photograph all labels, part numbers, harness connectors, date codes before opening.
2. Automotive ECU enclosures: stamped aluminum (crimped edges), cast aluminum (Torx/hex screws), or potted/epoxied (destructive to open).
3. Assess conformal coating: acrylic dissolves with acetone/IPA; polyurethane needs heat gun or commercial remover; silicone peels mechanically.
4. High-resolution photography of both PCB sides with scale reference.

**Phase 2 -- Component Identification:**

| Component | Identification Method |
|-----------|----------------------|
| **MCU** | Largest QFP/BGA IC. Manufacturer logos (Infineon triangle, Renesas diamond, NXP rectangle, ST bee). |
| **External Flash** | SOIC-8/16/TSOP-48 near MCU. Prefixes: S25 (Spansion), MX25 (Macronix), W25 (Winbond), M25/N25 (Micron). |
| **CAN Transceivers** | 8-pin SOIC near harness connector. TJA10xx, MCP25xx, SN65HVDxxx. |
| **EEPROMs** | Small 8-pin packages. 24Cxx (I2C) or 93Cxx (SPI). |
| **Voltage Regulators** | SOT-223, D2PAK near power input. 78xx, LM317, TI TPS, Infineon TLE series. |
| **Crystals** | Small metal-cased near MCU. Frequency marking reveals bus speeds. |

**Phase 3 -- Signal Tracing:**
1. Trace power rails from regulators. Confirm MCU VCC and I/O voltage levels.
2. Use MCU datasheet to identify debug pin locations. Continuity-test to pads/test points.
3. Trace SPI bus: CS/CLK/MOSI/MISO from flash chip to MCU.
4. Trace CAN: harness connector through transceiver to MCU CAN controller pins.
5. Trace UART TX/RX from MCU to test points or unpopulated headers.
6. Build partial schematic showing MCU pinout, debug connections, flash connections, CAN bus path, power rails.

**Phase 4 -- Debug Access:**
1. Try UART first (lowest risk). Sweep baud rates during power-on.
2. Try SWD/JTAG/DAP with appropriate probe. Use JTAGulator for unknown pinouts.
3. Check protection status (RDP level, flash password lock, lifecycle state).
4. Try boot mode if debug is locked (TriCore BSL via CAN, STM32 system bootloader via BOOT0 pin).

**Phase 5 -- Firmware Extraction:**
- Via debug interface, external SPI flash, bootloader, or EEPROM (see protocol sections above).
- Always read twice and verify consistency (diff / md5sum).
- Check for all-zeros or all-0xFF regions indicating protected memory.

**Phase 6 -- Analysis:**
- Load into Ghidra/IDA Pro/Binary Ninja with correct processor architecture and base address.
- Identify vector table / reset handler as entry point.
- Cross-reference MMIO addresses with MCU reference manual.
- Map AUTOSAR BSW, vendor HAL, crypto libraries, UDS handlers.

---

## 3. Automotive-Specific Hardware

### 3.1 Common ECU Architectures

**Infineon TriCore / AURIX:**
- Dominant in European automotive (Bosch, Continental, ZF).
- TC2xx (AURIX 1G): Up to 3 TriCore CPUs. HSM with SHE+ support.
- TC3xx (AURIX 2G): Up to 6 CPUs. EVITA-Full HSM. CAN FD, automotive Ethernet.
- Debug: DAP interface via Lauterbach TRACE32 or iSYSTEM winIDEA.
- Boot mode: CAN-based Bootstrap Loader (BSL). Ground specific pin to enter.

**Renesas RH850:**
- Dominant in Japanese automotive (Denso, Hitachi Astemo).
- RH850/P1x-C: Powertrain with ICU-M HSM. RH850/F1x: Body/gateway. RH850/E2x: ADAS.
- Debug: JTAG, LPD4, LPD1. Lauterbach TRACE32, iSYSTEM, Renesas E2 emulator.
- HSM: ICU-M (dedicated CPU and flash for crypto).

**NXP S32K:**
- S32K1xx: Cortex-M0+/M4F. Entry-level (body, comfort, gateway). Standard SWD.
- S32K3xx: Cortex-M7. HSE with lifecycle-based debug authentication. Secure boot, secure key storage.

**TI Hercules (TMS570 / RM4x):**
- Cortex-R4F/R5F lockstep. ASIL-D / SIL-3 certified.
- Braking, steering, airbag ECUs.

### 3.2 HSM Tiers

| Standard | Crypto | Use Case |
|----------|--------|----------|
| **SHE** | AES-128 CMAC, 11 key slots | Minimum automotive HSM. Symmetric only. |
| **SHE+** | Extended key slots + accelerators | Infineon AURIX HSM implementation. |
| **EVITA Light** | Symmetric only (AES) | Sensors, actuators. |
| **EVITA Medium** | + Hash acceleration | Intra-vehicle ECU communication. |
| **EVITA Full** | + Asymmetric (RSA, ECC) | V2X, external communication. Full trust anchor. |

### 3.3 Secure Boot Chain of Trust

```
Boot ROM (mask ROM, immutable) -- root of trust
  |
  v  [Signature verification]
First-stage bootloader (internal flash)
  |
  v  [Signature verification]
Application firmware
  |
  v  [Integrity check]
Calibration data
```

**Automotive constraint:** CAN bus startup requires ECU functional within ~100ms, limiting crypto verification time. Some architectures offload verification to secure flash devices (Infineon SEMPER Secure NOR) for parallel startup.

**External flash attack surface:** As MCU process nodes shrink, external NOR flash becomes more common. The exposed SPI/QSPI bus is sniffable and injectable. Mitigations: encrypted XIP, authenticated flash, secure NOR with built-in crypto.

---

## 4. Firmware Rehosting and Fuzzing (Tobias Scharnowski)

Scharnowski (CISPA, formerly Ruhr-Universitat Bochum; commercially at Fuzzware.io) has built the leading firmware rehosting toolchain for ARM Cortex-M security testing.

### 4.1 Fuzzware -- MMIO-Model-Based Firmware Fuzzing

**Paper:** "Fuzzware: Using Precise MMIO Modeling for Effective Firmware Fuzzing" (USENIX Security 2022)
**GitHub:** `fuzzware-fuzzer/fuzzware`

**Core insight:** Most MMIO register reads are irrelevant to firmware logic. Instead of emulating every peripheral, Fuzzware uses symbolic execution to derive minimal models of how the firmware actually uses hardware register values, reducing fuzzer input space by up to 95.5%.

**Architecture:**
- **Emulator:** Unicorn Engine (CPU emulation core from QEMU).
- **Fuzzer:** AFL / AFL++ for coverage-guided mutation.
- **Modeling Engine:** angr (binary analysis framework) for dynamic symbolic execution.
- **Pipeline:** `fuzzware-pipeline` orchestrates the continuous modeling-fuzzing loop.

**Pipeline operation:**
1. Fuzzer generates a raw byte stream as input.
2. Emulated firmware MMIO reads consume chunks from the input via access models.
3. Coverage feedback (basic block / edge) returns to AFL++.
4. New MMIO access sites trigger snapshots sent to the angr modeling engine.
5. Modeling engine runs local DSE to classify how the read value flows through firmware.
6. Result: a YAML configuration snippet (MMIO model) injected back into the emulator.

**The five MMIO access model types:**

| Model | Input Cost | Description |
|-------|-----------|-------------|
| **Constant** | 0 bits | Firmware always needs the same value (e.g., "ready" status). |
| **Set** | ~log2(n) bits | One of n constant values needed. Fuzzer picks which. |
| **Identity** | Width of meaningful portion | Value used directly, passed through 1:1. |
| **BitExtract** | Number of used bits | Only specific bit positions matter (bitmask). |
| **Passthrough** | 32 bits (full width) | Fallback when no reduction possible. |

**Key design principle:** Models constrain possible values but never steer execution toward particular branches. They do not prioritize one path over another.

**Results:** 77 firmware images, 19 hardware platforms. 15 previously unknown bugs. 12 CVEs. 100% pass rate on P2IM's 66-unit-test benchmark (first tool to achieve this). Up to 3.25x code coverage vs P2IM in 24-hour campaigns.

### 4.2 Practical Methodology: Raw Binary to Rehosted Instance

**Step 1 -- Identify target MCU and memory map:**
- Determine MCU family (e.g., STM32F103, NXP LPC1768).
- ARM Cortex-M memory map is standardized: Flash at 0x08000000 (STM32) or 0x00000000; SRAM at 0x20000000; Peripherals (MMIO) at 0x40000000-0x5FFFFFFF; System peripherals at 0xE0000000-0xE00FFFFF.
- Source: vendor reference manual. For unknown targets: vector table at offset 0 gives initial SP (word 0) and reset handler (word 1), revealing RAM and Flash base addresses.

**Step 2 -- Create Fuzzware YAML configuration:**
```yaml
firmware_path: firmware.bin
memory_map:
  flash:
    base_addr: 0x08000000
    size: 0x100000
    permissions: r-x
  sram:
    base_addr: 0x20000000
    size: 0x20000
    permissions: rw-
  mmio:
    base_addr: 0x40000000
    size: 0x20000000
    permissions: rw-
entry_point: 0x08000000
```

**Step 3 -- Run Fuzzware pipeline:**
- Emulator traps every MMIO access.
- Pipeline snapshots new MMIO read sites and sends to angr modeling engine.
- Models auto-generated as YAML and merged into configuration.

**Step 4 -- Crash detection and triage:**
- Crashes: invalid memory access, hard faults, assertion failures, configurable error addresses.
- Crashing inputs saved in AFL++ `crashes/` directory.
- Deterministic replay: re-run emulator with same input and config.
- GDB stub attachment for interactive debugging.
- Triage: group by stack trace, root-cause per group.

### 4.3 HALucinator vs Fuzzware

| Aspect | HALucinator (HAL hooking) | Fuzzware (MMIO modeling) |
|--------|--------------------------|--------------------------|
| Abstraction | HAL function calls | Raw MMIO register accesses |
| Setup effort | Identify HAL functions, write handlers per library | Only memory map; models auto-generated |
| Applicability | Needs identifiable HAL; struggles with custom code | Any firmware including bare-metal with no HAL |
| Automation | Semi-automated (handler library grows over time) | Fully automated after initial config |

### 4.4 Successor Tools

**Hoedur (USENIX Security 2023):** Multi-stream inputs -- splits fuzzer input into typed streams per MMIO access site. Up to 5x coverage, known bugs found up to 550x faster. 23 new bugs.

**GDMA (USENIX Security 2025):** Automated DMA rehosting via iterative type overlays. First tool to emulate all samples of the state-of-the-art benchmark. 3x DMA mechanism coverage. 6 new bugs, 6 CVEs.

**FirmWire (NDSS 2022):** Full-system emulator for cellular baseband firmware (Samsung Shannon). 213 firmware images, 2 vendors, 9 phone models. 7 pre-auth memory corruption bugs in LTE/GSM.

### 4.5 Automotive Application: Tesla Wall Connector Worm

**"Pedal to the Bare Metal" -- Black Hat USA 2026 (Scharnowski & Covic, Fuzzware.io)**

- Target: Tesla Universal Wall Connector (ARM Cortex-M4 MCU with secure boot).
- Attack vector: Control Pilot line in charging cable (SWCAN signaling) -- vehicle-to-charger communication.
- Firmware rehosted using Fuzzware-derived techniques: >1,000 inputs/sec vs ~1 every few seconds on hardware.
- Bugs found: signed integer overflow in signature verification causing large stack OOB write + secure boot bypass allowing unsigned code persistence.
- **Worm chain:** Tesla Wall Connector -> Alpine infotainment (Wi-Fi) -> Autel MaxiCharger (Bluetooth) -> ChargePoint Home Flex (Bluetooth). No user interaction after initial plug-in.

**Relevance to OEM testing:** The methodology applies to any ARM Cortex-M automotive embedded system: EVSE controllers, body control modules, sensor fusion MCUs. The SWCAN/Control Pilot vector is accessible through the charging cable.

---

## 5. Secure Boot Bypasses and Hardware Defeats (Dennis Giese)

Giese (PhD student, Northeastern University) specializes in embedded device security with methods directly transferable to automotive ECU testing.

### 5.1 Allwinner FEL Bootrom Bypass

**Core technique:** FEL is a low-level USB protocol handler burned into Allwinner SoC mask ROM. It cannot be patched or disabled. It provides raw memory read/write over USB.

**Entry procedure (Roborock example):**
1. Disassemble device to access mainboard.
2. Locate testpoint TPA 17 on underside of mainboard.
3. Short TPA 17 to GND during power-on -> SoC enters FEL mode.
4. Connect USB OTG port to host computer.

**Exploitation flow:**
1. Use `sunxi-fel` tool to communicate with bootrom over USB.
2. Write custom SPL (Secondary Program Loader) into SRAM and execute.
3. Custom SPL loads a U-Boot that does not enforce signature checks.
4. U-Boot transitions to Fastboot mode over USB.
5. Flash modified partitions via fastboot: toc1 (disables secure boot verification), rootfs (custom OS).
6. Modified boot image disables dm-verity checks.

**This is NOT voltage glitching.** FEL is a designed-in recovery protocol. The security failure is that FEL remains accessible on production devices via physical testpoints.

**Dreame variant:** BOOT_SEL pin instead of TPA 17. Custom breakout PCB designed by Giese connects to debug header. UART root password derived from serial number.

### 5.2 Vendor Countermeasures and Escalation

Giese documents the arms race in his DEF CON 31 and 37C3 talks:
- Secure Boot (bootloader signature verification via eFuse-burned keys)
- SELinux (mandatory access control)
- dm-verity (verified boot for root filesystem)
- LUKS encryption (full disk encryption)
- Locked U-Boot (removed interactive shell, added auth)
- Per-model firmware keys (prevents cross-model reuse)
- Anti-rollback (monotonic version counters in eFuses)

### 5.3 Firmware Downgrade as Secure Boot Bypass

Recurring pattern across Giese's work:
- Newer firmware adds security features (secure boot, dm-verity, LUKS).
- If an older firmware version without protections can be flashed, all protections are removed.
- Vendors counter with anti-rollback mechanisms (eFuse monotonic counters).
- Community response: modified firmware preserving newer version number but restoring permissive behavior.

### 5.4 eMMC/SPI Flash Direct Access

**Methods documented:**
- ISP (In-System Programming): connect directly to eMMC data lines on PCB.
- Desoldering: remove eMMC chip, read with external programmer.
- eMMC data line shorting: briefly short under BGA to force boot failure, SoC falls back to bootrom/FEL mode.
- SPI flash dumping: dump NOR flash contents directly for firmware acquisition.

### 5.5 Ecovacs BLE Takeover (DEF CON 32, 2024)

With Braelynn Luedtke:
- Any smartphone within ~130m could connect to Ecovacs robots without authentication.
- Camera and microphone activation with no visible indicator.
- Static encryption keys shared across devices (not per-device).
- Warning sound tampering possible by altering locally stored audio files.

### 5.6 Automotive Threat Model Relevance

Giese's methodology maps to automotive ECU testing:
- **Bootrom recovery protocols** -> Automotive MCUs have analogous boot modes (TriCore BSL, STM32 system bootloader) that may persist in production.
- **FEL-equivalent attacks** -> Test whether production ECUs have accessible bootrom modes via testpoints.
- **Firmware downgrade** -> Test anti-rollback enforcement across ECU firmware versions.
- **Flash direct access** -> Test whether SPI/eMMC contents can be read/modified when debug ports are locked.

**Key conference talks:** 34C3 (2017), DEF CON 26 (2018), DEF CON 29 (2021), DEF CON 31 (2023), 37C3 (2023), DEF CON 32 (2024).
**Primary sources:** dontvacuum.me/talks/, builder.dontvacuum.me, github.com/dgiese/dustcloud.

---

## 6. RFID/NFC Wireless Security (Christian Herrmann)

Herrmann ("Iceman") is co-founder of the RFID Research Group and primary maintainer of the Proxmark3 Iceman fork (`github.com/RfidResearchGroup/proxmark3`), the de facto standard for RFID security assessment.

**Scope note:** Herrmann's work is narrowly focused on RFID/NFC and physical access control. He does not work in BLE, sub-GHz, SDR, or automotive wireless domains. His methodologies are relevant to automotive through immobilizer transponders and NFC-based keyless entry.

### 6.1 MIFARE Classic Attack Chain (Crypto-1 Weaknesses)

**Darkside Attack (no known key required):**
- Exploits leaked NACK responses and weak PRNG in Crypto-1.
- Tag checks parity bits of encrypted {Nr} and {Ar} BEFORE verifying Ar correctness.
- Wrong parity = silence. Correct parity + wrong Ar = encrypted 4-bit NACK (0x5).
- XOR known plaintext 0x5 with encrypted NACK to recover 4 keystream bits per attempt.
- Crypto-1 uses 48-bit LFSR; recovered keystream constrains LFSR state.
- Command: `hf mf darkside`. Slow (minutes to hours) but needs zero prior knowledge.

**Nested Attack (one known key required):**
- Exploits weak PRNG (predictable nonce generation) in standard MIFARE Classic.
- Authenticated with known key, second auth to different sector leaks info through parity bits.
- First three parity bits reuse keystream from nonce encryption.
- Command: `hf mf nested`. Fast (seconds per key).

**Hardnested Attack (for EV1 / hardened PRNG cards):**
- Targets MIFARE Classic EV1 with truly random nonce generator.
- Still Crypto-1 cipher, algebraic weakness remains.
- Collects ~2000 nonces, applies statistical attacks on LFSR state space.
- Command: `hf mf hardnested`. Slower (minutes to hours per key).

**Static Nested Attack (FM11RF08S):**
- Targets cards with static nonce (not random). Philippe Teuwen (2024, IACR ePrint 2024/1275) documented FM11RF08S hardware backdoor.
- Command: `hf mf staticnested`.

**Autopwn orchestration (`hf mf autopwn`):**
- Automated chain: dictionary -> darkside -> nested/hardnested/staticnested.
- Decision logic: weak PRNG -> nested; hard PRNG -> hardnested; static nonce -> staticnested.

### 6.2 HID iCLASS Attacks

**LOCLASS attack (Garcia et al., WOOT 2011; implemented by Herrmann):**
- iCLASS uses single DES with proprietary key diversification function 'hash0'.
- Per-card key derived from installation master key + card serial number (CSN).
- hash0 is not one-way; inverse computable with ~4 candidate pre-images.
- ONE master key exists across all readers in an installation.
- `hf iclass sim --type 2`: online phase (simulates malicious CSN values to reader).
- `hf iclass loclass`: offline phase (processes captured MAC file to recover custom key).

**iCLASS SE/SEOS downgrade attack:**
- HID readers in migration mode accept multiple credential technologies simultaneously.
- Attack: read PACS payload from high-security SIO credential, re-encode as legacy format (standard iCLASS or 125 kHz).
- Reader accepts legacy format; SIO payload itself is not compromised.
- HID acknowledged; recommended mitigation: disable legacy credential technologies.

### 6.3 EEPROM Tear-Off Attacks (with Philippe Teuwen)

**"EEPROM: It Will All End in Tears" (SSTIC 2021):**
- Interrupting an EEPROM write/erase (yanking tag from reader field at precise moment) corrupts security-critical data predictably.
- EEPROM write is multi-step: write to shadow word, then erase active word. Tear during transition leaves partial state.
- Individual bits end at intermediate charge levels (e.g., 45% +/- 6%).
- Three new attacks on three RFID tag families.
- CVE-2021-33881: bypassing monotonic counter protection on NXP MIFARE Ultralight/NTAG.

**Proxmark3 tear-off tooling:**
- `hw tearoff`: generic hook for next supporting command.
- `hf iclass tear` / `hf iclass blacktears`: automated tear-off on iCLASS blocks.

### 6.4 SEOS Protocol Dismantling (Black Hat Asia 2025)

- First open-source implementation of HID SEOS communication protocol over RFID.
- Co-presented with Adam Foster.
- Proxmark3 v4.21128 added `hf seos write` and `hf seos sim` commands.

### 6.5 Automotive Relevance

- **Immobilizer transponders:** Some use Hitag, Megamos Crypto supported by Proxmark3. Iceman fork includes Hitag2 support.
- **NFC relay attacks:** The PACS relay methodology (MQTT bridge, internet LF relay) directly applies to NFC-based automotive keyless entry. IOActive demonstrated Tesla relay attack using Proxmark3 RDV4.
- **EEPROM tear-off concepts** could apply to automotive RFID transponders (not yet published).

### 6.6 RFID Assessment Workflow

1. **Identification:** `hf search` + `lf search` -- determine card technology.
2. **Classification:** HF vs LF, specific chip type.
3. **Attack selection:**
   - LF (EM410x, HID Prox): direct clone, no crypto.
   - MIFARE Classic: autopwn chain.
   - iCLASS Standard: LOCLASS.
   - iCLASS Elite: CSN spoofing + elite key recovery.
   - iCLASS SE/SEOS: downgrade if reader in migration mode, or relay.
   - DESFire: default key checks, deployment misconfiguration analysis.
4. **Key recovery / credential extraction.**
5. **Clone to magic card or emulate via Proxmark3.**
6. **Validate against target reader.**

---

## 7. Bluetooth Security Research

Bluetooth is the most pervasive short-range wireless interface in modern vehicles, used for handsfree calling, audio streaming, phone-as-a-key, diagnostics over BLE, TPMS, and OBD-II dongles. Unlike CAN or Ethernet, the BT attack surface is reachable from outside the vehicle without physical access.

### 7.1 Protocol-Level Attacks (Daniele Antonioli)

Antonioli (EURECOM, now Politecnico di Torino) has published the definitive series of protocol-level Bluetooth vulnerabilities, each exploiting flaws in the Bluetooth specification itself rather than a specific vendor implementation.

#### KNOB Attack — Key Negotiation of Bluetooth (CVE-2019-9506)

**Publication:** USENIX Security 2019

**Core flaw:** BR/EDR key negotiation uses LMP_accepted to agree on encryption key entropy. An active MitM during negotiation can force both endpoints to accept a 1-byte (8-bit) entropy key by manipulating LMP_encryption_key_size_req packets. The spec allowed entropy as low as 1 byte with no authenticated integrity check on the negotiation.

**Attack chain:**
1. Jam the existing connection during LMP negotiation (requires overlapping on the same frequency hop sequence).
2. Relay LMP packets between target and victim while rewriting LMP_encryption_key_size_req to request entropy = 1.
3. Both sides accept (the spec mandated no minimum above 1).
4. Brute-force the resulting 1-byte key (256 possibilities) in real time.
5. Decrypt and inject traffic on the established link.

**Scope:** Every Bluetooth BR/EDR device running BT 1.0 through 5.1 was vulnerable. The Bluetooth SIG issued an erratum mandating minimum 7-byte entropy.

**Automotive relevance:** Directly affects handsfree calling, A2DP streaming, and any BR/EDR profile used by IVI systems.

#### BIAS Attack — Bluetooth Impersonation AttackS (CVE-2020-10135)

**Publication:** IEEE S&P 2020

**Core flaw:** After two devices have previously paired (share a long-term link key), the authentication procedure during reconnection can be bypassed. The attacker impersonates one device to the other without possessing the link key.

**Attack chain:**
1. Capture the BD_ADDR of both paired devices (passive sniffing or from prior KNOB capture).
2. Spoof the BD_ADDR of device A.
3. Initiate connection to device B, requesting role switch to become the verifier (not the claimant) in the legacy authentication procedure.
4. Exploit: the spec did not mandate mutual authentication. If the responder accepts a role switch, the attacker never proves possession of the link key.
5. Alternatively, downgrade Secure Connections to legacy authentication where the role-switch bypass works.
6. Result: full impersonation of a paired device.

**Combined with KNOB:** Antonioli demonstrated KNOB + BIAS chained: impersonate a device (BIAS), then force weak encryption (KNOB), then decrypt all traffic.

#### BLUFFS Attack (CVE-2023-24023)

**Publication:** ACM CCS 2023

**Core flaw:** Session key derivation in BT 4.2–5.4 reuses nonces and allows an attacker to force a short, static session key across sessions.

**Attack chain:**
1. Active MitM during the session key derivation phase of Secure Connections.
2. Manipulate the AU_RAND nonces exchanged during LMP authentication to be attacker-controlled.
3. Force both sides to derive a predictable, low-entropy session key.
4. The same session key can be forced across reconnections, enabling persistent decryption.
5. Affects both BR/EDR and BLE Secure Connections modes.

**Impact:** 6 distinct attack variants. Affects all devices supporting BT 4.2 through 5.4. Bluetooth SIG issued revised key derivation guidance.

#### Automotive Vehicle Testing (WOOT 2022)

**Publication:** Antonioli & Payer, "Attacks on Wireless Coexistence," USENIX WOOT 2022 — first systematic study of protocol-level BT threats against production vehicles.

**Test targets:** 5 IVI head units (Kia, Toyota) + 3 complete vehicles (Suzuki, Skoda).

**Result: ALL tested units were vulnerable to KNOB + BIAS.** No vendor had implemented the Bluetooth SIG's entropy floor erratum. The paired phone could be impersonated to the IVI, and traffic decrypted.

#### BlueToolkit (DEF CON 32 / WOOT 2025)

Antonioli's automated BT vulnerability scanner, designed for reproducing known attacks against production devices.

**Findings:** 64 new vulnerabilities across 22 modern car models from 14 manufacturers including Audi, BMW, Honda, Hyundai, Mercedes-Benz, Tesla, Toyota, and Volkswagen.

**Tool architecture:** Python framework that orchestrates known BT attack chains (KNOB, BIAS, BLUFFS, BrakTooth, etc.) against a target device. Requires an Ubertooth One or compatible SDR for active injection attacks.

### 7.2 Baseband Firmware Fuzzing (ASSET Research Group, SUTD)

The ASSET Research Group at Singapore University of Technology and Design (led by Sudipta Chattopadhyay, with Matheus Garbelini as primary researcher) produced the two largest-scale Bluetooth vulnerability disclosures to date.

#### BrakTooth — Bluetooth Classic LMP/Baseband Fuzzing

**Publication:** 2021 disclosure, 16–18 vulnerabilities across 13 Bluetooth chipsets from 11 vendors.

**Fuzzing methodology:**
1. **Hardware platform:** ESP-WROVER-KIT (ESP32-based) as the fuzzing transmitter. The ESP32's Bluetooth controller firmware was patched to send malformed LMP packets that the standard stack would never generate.
2. **Target LMP state machine:** The fuzzer targeted specific LMP procedures — connection setup, feature exchange, SCO link setup, encryption negotiation, role switch.
3. **Mutation strategy:** Systematically malformed LMP PDU fields — invalid lengths, truncated packets, out-of-sequence PDUs, unexpected LMP opcodes during specific states.
4. **Monitoring:** Target device response monitored via HCI logs and crash detection (device disappearing from scan, watchdog resets).

**Key CVEs with automotive chip overlap:**
| CVE | Chip | Vendor | Impact | Automotive Relevance |
|-----|------|--------|--------|---------------------|
| CVE-2021-28139 | ESP32 | Espressif | RCE via malformed LMP | Aftermarket OBD-II dongles, TPMS sensors |
| CVE-2021-30348 | Snapdragon (WCN3990/WCN6856) | Qualcomm | Crash/DoS | Android Auto head units, telematics |
| CVE-2021-34145–34148 | CYW20735B1 | Infineon/Cypress | Multiple DoS | IVI systems (Cypress chips in many IVIs) |
| CVE-2021-34149 | CC2564C | Texas Instruments | Crash via truncated SCO | OBD-II adapters, older IVI modules |

**Reproduction setup (Windows):**
1. ESP-WROVER-KIT dev board (~$20).
2. Flash custom firmware from the BrakTooth repository.
3. Python control script sends fuzzing commands over UART to the ESP32.
4. Target BT device within radio range.
5. Monitor for crash/reset of target.

#### SweynTooth — BLE Stack Fuzzing

**Publication:** USENIX ATC 2020. 12 BLE vulnerabilities across 7 SoC vendors.

**Affected vendors:** Texas Instruments (CC2640R2), NXP (KW41Z), Cypress (PSoC6 BLE), Dialog Semiconductor (DA14680), Microchip (ATSAMB11), STMicroelectronics (BlueNRG-2), Telink (TLSR8258).

**Fuzzing approach:**
1. Same ESP32-based platform as BrakTooth but targeting BLE Link Layer (LL) PDUs rather than BR/EDR LMP.
2. Malformed LL_LENGTH_REQ, LL_FEATURE_REQ during connection setup.
3. Oversized L2CAP fragments, truncated ATT PDUs.
4. Targeted the pairing process: malformed SMP packets during Just Works/Numeric Comparison.

**Key vulnerability classes:**
- **Truncated L2CAP:** Crash by sending L2CAP PDU with length field larger than actual payload (heap over-read on target).
- **Zero-LTK install:** Force pairing to complete with an all-zero Long Term Key, then decrypt all subsequent BLE traffic.
- **Sequential ATT deadlock:** Specific sequence of ATT requests causes BLE stack to enter unrecoverable state.

**Automotive relevance:** BLE is used for phone-as-a-key (PaaK) systems, TPMS sensors, OBD-II BLE adapters, and some IVI connectivity. SoCs from TI and NXP are common in automotive BLE applications.

### 7.3 BLE Link-Layer Relay Attacks (Sultan Qasim Khan, NCC Group)

**Publication:** Hardwear.io NL 2022. Demonstrated a practical BLE relay attack against Tesla Model 3/Y phone-as-a-key.

**Core insight:** BLE relay attacks are well-known at the GATT (application) layer, where apps can detect added latency. Khan's attack operates at the link layer, relaying encrypted LL PDUs without decryption. Because the relay is below the encryption boundary, it is invisible to the application and adds only ~8ms of latency — well within BLE timing tolerances.

**Attack chain:**
1. **Relay device A** (near the target vehicle) runs a BLE peripheral that mimics the vehicle's advertising behavior.
2. **Relay device B** (near the owner's phone) initiates a BLE connection to the phone using the vehicle's identity.
3. LL PDUs are tunneled between the two relays over a secondary channel (WiFi, LTE, second BLE link).
4. The phone's BLE stack believes it is communicating with the vehicle. The vehicle's BLE stack believes it is communicating with the phone.
5. Encrypted link-layer PDUs pass through unchanged — no key material needed.
6. Vehicle unlocks and allows drive-away.

**Hardware:** Two Linux laptops with BLE adapters, or two Raspberry Pi 4 units. No specialized RF hardware required.

**Latency budget:** BLE connection intervals are typically 15–30ms. The relay adds ~8ms. Total round-trip stays within the spec-allowed supervision timeout.

**Defenses:** UWB ranging (requires hardware addition), BLE channel-sounding (BT 6.0 feature), user-initiated confirmation step. Simple RSSI thresholds are insufficient due to environmental variation.

**No CVE assigned.** Tesla's position: phone-as-a-key is a convenience feature; PIN-to-drive is the recommended mitigation.

### 7.4 BLE Firmware Exploitation (Xeno & Veronica Kovah, Dark Mentor LLC)

The Kovahs bring firmware exploitation techniques from their earlier UEFI/SecureBoot research (MITRE, LegbaCore — Thunderstrike 2, Apple T2/M1 exploits) into the BLE domain.

#### Veronica Kovah — BLE Chip RCE (Black Hat USA 2020)

**Target chips and CVEs:**
| CVE | Chip | Vendor | Vulnerability |
|-----|------|--------|--------------|
| CVE-2020-15531 | EFR32 (Blue Gecko) | Silicon Labs | RCE via malformed BLE advertising packets. Heap overflow in advertising data parsing allows code execution on the BLE controller. |
| CVE-2019-15948 | CC256x / CC2564C | Texas Instruments | RCE in BLE stack. Memory corruption triggered by specific BLE packet sequences during connection establishment. |

**Methodology:**
1. Firmware extraction from target BLE chips (JTAG/SWD for Silicon Labs EFR32, flash dumping for TI CC256x).
2. Static analysis in Ghidra — map BLE HCI command handlers and LL packet parsers.
3. Identify input-dependent memory operations (memcpy with length from packet field, no bounds check).
4. Craft OTA BLE packets that trigger the overflow.
5. Achieve code execution on the BLE controller — separate from the main application processor.

**Automotive context:** Silicon Labs EFR32 and TI CC256x are used in automotive BLE applications (key fobs, TPMS, tire pressure monitoring dongles). RCE on the BLE controller chip can be a pivot point: if the BLE chip shares a bus (UART, SPI) with the main MCU, controller compromise can lead to host compromise.

#### Xeno Kovah — Blue2thprinting

**Tool:** Blue2thprinting — Bluetooth reconnaissance and fingerprinting framework.

**Purpose:** Passive and active enumeration of Bluetooth devices in a target environment. Captures BD_ADDR, device class, supported profiles, LMP version/subversion, manufacturer, and firmware version from BLE advertising data and SDP queries.

**Automotive application:** Drive-by enumeration of a vehicle's BT stack to identify the exact chipset and firmware version before selecting an appropriate attack chain (BrakTooth variant, KNOB/BIAS, specific firmware CVE).

**Xeno's Realtek RE work:** Reverse engineering of Realtek RTL8761B BT controller firmware — common in USB BT adapters and some automotive aftermarket units. Documented firmware structure, HCI vendor command interface, and patch RAM mechanism.

### 7.5 Broadcom/Cypress Firmware Analysis (Jiska Classen, SEEMOO/TU Darmstadt)

Classen's research group produced the primary tooling for Broadcom/Cypress Bluetooth firmware modification and fuzzing.

#### InternalBlue — Bluetooth Firmware Patching Framework

**Publication:** MobiSys 2019

**Architecture:**
- Python-based framework that communicates with Broadcom/Cypress BT chips through the HCI vendor command interface.
- Exploits the "Patchram" mechanism: Broadcom/Cypress BT controllers have a hardware feature that allows runtime patching of ROM firmware by redirecting execution at specific addresses to RAM patches.
- InternalBlue can read/write BT controller RAM, set breakpoints, hook functions, and inject custom code — all through the host's HCI interface (no JTAG required).

**Supported chips:** Broadcom BCM4335–BCM4389, Cypress CYW20735, CYW20819. Limited to Broadcom/Cypress architecture.

**Attack capabilities:**
1. **LMP monitoring:** Capture raw LMP packets that are normally filtered by the controller before reaching the host.
2. **Packet injection:** Inject arbitrary LMP/LL packets from the controller.
3. **Firmware function hooking:** Redirect BT stack functions to custom handlers in RAM.
4. **Crypto interception:** Hook encryption functions to capture keys or bypass encryption.

**Automotive relevance:** Broadcom/Cypress combo WiFi+BT chips (BCM4356, BCM4359, CYW89459) are extremely common in automotive IVI systems (used by Harman, Continental, Bosch). InternalBlue on a compromised IVI could monitor all BT traffic or inject packets.

#### Frankenstein — BT Firmware Emulation for Fuzzing

**Publication:** USENIX Security 2020

**Concept:** Emulate Broadcom BT controller firmware in a Linux user-space process. Enables fuzzing the BT firmware with sanitizers (ASan, MSan) and coverage-guided feedback without needing physical hardware in the loop.

**Discovered CVEs:**
| CVE | Description |
|-----|-------------|
| CVE-2019-11516 | Heap overflow in Broadcom BT firmware WLAN coexistence handler |
| CVE-2019-13916 | Use-after-free in BT firmware ACL handling |
| CVE-2019-18614 | Heap buffer overflow in BT firmware during LMP feature response parsing |

**Methodology:**
1. Extract firmware from a Broadcom BT chip (via InternalBlue RAM dump or flash read).
2. Identify hardware MMIO regions and stub them in the emulator.
3. Compile firmware functions as a Linux shared library using a custom linker script.
4. Attach AFL/libFuzzer to the emulated packet-parsing entry points.
5. Crashes in the emulator correspond to crashes on real hardware.

#### Spectra — WiFi-BT Coexistence Attack

**Publication:** Black Hat USA 2020

**Core insight:** Broadcom/Cypress combo chips share physical memory between the WiFi and BT firmware. The coexistence interface (a shared memory region for coordinating spectrum access) has no access control.

**Attack:** Achieve code execution on one radio (e.g., WiFi via a known WiFi firmware exploit), then pivot to the other radio (BT) through the shared memory region. Demonstrated WiFi→BT and BT→WiFi code execution escalation.

**Automotive IVI threat:** A WiFi exploit against an IVI's combo chip could pivot to compromise the BT controller, gaining access to all paired phone data, HFP audio, and potentially phone-as-a-key BLE sessions.

### 7.6 BlueBorne — Cross-Platform Zero-Click BT RCE (Armis, 2017)

**Scope:** 8 zero-day vulnerabilities across Android, iOS, Windows, and Linux Bluetooth implementations. ~5.3 billion devices affected.

**Key CVE for automotive Linux IVI:**

**CVE-2017-1000251 — Linux Kernel L2CAP RCE:**
- Stack buffer overflow in `l2cap_parse_conf_rsp()` in the Linux kernel's Bluetooth subsystem.
- Triggered by a malformed L2CAP configuration response packet.
- No pairing or authentication required — the attacker needs only the target's BD_ADDR (obtainable from BT scanning).
- Zero-click: no user interaction. The BT stack processes incoming L2CAP packets automatically.
- Achieved full kernel code execution on Linux.

**Attack requirements:**
1. Target device must have BT enabled and discoverable (or attacker knows BD_ADDR).
2. Attacker sends crafted L2CAP packets.
3. No pairing, no user interaction, no visibility required (BD_ADDR can be brute-forced for known OUI prefixes).

**Automotive impact:** Linux-based IVI systems (Android Automotive, AGL, custom Yocto builds) running unpatched kernels were directly vulnerable. Since the IVI's BT is always on and discoverable for phone pairing, the attack surface is persistently exposed.

**Android CVEs (CVE-2017-0781, CVE-2017-0782):** BNEP and PAN heap overflow bugs in Android's Bluetooth stack — also relevant to Android Auto head units.

### 7.7 BLE Sniffing and Crypto Attacks (Mike Ryan)

**Publication:** "Bluetooth: With Low Energy Comes Low Security," USENIX WOOT 2013.

**Ubertooth BLE sniffing:**
- Ubertooth One: open-source 2.4 GHz SDR designed for Bluetooth research.
- Captures raw BLE advertising and data channel packets.
- Can follow BLE connections by capturing the connection initiation (CONNECT_IND) and tracking the hop sequence.

**crackle — BLE Legacy Pairing Key Recovery:**
- Tool that brute-forces the BLE 4.0/4.1 Temporary Key (TK) used in legacy "Just Works" and "6-digit passkey" pairing.
- Just Works: TK = 0. No brute-force needed — passively sniff the pairing exchange and derive the Short Term Key (STK) and Long Term Key (LTK).
- 6-digit passkey: TK = 000000–999999. Brute-force the 1 million possibilities against the captured pairing exchange. Completes in seconds.
- Once TK is recovered, STK and LTK are derived. All subsequent encrypted traffic on that link can be decrypted.

**Limitation:** Only works against BLE 4.0/4.1 legacy pairing. BLE 4.2+ Secure Connections uses ECDH key exchange, making passive sniffing insufficient.

**Automotive application:** Many BLE accessories (OBD-II dongles, TPMS monitors, aftermarket PaaK retrofits) still use legacy Just Works pairing for simplicity. crackle can recover the LTK from a captured pairing exchange and decrypt all subsequent BLE traffic to/from the device.

### 7.8 BLE Hijacking and Multi-Protocol Analysis (Damien Cauquil, Virtualabs/Quarkslab)

#### btlejack — BLE Connection Hijacking

**Publication:** DEF CON 26 (2018)

**Hardware:** 1–3 BBC micro:bit boards (nRF51822-based, ~$15 each). One micro:bit can sniff a single advertising channel; three cover all three channels for reliable connection capture.

**Capabilities:**
1. **Sniff existing BLE connections:** Capture CONNECT_IND, derive hop increment and channel map, follow the connection across channels.
2. **Jam and hijack:** Jam the master's transmissions on the current data channel, causing the slave to lose sync with the legitimate master. The attacker then takes over as the new master, inheriting the connection parameters.
3. **Man-in-the-middle:** Relay packets between master and slave while inspecting or modifying traffic.

**Limitation:** Hijacking works against unencrypted connections or connections where the attacker has the LTK (from crackle or key extraction). Encrypted connections with unknown keys can be jammed but not hijacked transparently.

#### WHAD — Wireless Hacking and Auditing Daemon

**Publication:** DEF CON 32 (2024)

**Architecture:** Multi-protocol wireless hacking framework supporting BLE, Bluetooth Classic, ZigBee, and proprietary 2.4 GHz protocols through a unified Python API.

**Supported hardware:** Ubertooth One, HackRF One, nRF52840 dongles, Yard Stick One, TP-Link Archer T2U (RTL8812AU), micro:bit.

**Capabilities:**
- Protocol-agnostic packet capture and injection.
- BLE GATT exploration, characteristic read/write/notification.
- BLE connection hijacking (similar to btlejack but integrated into a larger framework).
- ZigBee network discovery and injection.
- Replay and fuzzing across protocols.

### 7.9 Automotive Bluetooth Chip Overlap Analysis

Modern vehicles use a concentrated set of Bluetooth chipsets. Understanding which chips are in which vehicles maps directly to which attacks apply:

| Chipset Family | Typical Vehicle Use | Applicable Attacks |
|---------------|--------------------|--------------------|
| Broadcom/Cypress BCM4356/59, CYW89459 | IVI (Harman, Continental, Bosch head units) | InternalBlue, Spectra, Frankenstein CVEs, BlueBorne (Linux), BrakTooth (CYW20735) |
| Qualcomm WCN3990/WCN6856 | Android Auto IVI, telematics | BrakTooth, KNOB/BIAS/BLUFFS |
| TI CC2564C/CC2640R2 | BLE key fobs, TPMS, OBD-II dongles | BrakTooth (CC2564C), SweynTooth (CC2640R2), Kovah RCE (CC256x) |
| Silicon Labs EFR32 | PaaK BLE modules, tire pressure sensors | Kovah RCE (CVE-2020-15531), SweynTooth |
| NXP KW41Z/KW36 | BLE automotive modules | SweynTooth |
| Intel AX200/AX201 | Some IVI systems | KNOB/BIAS/BLUFFS, BlueBorne (Linux host) |
| Infineon/Cypress CYW20735B1 | Automotive BLE modules | BrakTooth (CVE-2021-34145–34148) |

### 7.10 Bluetooth Assessment Workflow

**Phase 1 — Reconnaissance:**
1. Blue2thprinting or `hcitool scan` / `hcitool lescan` to enumerate BT/BLE devices.
2. Capture BD_ADDR, device class, LMP version, manufacturer, BLE advertising data.
3. SDP query (BR/EDR) to enumerate supported profiles (HFP, A2DP, PAN, SPP, etc.).
4. BLE GATT enumeration to map services and characteristics.
5. Cross-reference chipset against known vulnerability database (BrakTooth, SweynTooth, etc.).

**Phase 2 — Protocol-Level Testing:**
1. KNOB test: attempt connection with entropy negotiation monitoring. Check if target accepts 1-byte entropy.
2. BIAS test: attempt reconnection with role-switch bypass. Check if target performs mutual authentication.
3. BLUFFS test: monitor session key derivation for nonce reuse.
4. Use BlueToolkit for automated scanning of known protocol-level vulnerabilities.

**Phase 3 — BLE-Specific Testing:**
1. Capture BLE pairing exchange with Ubertooth One.
2. Run crackle against captured pairing to recover TK/LTK (legacy pairing only).
3. If PaaK system: test BLE relay attack with two BLE adapters.
4. Enumerate GATT characteristics for writable handles, check for unauthenticated writes.
5. btlejack: attempt connection hijacking on unencrypted or LTK-known connections.

**Phase 4 — Firmware-Level Testing:**
1. Identify BT chipset (from FCC filings, teardown, or BLE advertising data).
2. If Broadcom/Cypress: deploy InternalBlue for LMP monitoring and firmware inspection.
3. Extract firmware (JTAG/SWD for the BT controller, or InternalBlue RAM dump).
4. Static analysis in Ghidra — focus on HCI command handlers, LMP/LL parsers, SMP handlers.
5. Fuzz with BrakTooth methodology (ESP-WROVER-KIT) or Frankenstein emulator.

**Phase 5 — Automotive Integration Testing:**
1. Test IVI BT behavior when paired phone is impersonated (BIAS).
2. Test PaaK relay resistance — measure if vehicle enforces timing bounds.
3. Test BT-WiFi coexistence boundary on combo chips (Spectra-class attacks).
4. Map BT controller to host communication bus (UART/SPI/SDIO) for lateral movement assessment.
5. Test what vehicle functions are accessible via BT profiles (OBD-II over SPP, steering wheel controls via HID, contact sync via PBAP).

### 7.11 Bluetooth-Specific Hardware Tools

| Tool | Purpose | Approximate Cost |
|------|---------|-----------------|
| Ubertooth One | BLE sniffing, BT spectrum analysis, raw packet capture | $120 |
| ESP-WROVER-KIT | BrakTooth/SweynTooth fuzzing platform | $20 |
| nRF52840 Dongle | BLE sniffing, WHAD, Zephyr-based BLE testing | $10 |
| BBC micro:bit (x3) | btlejack BLE connection hijacking | $15 each |
| Raspberry Pi 4 (x2) | BLE relay attack (Khan methodology) | $35 each |
| HackRF One | Wideband 2.4 GHz analysis, WHAD backend | $350 |
| Sena UD100-G03 (Class 1 BT adapter) | Extended-range BR/EDR operations | $40 |

---

## 8. CAN Bus and Automotive Protocol Research (Willem Melching)

Melching (founder of I CAN Hack, former Head of openpilot at comma.ai, 3x DEF CON Car Hacking Village Black Badge winner) has produced the most detailed publicly documented automotive ECU attack chains.

### 8.1 CAN Bus Reverse Engineering Methodology

**Step 1 -- Physical connection and capture:**
- Hardware: comma.ai panda (primary), CANtact, Vector, Peak, SocketCAN.
- OBD-II port exposes gateway-accessible bus(es). Deeper buses require physical access behind interior panels.

**Step 2 -- Network topology discovery:**
- Modern cars: multiple CAN buses (vehicle, radar, comfort) connected through gateway ECU.
- Gateway blocks some protocols (e.g., CCP addresses blocked on VW Golf but not KWP2000/UDS).

**Step 3 -- Signal identification:**
- Record drives with deliberate, varied actions (enable LKAS/ACC, full steering range, vary speed).
- Load into Cabana (`github.com/commaai/cabana`) for bit-level heatmap analysis.
- Look for: counters (incrementing values), checksums, state changes correlating with physical events.
- Safety-critical (steering torque, brake pressure, wheel speed) vs comfort (window, mirror, climate) messages typically on separate buses.

**Step 4 -- DBC file creation:**
- Map signals to DBC format with physical units and scaling.
- Use opendbc preprocessor (`github.com/commaai/opendbc`) for manufacturer-family commonality.
- Validate against recorded drives.

**Step 5 -- Achieving vehicle control:**
- Pre-SecOC: inject properly formatted CAN messages with correct IDs, counters, checksums. CAN has no source authentication.
- FlexRay vehicles: requires FPGA-based MITM hardware due to TDMA scheduling.
- SecOC vehicles: must extract per-vehicle signing keys first.

### 8.2 VW Golf Mk6 EPS -- Complete ECU Exploitation (4-Part Blog Series)

**Target:** Electric Power Steering module, 2010 VW Golf Mk6 (PQ35 platform).

**Part 1 -- Diagnostics discovery:**
- Key finding: VW uses proprietary **TP 2.0 transport layer**, NOT standard UDS/KWP2000 over ISO-TP.
- Built Python implementation of TP 2.0.

**Part 2 -- Password brute force:**
- Seed/key mechanism: **key = seed + password** (4 bytes). Trivially weak.
- Brute-force script found two valid passwords in hours.
- Entered diagnostic session: KWP2000 request 0x10 0x89 over channel to module 0x9.

**Part 3 -- CAN message parsing:**
- Parsed CAN message handling code in Ghidra to locate global variables.
- Found diagnostic handler by searching decompiled code for invalid-key error return code.
- Identified Security Access handler (0x27).

**Part 4 -- Bootloader extraction and flashing:**
- Extracted bootloader using **CCP (CAN Calibration Protocol)**.
- Key finding: **No passwords needed to enter programming mode** in the bootloader.
- Located KWP2000 flash handler by searching for return code 0x41 (improperDownloadType) in Ghidra.
- **Critical constraint:** CCP dump requires direct connection to EPS; OBD-II port gateway blocks CCP addresses.

**Tools:** `github.com/I-CAN-hack/pq-flasher` (TP 2.0 module, KWP2000 module, dump/patch/flash scripts).

### 8.3 Audi Q8 FlexRay Man-in-the-Middle (FPGA)

**Challenge:** FlexRay uses time-division multiplexed scheduling. Cannot inject arbitrary frames like CAN. Must alter bits while frames are still on the wire.

**Solution:** FPGA-based proxy implementing FlexRay PHY in VHDL.
- Custom board: FPGA + 4 FlexRay transceivers + 4 CAN transceivers.
- Proxy sits between EPS and rest of car, intercepting/modifying every frame.
- Python script reads joystick; panda sends CAN to FPGA, which overwrites appropriate FlexRay bits.
- **Result:** Successful joystick steering control of Audi Q8.

**Tools:** `github.com/I-CAN-hack/flexray-interceptor` (FPGA VHDL), Saleae FlexRay decoder plugin.

### 8.4 Toyota RAV4 Prime SecOC Key Extraction (2022-2024)

The most significant publicly documented automotive security research chain. Presented at Hardwear.io USA 2024, ScapyCon 24, Black Hat USA 2024.

**Background:** Toyota SecOC (Secure Onboard Communication, AUTOSAR standard) adds 128-bit AES CMAC to CAN messages. Blocks third-party injection.

**The attack chain:**

**Step 1 -- Voltage glitching the RH850 MCU:**
- Toyota EPS contains Renesas RH850/P1M-E with serial programmer access disabled.
- Built crowbar circuit driven by Raspberry Pi Pico with fast FETs.
- **Dual-core challenge:** RH850 has checker core verifying main core cycle-by-cycle. If only one core glitched, they desync and MCU resets. **Both VCL pins must be glitched together.**
- After ~1 day searching for parameters, successfully dumped entire firmware.
- Later repeated with ChipWhisperer Husky on RH850/F1KM-S1 variant (UART trigger for easier timing).

**Step 2 -- Bootloader reverse engineering:**
- Firmware dump loaded into Ghidra; bootloader RE to understand ECU update procedure.

**Step 3 -- Shellcode upload:**
- Bootloader **did not validate OEM signature** on update payloads.
- Uploaded custom shellcode through standard diagnostic (flashing) interface.

**Step 4 -- Key extraction over CAN:**
- Shellcode pulled SecOC keys from RAM and sent them back over CAN bus.
- **This step requires no physical access** -- entirely over CAN using diagnostic commands.

**Root causes:**
1. Debug interface vulnerable to power glitching (programmer-disabled check bypassable).
2. Flashing process did not verify OEM signature on update payloads.
3. SecOC keys stored in RAM accessible to code running in bootloader context.

**Key properties:**
- SecOC key is unique per vehicle.
- Fault injection needed once to dump firmware; CAN-based extraction (steps 3-4) repeatable per vehicle once bootloader exploit is known.
- Confirmed on 2021-2023 RAV4 Prime, 2021 Sienna LE. 2024+ and HSM-equipped vehicles not known vulnerable.

**Tools:**
- `github.com/I-CAN-hack/secoc` -- SecOC Key Extractor (shellcode + extraction scripts).
- `github.com/I-CAN-hack/rh850-glitch` -- Voltage glitching notebooks for RH850 variants.
- `crates.io/crates/automotive` -- Rust CAN interface crate supporting panda, Vector XL, SocketCAN, J2534.

### 8.5 Threat Model Implications

| Attack | Prerequisite | Impact | Repeatability |
|--------|-------------|--------|---------------|
| CAN injection (pre-SecOC) | OBD-II physical access | Full vehicle control | Any vehicle, any time |
| FlexRay MITM | Custom FPGA hardware + physical CAN/FlexRay access | Full steering control | Per-vehicle hardware placement |
| SecOC key extraction | One-time firmware dump (fault injection) + CAN access | Bypass message authentication | Per-vehicle CAN-only after initial research |
| UDS seed-key brute force | CAN access | Diagnostic mode entry | Model-specific, depends on algorithm weakness |
| Bootloader unsigned payload | CAN access + knowledge of flash procedure | Arbitrary code execution | Model-specific |

---

## 9. Automotive Web/API Attack Surface (Sam Curry)

Curry (formerly Yuga Labs, founder of Palisade) led a team that disclosed vulnerabilities across 16+ OEMs affecting hundreds of millions of vehicles, demonstrating that the automotive attack surface extends far beyond CAN bus and firmware.

### 9.1 Methodology

**Phase 1 -- Reconnaissance:**
- Subdomain enumeration of OEM web properties (owner portals, dealer portals, admin panels, API gateways).
- Mobile app reverse engineering: extract JavaScript bundles to reveal backend API routes, gateway endpoints, hardcoded credentials.
- Identify registration/signup flows on dealer and employee portals.

**Phase 2 -- Authentication and authorization testing:**
- Test whether owner-tier registration requests work against dealer-tier endpoints (Kia attack).
- Probe SSO: shared LDAP databases, weak TOTP, client-side-only 2FA.
- Test email validation regex for CRLF injection (Hyundai attack).
- Test password reset for missing token validation (Subaru attack).

**Phase 3 -- VIN-based enumeration:**
- Submit VINs to every discovered API endpoint.
- Test whether VIN alone is sufficient for authentication.
- Check whether telematics commands require subscription validation.

**Phase 4 -- Command execution:**
- Vehicle commands: lock/unlock, start/stop, GPS location, horn, headlights, trunk.
- Dealer commands: vehicle enrollment, owner registration/demotion, ownership transfer.
- Fleet commands: firmware update, device configuration, starter disable.

### 9.2 Per-OEM Attack Chains

**Kia (2024 -- "Round 2"):**
1. Owner registration request sent to dealer endpoint at kiaconnect.kdealer.com -> generates dealer-level token.
2. License plate -> VIN lookup via dealer APIGW -> returns owner name, phone, email.
3. Dealer token demotes existing owner.
4. Attacker registers as primary owner (no notification to real owner).
5. Commands: lock/unlock/start/stop/GPS via owners.kia.com reverse-proxy.
- **Full attack in under 30 seconds. Almost all Kia vehicles after 2013.**

**Hyundai/Genesis:**
- Email validation accepted CRLF characters (`victim@email.com%0d%0a`).
- Registered with victim's email + CRLF -> JWT-to-email comparison passed.
- Commands: lock/unlock/start/stop/horn/headlights/trunk.
- **All vehicles after 2012 with connected services.**

**Honda/Nissan/Infiniti/Acura (via SiriusXM):**
- SiriusXM Connected Vehicle API accepted VIN as sole credential.
- No subscription validation. Commands: unlock/start/locate/honk.
- VIN readable from any car's windshield.

**BMW/Rolls Royce:**
1. Exposed API description file found.
2. Wildcard query returned all BMW user accounts.
3. TOTP endpoint generated OTP for any user given SSO user ID.
4. Forgot-password flow + generated OTP = any employee account takeover.
5. Internal dealer portals exposed every vehicle and owner record.

**Mercedes-Benz:**
1. Public repair-shop registration wrote to same LDAP as employee directory.
2. Registered account -> SSO access to internal apps.
3. Accessed: private GitHub instances, Mattermost, SonarQube, Jenkins, AWS consoles.
4. Demonstrated RCE on internal systems.

**Subaru STARLINK (2024):**
1. Found admin login page. JS revealed password reset endpoint without token.
2. Employee enumeration + password reset = employee account.
3. 2FA was client-side only -- removed overlay to bypass.
4. Admin panel: search by last name + ZIP -> vehicle location, full history, remote commands.

**Spireon (fleet management):**
- SQL injection on old admin page -> admin access to 15.5M vehicles.
- Remote commands: GPS, starter disable, firmware push.
- **Most dangerous finding: could remotely immobilize 15.5M vehicles including emergency vehicles.**

### 9.3 Vulnerability Class Summary

| Class | OEMs Affected |
|-------|---------------|
| VIN as sole credential | Honda, Nissan, Infiniti, Acura (SiriusXM), Kia |
| IDOR | Toyota Financial, Ferrari |
| SSO/OAuth misconfiguration | BMW, Rolls Royce, Mercedes-Benz, Ferrari |
| Email validation bypass (CRLF) | Hyundai, Genesis |
| Client-side 2FA bypass | Subaru |
| Password reset without token | Subaru |
| SQL injection | Spireon |
| Mass assignment | Reviver digital license plates |
| Privilege escalation via registration | Mercedes-Benz, Ferrari, Kia |

### 9.4 Threat Model Relevance for OEM Security Teams

Curry's work demonstrates that:
1. **Telematics APIs are a primary attack surface** -- VIN-only authentication enables mass vehicle compromise.
2. **Dealer/employee portals share infrastructure** with vehicle command systems.
3. **Mobile app JavaScript bundles leak API routes and credentials.**
4. **Third-party suppliers (SiriusXM, Spireon) create shared vulnerability across multiple OEMs.**
5. **The gap between IT security and vehicle security is the vulnerability** -- web teams and vehicle teams operate independently.

**Testing procedures for OEM teams:**
- Audit every telematics API endpoint for authentication beyond VIN.
- Test dealer registration flows against owner endpoints and vice versa.
- Review SSO implementations for shared LDAP, weak 2FA, missing token validation.
- Enumerate all third-party telematics providers and test their APIs.
- Review mobile app bundles for exposed API routes and credentials.

**Sources:** samcurry.net/web-hackers-vs-the-auto-industry (Jan 2023), samcurry.net/hacking-kia (Sep 2024), samcurry.net/hacking-subaru (Jan 2025).

---

## 10. Automotive RF and Head Unit Research (Danilo Erazo)

Erazo (PCAutomotive, Budapest; founder of Reverse Everything) focuses on key fob RF security and infotainment system exploitation.

### 10.1 Key Fob Learning Code Exploitation

**CVE-2025-6029 (CVSS 9.4 Critical):** KIA vehicles sold in Ecuador (2022-2025, Soluto/Rio/Picanto) use aftermarket key fobs with **EV1527 chip** employing fixed learning codes instead of rolling codes.

**Attack methodology:**
- 433 MHz ASK modulation capture and replay using HackRF SDR + GNU Radio.
- EV1527 uses 20-bit fixed address + 4-bit data. No rolling code, no challenge-response.
- One captured code unlocks all vehicles using the same fob model.
- **AutoRFKiller tool** (`github.com/revers3everything/AutoRFKiller`): brute-forces all 1 million possible EV1527 codes in under 10 minutes.

**CVE-2025-6030:** Same vulnerability in Autoeastern Smart Keyless Entry Systems.

### 10.2 Head Unit Exploitation via Malicious PNG

**Target:** 2024 KIA head unit running proprietary RTOS ("iRTOS").

**Methodology:**
1. Firmware extraction using Bus Pirate and logic analyzer to examine boot process.
2. Discovered proprietary iRTOS (not Linux/Android).
3. ARMv7 assembly reverse engineering of the RTOS.
4. Found bootloader vulnerability (unpatched zero-day as of publication).
5. **DEF CON 33 (2025):** Demonstrated head unit compromise using malicious PNG file to bypass Secure Boot.
6. **hack-iRTOS tool** (`github.com/revers3everything/hack-iRTOS`): post-exploitation framework for swapping visual assets in firmware images.

### 10.3 Conference Presentations

| Conference | Year | Topic |
|-----------|------|-------|
| DEF CON 32 (CHV) | 2024 | Key fob learning code exploitation |
| DEF CON 33 (CHV) | 2025 | Head unit hacking via malicious PNG |
| Hardwear.io USA | 2025 | Hardware hacking a car's head unit |
| Kaspersky SAS | 2025 | KIA head unit findings |
| RE//verse | 2026 | KIA head unit RTOS reversing |

### 10.4 Threat Model Relevance

- **Aftermarket key fob testing:** OEMs should audit aftermarket/third-party key fob implementations in their supply chain, especially for regional markets where dealers install non-OEM parts.
- **RTOS head unit testing:** Not all IVI systems run Linux/Android. Proprietary RTOS firmware requires bare-metal RE skills (no filesystem, no standard libraries).
- **Image parser fuzzing:** Malicious media files (PNG, JPEG) as attack vectors against head unit rendering engines.

---

## 11. Equipment Reference

### 11.1 Logic Analyzers

| Model | Channels | Max Rate | Price |
|-------|----------|----------|-------|
| Saleae Logic 8 | 8 digital | 100 MSPS | ~$480 |
| Saleae Logic Pro 16 | 16 digital + 16 analog | 500 MSPS | ~$1,500 |
| DSLogic Plus | 16 digital | 400 MSPS | ~$150 |

### 11.2 Oscilloscopes

| Model | Channels | Bandwidth | Price |
|-------|----------|-----------|-------|
| Rigol DS1054Z | 4 | 50 MHz (hackable to 100) | ~$350 |
| PicoScope 4425A | 4 | 20 MHz (automotive-specific SW) | ~$1,500 |
| Siglent SDS1204X-E | 4 | 200 MHz | ~$500 |

### 11.3 Programmers

| Model | Interface | Price |
|-------|-----------|-------|
| CH341A (with 1.8V adapter!) | SPI/I2C | ~$5-15 |
| FlashcatUSB xPort | SPI/QSPI/I2C/JTAG | ~$30-60 |
| Xeltek SuperPro 6100N | ZIF socket, 20K+ devices | ~$1,000-2,000 |
| Bus Pirate | SPI/I2C/UART/1-Wire | ~$30 |

### 11.4 Debug Probes

| Model | Architectures | Price |
|-------|---------------|-------|
| **Lauterbach TRACE32** | TriCore, RH850, ARM, Power Architecture (gold standard) | $5,000-20,000+ |
| **iSYSTEM winIDEA** | TriCore, RH850, ARM, Power Architecture | $3,000-15,000 |
| SEGGER J-Link | ARM Cortex, RISC-V | $60 (EDU) / $400+ |
| ST-Link V2/V3 | STM32 only | $3 (clone) / $35 |
| PEmicro Multilink | ARM Cortex, NXP | $100-300 |

### 11.5 CAN Bus Interfaces

| Model | Features |
|-------|----------|
| comma.ai panda | OBD-II to USB, safety modes, openpilot integration |
| Peak PCAN-USB | Industry standard, Windows/Linux driver support |
| CANable / Canable 2.0 | Open source, slcan/candleLight, ~$25 |
| Intrepid ValueCAN | Professional, multi-bus, J2534 |
| Vector VN1610/VN1630 | Industry standard for OEM work, CANoe/CANalyzer |

### 11.6 RF/Wireless

| Tool | Use Case |
|------|----------|
| Proxmark3 RDV4 | RFID/NFC assessment (125 kHz + 13.56 MHz) |
| HackRF One | Sub-GHz TX/RX SDR (key fob analysis, 433/868 MHz) |
| RTL-SDR | Receive-only SDR (~$25, passive monitoring) |
| ChipWhisperer Husky | Voltage glitching, side-channel analysis |

### 11.7 Bluetooth/BLE

| Tool | Use Case | Price |
|------|----------|-------|
| Ubertooth One | BLE sniffing, BT spectrum analysis, raw packet capture | ~$120 |
| ESP-WROVER-KIT | BrakTooth/SweynTooth LMP/LL fuzzing | ~$20 |
| nRF52840 Dongle (Nordic) | BLE sniffing, WHAD, custom BLE testing | ~$10 |
| BBC micro:bit (x3) | btlejack BLE connection hijacking | ~$15 each |
| Raspberry Pi 4 (x2) | BLE relay attacks (Khan methodology) | ~$35 each |
| Sena UD100-G03 | Class 1 long-range BR/EDR adapter | ~$40 |
| BlueToolkit (software) | Automated BT vulnerability scanning | Free/OSS |
| InternalBlue (software) | Broadcom/Cypress firmware patching | Free/OSS |
| crackle (software) | BLE legacy pairing key brute-force | Free/OSS |
| WHAD (software) | Multi-protocol wireless hacking framework | Free/OSS |

### 11.8 Soldering/Rework

| Equipment | Models |
|-----------|--------|
| Soldering station | JBC CD-2BE, Hakko FX-951, Weller WE1010 |
| Hot air rework | JBC JNA-1C, Quick TR1300A (budget) |
| Stereo microscope | AmScope SM-4TZ-144A, Mantis Elite |
| SOIC-8 test clips | Pomona 5250/5252 |

---

## 12. Threat Modeling Integration

### 12.1 Attack Surface Map (by Domain)

```
VEHICLE ATTACK SURFACES
|
+-- Physical Bus
|   +-- CAN injection (Melching: VW Golf, Toyota SecOC)
|   +-- FlexRay MITM (Melching: Audi Q8 FPGA)
|   +-- CAN diagnostic abuse (UDS/KWP2000/CCP)
|   +-- LIN bus injection
|
+-- Hardware / ECU
|   +-- Debug interface (JTAG/SWD/DAP) if accessible
|   +-- Bootrom recovery modes (Giese: FEL; automotive BSL/bootloader)
|   +-- SPI flash read/write
|   +-- EEPROM key/calibration extraction
|   +-- Voltage glitching (Melching: RH850 programmer-disabled bypass)
|   +-- Firmware downgrade (Giese: anti-rollback bypass)
|
+-- Firmware
|   +-- Rehosted fuzzing (Scharnowski: Fuzzware/Hoedur)
|   +-- Unsigned bootloader payloads (Melching: Toyota)
|   +-- Secure boot bypass via malicious media (Erazo: KIA PNG)
|   +-- DMA-based attacks (Scharnowski: GDMA)
|
+-- Wireless (RF/RFID)
|   +-- Key fob replay/brute-force (Erazo: EV1527 fixed codes)
|   +-- RFID immobilizer attacks (Herrmann: Proxmark3 Crypto-1/iCLASS)
|   +-- NFC relay for keyless entry (Herrmann: internet relay methodology)
|
+-- Bluetooth / BLE
|   +-- Protocol-level: KNOB/BIAS/BLUFFS (Antonioli: all tested IVIs vulnerable)
|   +-- BLE relay for phone-as-a-key (Khan: Tesla Model 3/Y, 8ms latency)
|   +-- BT Classic baseband fuzzing (BrakTooth: ESP32/Qualcomm/Cypress/TI RCE/DoS)
|   +-- BLE stack fuzzing (SweynTooth: TI/NXP/Cypress/Dialog/STMicro)
|   +-- BLE firmware RCE (Kovah: Silicon Labs EFR32, TI CC256x)
|   +-- BT firmware patching/hooking (Classen: InternalBlue on Broadcom/Cypress)
|   +-- WiFi-BT coexistence pivot (Classen: Spectra, combo chip shared memory)
|   +-- Zero-click L2CAP kernel RCE (BlueBorne: Linux IVI, Android Auto)
|   +-- BLE legacy pairing crypto (Ryan: crackle, Just Works TK recovery)
|   +-- BLE connection hijacking (Cauquil: btlejack, micro:bit based)
|   +-- Automotive-wide scanning (BlueToolkit: 64 vulns across 22 car models)
|
+-- Telematics / Connected Services
|   +-- API authentication bypass (Curry: VIN-only, CRLF injection)
|   +-- Dealer portal privilege escalation (Curry: Kia dealer token)
|   +-- Third-party supplier APIs (Curry: SiriusXM, Spireon)
|   +-- SSO/OAuth misconfiguration (Curry: BMW TOTP, Mercedes LDAP)
|   +-- Client-side 2FA bypass (Curry: Subaru)
|
+-- Charging Infrastructure
    +-- EVSE controller exploitation (Scharnowski: Tesla Wall Connector)
    +-- Control Pilot / SWCAN attack vector
    +-- Cross-device worm propagation via charging network
```

### 12.2 Testing Procedure Template

For each attack surface, the testing procedure follows:

**1. Reconnaissance:**
- Hardware: PCB photography, component identification, datasheet collection.
- Network: CAN traffic capture, bus topology mapping, gateway identification.
- Wireless: RF spectrum analysis, protocol identification.
- Bluetooth: BT/BLE scan, chipset fingerprinting (Blue2thprinting), profile/GATT enumeration.
- Web/API: subdomain enumeration, mobile app JS extraction, API route discovery.

**2. Access:**
- Hardware: UART shell, JTAG/SWD connection, SPI flash read.
- Network: UDS session establishment, security access attempts.
- Wireless: signal capture, key recovery.
- Bluetooth: KNOB/BIAS/BLUFFS protocol tests, BLE pairing capture, LMP fuzzing.
- Web/API: authentication testing, registration flow abuse.

**3. Exploitation:**
- Hardware: firmware extraction, bootloader analysis, fault injection.
- Network: message injection, firmware upload, key extraction.
- Wireless: replay, relay, brute-force.
- Bluetooth: BLE relay (PaaK), firmware RCE, BT impersonation, connection hijacking.
- Web/API: IDOR, privilege escalation, command execution.

**4. Validation:**
- Reproduce on researcher-owned/consented hardware.
- Document full attack chain with exact steps.
- Assess blast radius (single vehicle vs fleet-wide).
- Test vendor mitigations.

### 12.3 Key Research Sources

| Researcher | Domain | Key Repos / Resources |
|-----------|--------|----------------------|
| Tobias Scharnowski | Firmware rehosting/fuzzing | `fuzzware-fuzzer/fuzzware`, `fuzzware-fuzzer/hoedur-experiments` |
| Dennis Giese | Secure boot bypass | `github.com/dgiese/dustcloud`, dontvacuum.me |
| Christian Herrmann | RFID/NFC | `RfidResearchGroup/proxmark3`, `iceman1001/mf_nonce_brute` |
| Daniele Antonioli | BT protocol attacks | KNOB/BIAS/BLUFFS papers, BlueToolkit |
| Matheus Garbelini (ASSET) | BT baseband fuzzing | BrakTooth, SweynTooth |
| Sultan Qasim Khan | BLE relay | NCC Group research, Hardwear.io 2022 |
| Xeno & Veronica Kovah | BLE firmware exploitation | Dark Mentor LLC, Blue2thprinting |
| Jiska Classen | BT firmware analysis | `seemoo-lab/internalblue`, `seemoo-lab/frankenstein`, Spectra |
| Armis Research | Cross-platform BT RCE | BlueBorne (2017) |
| Mike Ryan | BLE crypto/sniffing | crackle, Ubertooth |
| Damien Cauquil | BLE hijacking | btlejack, WHAD framework |
| Willem Melching | CAN/automotive | `I-CAN-hack/secoc`, `I-CAN-hack/pq-flasher`, `I-CAN-hack/flexray-interceptor`, `I-CAN-hack/rh850-glitch` |
| Sam Curry | Web/API automotive | samcurry.net |
| Danilo Erazo | RF/head units | `revers3everything/AutoRFKiller`, `revers3everything/hack-iRTOS` |

### 12.4 Standards and Regulations

| Standard | Scope |
|----------|-------|
| ISO 11898 | CAN bus physical and data link layer |
| ISO 14229 | UDS (Unified Diagnostic Services) |
| ISO 14230 | KWP2000 (predecessor to UDS) |
| IEEE 1149.1 | JTAG boundary scan |
| AUTOSAR SecOC | Secure Onboard Communication |
| HIS SHE | Secure Hardware Extension |
| EVITA | Automotive HSM security tiers |
| SAE J3101 | HSM requirements (physical attack resistance) |
| ISO 26262 | Functional safety |
| ISO/SAE 21434 | Automotive cybersecurity engineering |
| Bluetooth Core Spec 5.4 | BR/EDR and BLE protocol (KNOB/BIAS/BLUFFS errata apply) |
| Bluetooth Core Spec 6.0 | Channel sounding for secure ranging (BLE relay defense) |
| UNECE R155/R156 | Vehicle cybersecurity and software update regulations |
