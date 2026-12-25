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
8. [CAN Bus and Automotive Protocol Research](#8-can-bus-and-automotive-protocol-research)
9. [Automotive Web/API Attack Surface (Sam Curry)](#9-automotive-webapi-attack-surface-sam-curry)
10. [Automotive RF and Head Unit Research (Danilo Erazo)](#10-automotive-rf-and-head-unit-research-danilo-erazo)
11. [LIN Bus Security Research](#11-lin-bus-security-research)
12. [Automotive Ethernet Security](#12-automotive-ethernet-security)
13. [Zonal ECU Architecture Security](#13-zonal-ecu-architecture-security)
14. [EVSE/Charging Infrastructure Attack Methodology](#14-evsecharging-infrastructure-attack-methodology)
15. [Fault Injection and Secure Boot Attack Research](#15-fault-injection-and-secure-boot-attack-research)
16. [Side-Channel Analysis](#16-side-channel-analysis)
17. [AV Computing Platforms and NVIDIA Jetson Security](#17-av-computing-platforms-and-nvidia-jetson-security)
18. [Automotive Hypervisor Security Patterns](#18-automotive-hypervisor-security-patterns)
19. [Equipment Reference](#19-equipment-reference)
20. [Threat Modeling Integration](#20-threat-modeling-integration)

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

### 8.6 Foundational CAN Bus Security Research (Miller & Valasek)

**2013 -- Direct CAN Injection (DARPA-funded, DEF CON 21):**

Publication: "Adventures in Automotive Networks and Control Units" (IOActive white paper). Targets: 2010 Toyota Prius and 2010 Ford Escape.

Hardware: Laptop connected via OBD-II CAN transceiver; gamepad for interactive control. Researchers modified ECU controller firmware by introducing custom program code.

Attack chain (physical access): OBD-II → CAN bus injection → spoofed arbitration IDs for target ECUs. Demonstrated: engine kill, brake disable, speedometer manipulation, steering seizure (via parking assist EPS on Prius -- electric power steering motor accepted CAN commands when parking assist was active), instrument cluster manipulation. Full technical detail including specific CAN arbitration IDs and payloads per vehicle in the IOActive PDF.

No CVEs assigned; physical-access research on unpatched OEM firmware.

**2015 -- Remote Exploitation of Jeep Cherokee (Black Hat USA 2015 / DEF CON 23):**

The most consequential automotive security disclosure. Attack chain:

1. **Cellular entry:** Uconnect infotainment (Harman, QNX) reachable over Sprint cellular network. Scanned Sprint's IP range to find Uconnect head units.
2. **Head unit compromise:** Exploited open D-Bus service accepting unauthenticated commands → code execution on head unit.
3. **Gateway reflash:** Used D-Bus interface between OMAP chip (QNX/infotainment) and V850 chip (CAN gateway) to reflash V850 firmware.
4. **CAN injection:** Modified V850 firmware forwarded arbitrary CAN messages onto vehicle CAN buses.

Demonstrated: HVAC, radio, wipers, transmission (neutral at speed), steering (low speed via EPS), brake disable (via diagnostic messages -- most ECUs ignore above ~5 mph), instrument cluster.

**Recall:** FCA recalled 1.4 million vehicles (2013-2015 Ram, 2014-2015 Durango/Grand Cherokee/Cherokee, 2015 Chrysler 200/300/Charger/Challenger/Viper) with 8.4-inch Uconnect touchscreens. Owners received USB firmware updates.

**2016 follow-up (Black Hat USA 2016):** Bypassed patched firmware by infecting an onboard ECU, then sent spoofed CAN messages with manipulated message counters to override rolling-counter checks, enabling steering and braking control at highway speed.

**OEM test guidance:** Scan cellular-facing interfaces for open services/ports. Audit D-Bus policies on QNX/Linux head units. Verify CAN gateway firmware cannot be reflashed from application processor without cryptographic authentication. Test safety-critical ECUs reject diagnostic messages at speed.

### 8.7 Foundational Remote Attack Vectors (Koscher & Checkoway, UCSD/UW)

**2010 -- "Experimental Security Analysis of a Modern Automobile" (IEEE S&P 2010):**

Authors: Karl Koscher, Alexei Czeskis, Franziska Roesner, Shwetak Patel, Tadayoshi Kohno et al.

Custom tool: **CARSHARK** -- CAN bus analyzer and packet injector via OBD-II. Lab testing on bench ECUs; road testing used 802.11 ad-hoc link from a trailing car to a laptop connected to the test vehicle's OBD-II.

Methodology: Systematic fuzzing of CAN arbitration IDs -- sent random payloads to every reachable ID and recorded ECU responses. Demonstrated: engine kill, brake disable, door lock/unlock, instrument cluster manipulation, HVAC control. Vehicle anonymized as "2009 medium sedan" (later identified as Chevrolet Impala).

**2011 -- "Comprehensive Experimental Analyses of Automotive Attack Surfaces" (USENIX Security 2011):**

Moved from physical to remote attack vectors:
- **(a) Bluetooth:** Pairing exploit on infotainment stack → code execution.
- **(b) Malicious WMA on CD:** Exploited media player parser → code execution on head unit.
- **(c) Cellular/telematics:** Called the telematics unit's cellular number, exploited vulnerability in AT command handler → shell access, then pivoted to CAN bus through telematics CAN connection.
- **(d) Compromised mechanic's tool via OBD-II.**

From any entry point, replayed CARSHARK attacks from the 2010 paper.

**OEM test guidance:** Fuzz every external interface (Bluetooth, USB media, cellular AT commands, WiFi). Verify telematics ECU CAN connection is filtered/gateway-protected. Test media parsers with malformed files. Ensure Bluetooth stack hardened against pairing exploits.

### 8.8 Remote Tesla Exploitation (Keen Security Lab, Tencent)

**2016 -- Tesla Model S Remote Exploit (Black Hat USA 2017, CISA ICSA-16-341-01):**

Attack chain:
1. Rogue WiFi AP named "Tesla Guest" (SSID used at Tesla service centers/Superchargers -- car auto-joins).
2. Exploited WebKit browser vulnerability → code execution in browser sandbox.
3. Kernel escalation via CVE-2013-6282 (missing access check in ARM kernel get_user/put_user -- present in NVIDIA Tegra BSP).
4. From Linux root on CIC (Center Information Computer), pivoted to gateway ECU -- firmware validation weakness allowed unsigned firmware flash.
5. Gateway compromised → arbitrary CAN message injection.

Demonstrated: door unlock, mirror fold, trunk open, braking while driving, instrument cluster control. All firmware before v7.1 (2.36.31) affected. Tesla patched within 10 days via OTA.

**2017 -- Code Signing Bypass (Black Hat USA 2018):**

After 2016 patch, Tesla added code signing to gateway firmware. Keen found zero-day (CVE-2017-9983) to bypass code-signing mechanism. Chain: browser exploit → kernel escalation → code-signing bypass on gateway → CAN bus → body control module → Autopilot ECU access. First demonstrated remote compromise of an Autopilot ECU.

**2020 -- WiFi Stack Exploit:** Exploited WiFi firmware stack on Model S, different entry point than browser chain.

**OEM test guidance:** Verify code-signing covers entire update chain (payload AND updater). Audit kernel BSP for known CVEs in vendor forks. Gateway should enforce mutual authentication, not just signature checks. Browser sandbox escape mitigations. Autopilot/ADAS ECUs on isolated CAN segment with strict gateway filtering.

### 8.9 CAN Security Testing Frameworks

**CANalyzat0r (SCHUTZWERK, GPL-3.0):** Python/Qt GUI. Modules: packet sniffing with filtering, interactive replay, fuzzing (random/brute-force/mutation), UDS scanning, CAN FD support. Hardware: USB2CAN, PCAN-USB Pro FD. Key methodology: splice directly into CAN bus segment (bypassing diagnostic gateway filtering), then enumerate, fuzz, replay. Testable against ICSim (Instrument Cluster Simulator).

**Caring Caribou (GPL-3.0):** Python CLI, the "nmap of car hacking." Modules: UDS discovery/scanning (ISO 14229), ISO-TP (ISO 15765-2), XCP (ECU memory dump), CAN fuzzing (random/brute/mutate/replay), DCM file support. Methodology:
```
cc.py uds discovery                  # find active UDS endpoints
cc.py uds services                   # enumerate supported services
cc.py uds security_seed              # test SecurityAccess
cc.py xcp dump                       # extract ECU memory
```

**SavvyCAN:** Qt-based GUI (C++), cross-platform. Multi-device capture (SocketCAN, PeakCAN, Vector, J2534), DBC signal decoding, J1939 PGN support, graphing, ASCII pattern search (VINs), frame transmission, log replay, fuzzing.

**python-can / can-isotp / udsoncan:** The Python library stack underpinning most custom CAN security scripts. python-can abstracts hardware; can-isotp handles multi-frame transport; udsoncan implements the full UDS service layer.

### 8.10 UDS (Unified Diagnostic Services) Security

**SecurityAccess (Service 0x27) Structural Weaknesses:**

The seed-key mechanism in ISO 14229 service 0x27 has well-documented flaws:

- **Static/short seeds:** Brute-forcing 2-byte seed/key pairs by repeatedly requesting seeds. Anti-brute-force timing delays (escalating lockouts after N failed attempts) are the only mitigation, often poorly implemented.
- **Weak key derivation:** Common patterns: key = seed XOR constant, key = bitwise complement (seed XOR 0xFF), key = seed + constant, linear transformations. Observed in the wild and recoverable from seed-key pair accumulation.
- **Passive sniffing:** CAN is broadcast; any node observes seed-key exchanges. Accumulating pairs enables algorithm recovery.
- **No session prerequisite:** Some ECUs allow SecurityAccess without Extended Diagnostic Session (0x10 02), or respond to broadcast ID 0x7DF.

**Reflashing attacks:** Once SecurityAccess bypassed, services 0x34 (RequestDownload), 0x36 (TransferData), 0x37 (RequestTransferExit) allow firmware upload. Demonstrated on battery management system ECUs.

**ISO 14229 Authentication (Service 0x29):** Added in the 2020 revision to address 0x27's structural limits. Uses PKI-based challenge-response instead of symmetric seed-key. Adoption still limited in production vehicles.

**Tools:**
- `github.com/mfattahi1/security-access-bruteforce` -- tests common weak derivations.
- Caring Caribou `uds security_seed` -- automates seed collection.
- udsoncan library -- full 0x27 handshake programmatically.

### 8.11 CAN FD Security Implications

CAN FD (ISO 11898-1:2015) increases payload from 8 to 64 bytes and bit rate to up to 8 Mbit/s in data phase.

**Inherited vulnerabilities:** Retains CAN's broadcast architecture, lacks native authentication/encryption, same arbitration scheme. All classic CAN attacks (spoofing, replay, injection, bus-off) apply directly.

**Larger payload trade-offs:** 64-byte payload enables in-band MACs (AUTOSAR SecOC truncated CMAC alongside signal data without separate authentication frame), impractical in 8-byte classic CAN. However, a single injected frame carries more malicious data.

**Higher throughput DoS:** Faster data phase means more effective bus flooding. Timing-based anomaly detection must recalibrate for variable bit rates (arbitration at classic speed, data at higher speed).

**SecOC on CAN FD:** AUTOSAR SecOC designed for CAN FD. Adds freshness value and truncated MAC per PDU. Minimum 24-bit truncated CMAC per AUTOSAR recommendation.

No CAN FD-specific CVEs assigned. Attack surface structurally identical to classic CAN; differences are quantitative (throughput, payload size) rather than new vulnerability classes.

### 8.12 Updated Threat Model (CAN/FlexRay/UDS)

| Attack | Prerequisite | Impact | Repeatability |
|--------|-------------|--------|---------------|
| CAN injection (pre-SecOC) | OBD-II physical access | Full vehicle control | Any vehicle, any time |
| Remote CAN via cellular | Cellular-facing service vulnerability | Full vehicle control | Fleet-wide until patched (Miller/Valasek 1.4M) |
| Remote CAN via WiFi/browser | Rogue AP + browser + kernel exploit | Full vehicle control | Fleet-wide until OTA (Keen Tesla) |
| FlexRay MITM | Custom FPGA hardware + physical access | Full steering control | Per-vehicle hardware placement |
| SecOC key extraction | One-time firmware dump (fault injection) + CAN | Bypass message authentication | Per-vehicle after initial research |
| UDS seed-key brute force | CAN access | Diagnostic mode entry | Model-specific, depends on algorithm weakness |
| UDS reflashing | SecurityAccess bypass + CAN | Arbitrary code execution | Model-specific |
| Bootloader unsigned payload | CAN access + flash procedure knowledge | Arbitrary code execution | Model-specific |
| CAN FD DoS flooding | Bus access | Service denial, ADAS degradation | Any CAN FD vehicle |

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

## 11. LIN Bus Security Research

### 11.1 Protocol Fundamentals and Security Properties

LIN (Local Interconnect Network) is a single-wire, master-slave serial bus operating at up to 19.2 kbaud. Used for low-bandwidth body electronics: seat position, mirror adjustment, rain sensors, ambient light sensors, window controls, door locks, interior lighting, wiper control.

**No security by design:**
- No authentication: any node can transmit on the wire.
- No encryption: all data in plaintext.
- No message integrity checking (beyond 8-bit checksum).
- Master-slave architecture: master sends header (sync break + sync byte + PID), addressed slave fills data response.
- Single wire (battery-referenced signaling): easy to tap with a single probe.

**Diagnostic frames:** IDs 0x3C (master request) and 0x3D (slave response) carry UDS-like diagnostic transport. NAD (Node Address for Diagnostics) identifies target nodes.

### 11.2 Published LIN Attack Research

**Takahashi, Matsumoto, Goto (IPSJ, 2017) -- LIN Bus Attack Categories:**

Three attack classes demonstrated:
1. **Response collision:** Rogue node responds simultaneously with legitimate slave, corrupting data. Causes master to read incorrect sensor values.
2. **Header collision:** Rogue node transmits headers simultaneously with master, disrupting bus scheduling.
3. **Master impersonation:** Rogue node sends headers when legitimate master is silent, soliciting slave responses or injecting spoofed commands.

**Ernst & Michaels (2018) -- Rogue Master Attacks:** Demonstrated that a rogue master on the LIN bus can schedule arbitrary frame transmissions, effectively taking full control of all slave nodes on that bus segment.

**BB-FAST (2025) -- LIN-Specific UDS Fuzzing Framework:** First published fuzzer specifically targeting UDS over LIN diagnostic transport (IDs 0x3C/0x3D). Tests edge cases in LIN diagnostic implementations including malformed NAD values, oversized transport frames, and rapid session switching.

### 11.3 LIN Attack Methodology

**Hardware requirements:**
- PEAK PLIN-USB (~$200) or Vector VN series for standard LIN access.
- comma.ai panda (supports LIN via K-line/LIN transceiver).
- Arduino + MCP2003/TJA1020 LIN transceiver (~$10) for injection (github.com/idzeravianka/linbus).
- BUSMASTER (open-source, supports LIN frames).

**Attack chain:**
1. **Physical access:** LIN buses accessible behind interior panels (door modules, seat modules, roof module). Often on same connector as CAN at ECU level.
2. **Bus enumeration:** Send diagnostic master requests (ID 0x3C) with NAD scan (0x01-0x7F) to discover all slaves.
3. **Traffic capture:** Record normal operation, identify frame IDs and their slave assignments.
4. **Injection attacks:**
   - **Go-to-sleep DoS:** Master request with go-to-sleep command (NAD 0x00, PCI 0x00) puts all slaves to sleep.
   - **Response spoofing:** Race the legitimate slave to respond to master header first.
   - **Diagnostic abuse:** Use diagnostic frames to reprogram slave configuration (e.g., seat position limits, wiper parameters).
   - **UDS over LIN:** If SecurityAccess is weak or absent on LIN slaves, use 0x34/0x36/0x37 to reflash.

### 11.4 Safety-Adjacent Impact Scenarios

LIN controls safety-adjacent (not safety-critical) functions:
- **Seat occupancy sensor → airbag deployment:** Spoofed seat weight sensor data could cause airbag system to classify occupant incorrectly.
- **Rain sensor → wiper control:** False rain detection triggers wipers, driver distraction.
- **Ambient light sensor → headlights:** Spoofed light level could prevent automatic headlamp activation.
- **Mirror position → blind spot:** Incorrect mirror auto-adjustment after seat memory recall.

These are not direct safety-critical paths but represent defense-in-depth failures that compound with other attack vectors.

### 11.5 LIN Threat Model

| Attack | Prerequisite | Impact | Repeatability |
|--------|-------------|--------|---------------|
| Go-to-sleep DoS | Physical LIN wire access | All slaves on bus segment offline | Any LIN bus, any time |
| Response collision | Physical access + timing | Corrupted sensor readings | Probabilistic, depends on timing |
| Master impersonation | Physical access | Full control of slave nodes | Any LIN bus, reliable |
| Diagnostic reprogramming | LIN access + weak SecurityAccess | Modified slave firmware/config | Per-ECU, depends on security |
| Sensor spoofing | Physical access | Incorrect safety-adjacent decisions | Per-function, reliable |

---

## 12. Automotive Ethernet Security

### 12.1 Protocol Stack and Attack Surface

Automotive Ethernet uses 100BASE-T1 (BroadR-Reach, 100 Mbps) and 1000BASE-T1 (1 Gbps) over single unshielded twisted pair. Standard TCP/IP stack above the PHY layer. Primary protocols:

**SOME/IP (Scalable service-Oriented MiddlewarE over IP):**
- Service-oriented architecture for inter-ECU communication.
- **No built-in authentication or encryption** in base specification.
- Service Discovery (SD) uses UDP multicast 224.224.224.245:30490.
- SD vulnerability: during discovery phase, attacker can spoof server OfferService messages → MitM all client-server communication.

**DoIP (Diagnostics over Internet Protocol, ISO 13400):**
- UDP/TCP port 13400 for diagnostic communication over Ethernet.
- Optional TLS on port 3496, but no authentication in base spec.
- Vehicle identification request/response in plaintext.
- Enables remote diagnostics -- same UDS services as CAN but over IP.

**AVB/TSN (Audio Video Bridging / Time-Sensitive Networking):**
- IEEE 802.1Q VLAN tagging with Priority Code Point (PCP) for QoS.
- PCP override vulnerability: attacker manipulating priority field can preempt ADAS-critical traffic.
- AVTP (Audio Video Transport Protocol) streams for cameras, radar data.

### 12.2 Published Automotive Ethernet Attacks

**Keen Security Lab Tesla Gateway Chain (2016-2017):**

The most significant Automotive Ethernet attack chain:
1. CID (Center Information Display) WebKit browser exploit → Linux root.
2. Pivoted from CID to gateway ECU over **internal Ethernet** connection.
3. Gateway had no firmware signature verification → reflashed with modified firmware.
4. Gateway forwarded arbitrary CAN messages from Ethernet domain to CAN buses.

CVEs: CVE-2016-9337 (CISA advisory), CVE-2017-9983, CVE-2017-6261. Tesla patched via OTA, added code signing.

**SOME/IP Attacks:**
- **Ori greybox fuzzer (APSEC 2020):** First published SOME/IP-specific fuzzer. Discovered implementation bugs in SOME/IP stacks.
- **Autocrypt DEF CON Car Hacking Village:** Demonstrated SOME/IP service impersonation and MitM with practical vehicle impact (falsified driver information, DoS).
- **PlaxidityX:** Demonstrated SOME/IP MitM via SD spoofing with real vehicle impact.
- **ASTESJ 2026 study:** Tested 36 attack patterns against SOME/IP SD spoofing.

**DoIP Analysis:**
- **Wachter & Kleber (arXiv 2211.12177):** Formal verification of DoIP using Tamarin prover. Found authentication gaps in the base protocol.
- DoIP gateways exposed to workshop WiFi networks have been demonstrated as entry points.

**VLAN and Switch Attacks:**
- **CAM table overflow:** Flooding switch with MAC addresses → switch falls back to hub mode, all traffic visible to attacker.
- **Double-tagging (VLAN hopping):** Crafted frames with two VLAN tags to reach nominally isolated segments.
- **Alkhatib et al. (arXiv 2102.03546):** CNN-based IDS for detecting anomalous AVTP streams.

### 12.3 SecOC over Automotive Ethernet

Same AUTOSAR SecOC CMAC mechanism as CAN, but Ethernet's larger frame budget allows:
- Stronger MACs (full 128-bit vs truncated 24-64 bit on CAN).
- Proper freshness counters without payload size pressure.
- TLS/DTLS possible for point-to-point links.
- IPsec for inter-zone encryption (emerging in zonal architectures).

### 12.4 Automotive Ethernet Testing Methodology

**Hardware:**
- Intrepid RAD-Galaxy: Automotive Ethernet tap/inject, 100BASE-T1/1000BASE-T1.
- Vector VN5610/VN5640: Professional automotive Ethernet interfaces.
- Technica TERA: Automotive Ethernet traffic capture and analysis.
- Standard Ethernet switch + media converter for 100BASE-T1 ↔ 100BASE-TX conversion.

**Software:**
- Wireshark with SOME/IP/DoIP dissectors (built-in since Wireshark 3.x).
- vsomeip (COVESA): Open-source SOME/IP implementation for testing.
- someipy: Python SOME/IP library for scripted testing.
- python-doip: Python DoIP client library.
- Scapy: SOME/IP and DoIP layers available.
- nmap / testssl.sh: Port scanning and TLS assessment of Ethernet ECUs.

**Testing workflow:**
1. **Tap Ethernet backbone:** Use automotive Ethernet tap or splice into 100BASE-T1 pairs.
2. **Passive capture:** Record all traffic, identify SOME/IP services via SD multicast.
3. **Service enumeration:** Map all offered services, their methods, events, and field values.
4. **SD spoofing:** Attempt to impersonate services by sending crafted OfferService messages.
5. **DoIP probing:** Connect to port 13400, enumerate vehicle identification, attempt diagnostic sessions.
6. **VLAN assessment:** Test isolation between segments, attempt double-tag, MAC flood.
7. **Fuzzing:** Target SOME/IP method handlers with malformed payloads (Ori fuzzer or custom Scapy scripts).

### 12.5 Automotive Ethernet Threat Model

| Attack | Prerequisite | Impact | Repeatability |
|--------|-------------|--------|---------------|
| SOME/IP SD spoofing | Ethernet backbone access | MitM all service communication | Any SOME/IP network without auth |
| DoIP diagnostic abuse | Ethernet access + port 13400 | Full UDS diagnostic access over IP | Vehicle-specific |
| Gateway reflash via Ethernet | Ethernet access + unsigned firmware | CAN bus injection from Ethernet | Fleet-wide until code signing patched |
| VLAN hopping | Ethernet access | Cross-segment access | Configuration-dependent |
| CAM table overflow | Ethernet switch access | Full traffic visibility | Any unprotected switch |
| PCP priority override | Ethernet access | ADAS traffic preemption/DoS | Any AVB/TSN without authentication |
| AVTP stream injection | Ethernet access | Falsified camera/sensor data | Requires AVTP knowledge |

---

## 13. Zonal ECU Architecture Security

### 13.1 Architecture Evolution

**Domain architecture (legacy):** Separate ECUs per function domain (powertrain, body, ADAS, IVI) interconnected by CAN/LIN within domains, central gateway between them. Security boundaries aligned with domain controllers; compromise partially contained by gateway and protocol differences.

**Zonal architecture (emerging):** Zone ECUs handle I/O for physical vehicle regions (front-left, rear, etc.). High-Performance Central Compute (HPC) runs consolidated software. Ethernet backbone connects zones and HPC.

**Production implementations:**
- **Tesla Model 3 (2017):** First production vehicle with zone controllers and central computer, cut ECU count by more than half.
- **BMW Neue Klasse:** Four "superbrains" with four-zone wiring harness, 30% lighter harness (600m less cable).
- **VW SSP platform:** Full zonal architecture targeted for 2026+.
- **Mercedes MB.OS:** Centralized software stack with zonal hardware.

**Security trade-offs:** Centralization concentrates risk (HPC compromise affects all functions) but enables uniform security policy enforcement, centralized IDS, and simplified OTA delivery.

### 13.2 Zonal-Specific Attack Surfaces

**Central compute as single point of failure:** Unlike domain architecture where compromise of one domain is partially contained, HPC compromise affects every vehicle function simultaneously.

**Ethernet backbone as high-value target:** All inter-zone traffic traverses the Ethernet backbone. Combined with SOME/IP's lack of authentication, this creates fleet-wide risk.

**Zone ECU as lateral movement pivot:** Compromised sensor/actuator in one zone reaches other zones via Ethernet backbone. Flat network topology (vs domain gateways) makes lateral movement easier without micro-segmentation.

**OTA supply chain:** Multi-party delivery chains (OEM, Tier-1, cloud provider) increase attack surface. Compromised signing servers, insecure build environments, rollback attacks via inadequate version enforcement.

**Hypervisor escape:** IVI (Android/Linux) and ADAS/safety (QNX/AUTOSAR Classic) consolidated on single SoC under hypervisor. Escape from IVI guest to safety-critical partition is an open research area -- theorized in multiple surveys but no public PoC exists.

### 13.3 AUTOSAR Adaptive Platform Security

**Key security modules:**
- **Identity and Access Management (ara::iam):** Policy decision/enforcement point controlling which Adaptive Applications access which services. Assumes applications authenticated at startup and runtime enforces isolation -- this assumption is a potential weak point.
- **Intrusion Detection System Manager (IdsM):** Event-based detection, specified in AUTOSAR R22-11. Components emit only configured event types, enforced by IAM.
- **Crypto Stack:** Abstracts HSM access for key management, symmetric/asymmetric crypto, certificate handling.
- **Secure Communication:** TLS for external, IPsec or SecOC for intra-vehicle.

**Known weakness (Vector/ITK 2021):** The weakest Adaptive Application determines overall system security because compromised apps can influence others via AUTOSAR service interfaces.

**arXiv 2510.07941 (2025):** Mapped 1,663 real-world automotive SoC vulnerabilities (2018-2024) onto AUTOSAR-aligned architectures.

**What to test:** IAM policy completeness, IdsM event coverage, crypto stack HSM binding (are keys extractable from software?), SecOC freshness value management (replay window size).

### 13.4 Automotive Hypervisor Security

**Platforms in use:**
| Hypervisor | TCB Size | Certification | Notes |
|-----------|----------|--------------|-------|
| QNX Hypervisor | Small microkernel | ASIL D path | Dominant in safety-critical automotive |
| ACRN | ~30k LOC | IoT/automotive targeted | Intel-backed, pre-launched partitions |
| Xen (Dom0-less) | Larger TCB | MISRA-C underway | Open-source |
| seL4 | Smallest | Formally verified (ARM/x86/RISC-V) | Best isolation guarantees in theory |

**Critical vulnerability -- BadAlloc (CVE-2021-22156):** Integer overflow in QNX C runtime calloc(). CVSS 9.0. Affected QNX SDP 6.5.0SP1 and earlier, QNX OS for Safety 1.0.1 and earlier. QNX runs in 195+ million vehicles. CISA issued advisory. Exploitation requires control over calloc() parameters.

**seL4 practical limitations:** Despite formal verification, empirical study (arXiv 2303.11186) found up to 125% slowdown from interference and worst interrupt latency among tested hypervisors (vs Jailhouse, Xen, Bao).

**What to test:** Guest-to-guest memory isolation, shared device (GPU, DMA controller) access controls, interrupt latency under adversarial load, VirtIO descriptor validation, hypervisor management interface authentication.

### 13.5 Zonal Architecture Researchers and Venues

**Key researchers:**
- **Jing et al. (IEEE S&P 2024):** "Revisiting Automotive Attack Surfaces" -- applied CarVal tool to five real vehicles, identifying attack surfaces previous research missed.
- **De Vincenzi et al. (ACM Computing Surveys 2024):** Systematic review on automotive Ethernet security attacks and countermeasures.
- **Nils Weiss & Enrico Pozzobon:** Automotive Scapy extensions, ScapyCon Automotive (2025, 2026), dissecto GmbH.
- **Autocrypt research team:** DEF CON SOME/IP fuzzing, Ori greybox fuzzer.

**Key venues:** ESCAR (USA/Europe), IEEE S&P, USENIX Security, ACM CCS Automotive Security Workshop, DEF CON Car Hacking Village, Hardwear.io, TROOPERS, SAE WCX, IEEE VTC, ScapyCon Automotive.

### 13.6 OEM Testing Priorities for Zonal Architectures

1. **Ethernet backbone segmentation:** VLAN isolation, switch ACL enforcement, double-tag resistance.
2. **SOME/IP service discovery:** Unauthenticated service offer injection, MitM between zones.
3. **Central compute partition isolation:** Hypervisor escape paths, shared-memory side channels, DMA attack surfaces.
4. **OTA chain of trust:** Signing key protection, rollback resistance, multi-supplier firmware integrity.
5. **AUTOSAR Adaptive IAM:** Policy completeness, privilege escalation between Adaptive Applications.
6. **Zone ECU lateral movement:** Sensor compromise to actuator access across zone boundaries.
7. **HSM integration:** Key extraction resistance, secure boot chain continuity from zone ECU to HPC.

---

## 14. EVSE/Charging Infrastructure Attack Methodology

### 14.1 Overview: The Charging Attack Surface

Electric Vehicle Supply Equipment (EVSE) represents a new automotive attack surface that bridges the vehicle, the electrical grid, and networked infrastructure. Tobias Scharnowski's "Pedal to the Bare Metal" (Black Hat USA 2026, with Martin Covic, Fuzzware.io) demonstrated the first cross-device charging infrastructure worm.

### 14.2 Control Pilot Protocol Security (IEC 61851 / SAE J1772)

**Physical layer:**
The Control Pilot (CP) line in the charging cable carries signaling between vehicle and EVSE:
- **State A (standby):** +12V DC, no vehicle connected.
- **State B (vehicle detected):** +9V/−12V, vehicle connected but not requesting charge.
- **State C (charging):** +6V/−12V, vehicle requesting charge, EVSE supplying power.
- **State D (ventilation required):** +3V/−12V.
- **State E (no power):** 0V, short circuit or EVSE fault.
- **State F (EVSE error):** −12V.

PWM duty cycle on CP communicates available current capacity (e.g., 50% = 30A).

**Single Wire CAN (SWCAN) over Control Pilot:**
Tesla uses a proprietary protocol where the CP line carries SWCAN (Single Wire CAN) for communication between vehicle and Wall Connector. This enables:
- Vehicle identification and authentication.
- Firmware update delivery from vehicle to charger.
- Diagnostic communication.

**ISO 15118 / DIN 70121 -- Plug & Charge:**
For DC fast charging, the CP line also carries PLC (Power Line Communication) using HomePlug Green PHY:
- **SLAC (Signal Level Attenuation Characterization):** Pairing process between vehicle and EVSE.
- **SwRI vulnerability (CISA ICSA-25-303-01):** SLAC process vulnerability allowing unauthorized charging session establishment.
- ISO 15118-2 defines TLS-based Plug & Charge with X.509 certificates, but adoption is gradual.

### 14.3 Tesla Wall Connector Exploitation (Synacktiv, Pwn2Own Automotive 2025)

**Target hardware:** Tesla Universal Wall Connector Gen 3.
- ARM Cortex-M4 MCU.
- AzureWave AW-CU300 WiFi module (802.11b/g/n).
- FreeRTOS operating system.
- A/B firmware partition scheme for OTA updates.

**Synacktiv attack chain (CVE-2025-8321):**

1. **Diagnostic access:** Connected via SWCAN on the Control Pilot line. Hardware: Raspberry Pi relay for Proximity Pilot (PP) and CP signaling + modified USB-CAN adapter.
2. **Firmware downgrade:** Tesla had **no anti-rollback protection**. Used UDS flash procedure over SWCAN:
   ```
   Open diagnostic session → SecurityAccess → Erase passive slot →
   RequestDownload → TransferData (old firmware) → Slot switch → Reboot
   ```
   CAN ID 0x604, ISO-TP transport for UDS frames.
3. **Buffer overflow exploitation:** Downgraded to firmware version with known buffer overflow → RCE.

**Synacktiv Part 2 -- Anti-Rollback Bypass:**
After Synacktiv's disclosure, Tesla added anti-downgrade protection (security ratchet value). Synacktiv bypassed it via **partition table write / slot erase order-of-operations race:** by manipulating the order of slot operations during the flash procedure, they could bypass the ratchet check.

### 14.4 Scharnowski Firmware Rehosting Methodology (Fuzzware-Derived)

**Core approach:** Apply Fuzzware's MMIO-model-based rehosting to the Wall Connector's ARM Cortex-M4 firmware.

**Why rehosting matters for EVSE:**
- Hardware testing speed: ~1 input per few seconds on real hardware (CAN message → process → observe).
- Rehosted fuzzing speed: >1,000 inputs/second -- orders of magnitude faster.
- No risk of damaging physical hardware during testing.
- Reproducible crashes without physical setup.

**Rehosting procedure (adapted from Fuzzware methodology in Section 4):**

1. **Firmware acquisition:** Dump firmware from Wall Connector flash (SPI flash read or intercepted OTA update).
2. **Binary analysis:** Load into Ghidra, identify:
   - Vector table (reset handler, interrupt handlers).
   - MMIO peripheral regions (UART, SPI, CAN controller, WiFi module interface).
   - FreeRTOS task structure and scheduler.
3. **MMIO modeling:** Fuzzware's approach: instead of modeling every peripheral, let the fuzzer generate MMIO access patterns that explore firmware behavior. Key MMIO regions for Wall Connector:
   - CAN controller registers (SWCAN message reception).
   - WiFi module SPI interface (AW-CU300 command/response).
   - Flash controller (firmware update path).
4. **Fuzzing harness:** Target the UDS message processing path and WiFi command handling.
5. **Bug discovery:** Scharnowski found:
   - **Signed integer overflow in signature verification:** Led to large stack out-of-bounds write.
   - **Secure boot bypass:** Allowed unsigned code to persist across reboots.

### 14.5 The Charging Infrastructure Worm Chain

Scharnowski's key contribution: demonstrating a **cross-device worm** propagating through charging infrastructure without user interaction after initial plug-in.

**Propagation chain:**
```
Tesla Wall Connector (WiFi) ──► Alpine Infotainment System (WiFi)
         │
         ▼
  Autel MaxiCharger (Bluetooth) ──► ChargePoint Home Flex (Bluetooth)
```

**Propagation mechanisms:**
1. **Tesla Wall Connector → Alpine IVI:** WiFi-based exploitation. Wall Connector's AW-CU300 WiFi module used as pivot to reach nearby WiFi-enabled devices.
2. **Wall Connector → Autel MaxiCharger:** Bluetooth exploitation. Wall Connector's wireless interfaces reach Bluetooth-enabled chargers.
3. **Autel → ChargePoint:** Bluetooth-based lateral movement between chargers.

**Key properties:**
- No user interaction after initial vehicle plug-in.
- Exploits the physical proximity guaranteed by parking/charging infrastructure.
- Each compromised device becomes a new propagation point.
- Affects devices from different manufacturers (multi-vendor worm).

### 14.6 Reproducing the EVSE Research Methodology

**Equipment for EVSE security testing:**
| Equipment | Purpose | Approx. Cost |
|-----------|---------|-------------|
| Raspberry Pi 4/5 | CP/PP signal relay and UDS transport | ~$35-75 |
| USB-CAN adapter (modified for SWCAN) | SWCAN communication on CP line | ~$50-100 |
| SOIC-8 clip + CH341A | Firmware extraction from flash | ~$15 |
| Logic analyzer (Saleae Logic 8) | CP/PP signal analysis, SWCAN decode | ~$480 |
| Oscilloscope (Rigol DS1054Z) | CP PWM analysis, state machine verification | ~$350 |
| IEC 61851 test jig | Simulated EVSE/vehicle CP states | Custom build |
| HomePlug Green PHY evaluation board | ISO 15118 PLC testing | ~$100-200 |

**Step-by-step methodology for OEM teams:**

1. **Hardware identification:** Open EVSE unit, photograph PCB, identify MCU (datasheet), flash chips, wireless modules, CP line interface circuitry.
2. **Firmware acquisition:** SPI flash dump (SOIC-8 clip), or intercept OTA update over WiFi/SWCAN.
3. **Protocol analysis:** Capture CP line with oscilloscope and logic analyzer. Identify PWM parameters, state transitions, SWCAN traffic.
4. **UDS enumeration:** Connect via SWCAN, scan for UDS services (same methodology as CAN bus UDS in Section 8.10). Test SecurityAccess strength.
5. **Firmware rehosting:** Apply Fuzzware methodology (Section 4.2) to the extracted firmware. Target UDS handlers, WiFi command processing, and flash update code paths.
6. **Vulnerability validation:** Confirm discovered bugs on actual hardware via SWCAN or WiFi interface.
7. **Anti-rollback verification:** Attempt firmware downgrade to verify ratchet implementation. Test partition manipulation sequences.
8. **Wireless assessment:** Test WiFi (if present) and Bluetooth interfaces for vulnerabilities. Cross-reference with Bluetooth section (Section 7) methodologies.

### 14.7 Standards and Regulatory Context

| Standard | Scope |
|----------|-------|
| IEC 61851-1 | EV conductive charging -- general requirements |
| SAE J1772 | AC charging coupler (Type 1), CP/PP signaling |
| IEC 62196 | AC charging coupler (Type 2, Europe) |
| ISO 15118-2 | Vehicle-to-grid communication (PLC-based Plug & Charge) |
| DIN 70121 | DC fast charging communication (predecessor to ISO 15118) |
| ISO 15118-20 | Updated V2G communication (supports wireless) |
| IEC 61851-23 | DC EV charging station |
| SAE J3400 | NACS (North American Charging Standard, Tesla connector) |

---

## 15. Fault Injection and Secure Boot Attack Research

### 15.1 Fault Injection Fundamentals

Fault injection exploits the gap between a chip's logical security model and its physical reality. Every digital circuit relies on stable voltage, clock, and electromagnetic environment. Deliberately disrupting these during security-critical operations (signature verification, key comparison, privilege checks) can corrupt the outcome, bypassing protections that are logically sound.

**Fault injection techniques:**

| Technique | Mechanism | Precision | Equipment Cost | Invasiveness |
|-----------|-----------|-----------|---------------|-------------|
| Voltage glitching | Brief voltage drop/spike on power rail | ~10ns resolution | $100-500 (crowbar + Pico/FPGA) | Non-invasive (external pin) |
| Clock glitching | Brief clock frequency increase | Single-cycle | $100-500 (FPGA/ChipWhisperer) | Non-invasive (external pin) |
| EMFI (Electromagnetic) | EM pulse via coil near die | ~1mm spatial | $2,000-10,000 (Riscure EM-FI) | Non-invasive (no decap required for large features) |
| Laser fault injection | Focused laser on exposed die | ~1um spatial | $50,000+ (Riscure/Hamamatsu) | Semi-invasive (requires decapsulation) |
| Body biasing injection | Voltage applied to substrate | Broad | $500-2,000 | Semi-invasive (backside access) |

**What a fault does at the gate level:** A voltage glitch during a clock edge causes setup/hold time violations in flip-flops. The resulting bit flips are probabilistic -- the attacker controls when and where (spatially, for laser/EMFI) the fault occurs, but not which exact bits flip. Success requires repeated attempts with parameter sweeps.

### 15.2 Secure Boot Bypass via Fault Injection (Cristofaro Mune)

Mune (Riscure, now Keysight) developed the systematic methodology for attacking secure boot chains through fault injection, presented across Hardwear.io, Black Hat, and RECON conferences.

**Core insight:** A secure boot chain is a sequential series of signature verifications. Each stage verifies the next before transferring control. The attacker only needs to corrupt ONE verification to break the entire chain. The optimal target is the first mutable verification stage -- the point where ROM (immutable) transfers trust to flash (mutable).

**Attacking ARM TrustZone Secure Boot (Hardwear.io 2017):**

Target: ARM Cortex-A processor with TrustZone-based secure boot.

Attack methodology:
1. **Chain analysis:** Map the full boot sequence: BootROM -> BL1 (trusted firmware) -> BL2 (trusted bootloader) -> BL31 (secure monitor) -> BL33 (normal world bootloader) -> OS.
2. **Target selection:** Identify which stages perform signature verification and which are ROM vs. flash-resident.
3. **Timing characterization:** Use power trace (oscilloscope on VCC) or EM probe to identify the signature verification window -- RSA/ECDSA verification creates a distinctive power signature lasting milliseconds.
4. **Glitch parameter search:** Sweep voltage drop amplitude (typically 0.3-0.8V below nominal), glitch width (5-50ns), and timing offset relative to trigger point.
5. **Verification bypass:** Successful glitch during the final comparison (memcmp of computed vs. expected hash, or branch on verification result) causes the check to pass with invalid firmware.

**Key findings:**
- The verification function's return value (typically 0 = success, nonzero = failure) is the highest-value target -- a single bit flip in the return value or the conditional branch bypasses all cryptographic strength.
- RSA-PSS and ECDSA are equally vulnerable at the comparison stage -- the cryptographic algorithm strength is irrelevant when the fault targets the result check.
- Countermeasure: double-check verification (verify twice, compare results) raises the bar but is still vulnerable to repeated or precisely timed faults.

**Automotive relevance:** Automotive ECUs use identical ARM TrustZone and secure boot architectures. AURIX TriCore and RH850 have equivalent HSM-based secure boot that presents the same attack surface at the verification stage.

### 15.3 Voltage Fault Injection on ARM (Niek Timmers)

Timmers (Riscure, now independent) produced the definitive publications on voltage glitching against ARM processors.

**"Controlling PC on ARM Using Fault Injection" (FDTC 2016):**

Demonstrated that voltage glitching an ARM Cortex-A processor during instruction execution can corrupt the program counter (PC), redirecting execution to an attacker-controlled address. This converts a fault injection into arbitrary code execution -- not just a bypass.

Key results:
- Single glitch -> PC corruption with controllable offset.
- Attacker pre-positions shellcode in memory (e.g., via DMA, debug interface, or normal user-space allocation).
- Glitch redirects PC to shellcode location.
- Demonstrated on Raspberry Pi (BCM2835, ARM11) and i.MX53 (Cortex-A8).

**"Escalating Privileges in Linux Using Voltage Fault Injection" (FDTC 2017, with Mune):**

Target: Linux kernel privilege check on ARM.

Attack chain:
1. Normal user-space process calls a privileged operation (e.g., `setuid(0)`).
2. Kernel checks credentials -- the `if (uid != 0) return -EPERM;` branch.
3. Voltage glitch timed to the credential check corrupts the branch outcome.
4. Kernel grants root privileges to unprivileged process.

Equipment: ChipWhisperer-Lite ($250) + crowbar MOSFET circuit + GPIO trigger from target.

**Timing the glitch (Timmers methodology):**
1. Insert a software trigger (GPIO toggle) near the target operation.
2. Sweep glitch timing in 1ns steps across a window around the trigger.
3. Record outcomes: normal (no effect), reset (too aggressive), interesting (corrupted behavior).
4. Narrow the parameter space to the "interesting" region.
5. Repeat with finer resolution until reliable bypass achieved.

**"Bypassing Secure Boot Using Fault Injection" (Riscure whitepaper):**

Generalized secure boot bypass methodology applicable to any processor:
1. Identify the signature verification function in the bootloader.
2. Determine when it executes (power/EM side-channel trace during boot).
3. Apply fault during the verification result check.
4. Boot unsigned/modified firmware.

Demonstrated bypass times: typically 100-10,000 attempts with voltage glitching, achievable in minutes to hours depending on parameter search space.

### 15.4 Electromagnetic Fault Injection (EMFI)

EMFI uses a coil driven by a high-voltage pulse to induce currents in the chip die, causing localized faults without modifying the power supply.

**Advantages over voltage glitching:**
- Spatial selectivity: faults can target specific die regions.
- Non-invasive: no electrical connection to the target needed (coil held above package).
- Bypasses on-chip voltage glitch detectors (no change to external VCC).

**Equipment:**
- Riscure EM-FI Transient Probe (~$5,000-10,000): professional EMFI tool with precision XYZ positioning.
- DIY: high-voltage pulser (e.g., PicoScope signal generator + MOSFET driver) + hand-wound coil. Less precise but functional for research.
- ChipWhisperer Husky with CW521 EM Probe: mid-range option (~$1,500 total).

**EMFI for secure boot bypass:** Position coil over the processor die area responsible for boot code execution. Trigger EMFI pulse during signature verification window. Spatial scanning (XY grid) + timing sweep to find the vulnerable spot.

### 15.5 Automotive Fault Injection Applications

**Direct automotive precedent:**
- **Melching RH850 glitch (Section 8.4):** Voltage glitching to bypass programmer-disabled check on Renesas RH850 in Toyota EPS. Crowbar circuit + Raspberry Pi Pico. Both VCL pins must be glitched simultaneously (dual-core lockstep).
- **Timmers/Mune Linux privilege escalation:** Directly applicable to Linux-based IVI systems and gateway ECUs running Linux.

**High-value automotive targets for fault injection:**
1. **Secure boot on AURIX TriCore:** HSM verifies application firmware signature at boot. Glitch during HSM verification -> boot unsigned firmware.
2. **RH850 ICU-M HSM:** Similar secure boot chain. Debug access check bypassable via glitching (demonstrated by Melching).
3. **NXP S32K3 HSE:** Lifecycle-based debug authentication. Glitch during lifecycle check -> debug access on production devices.
4. **Qualcomm/NXP i.MX application processors (IVI):** ARM TrustZone secure boot chain. Timmers' methodology directly applicable.
5. **OTA update verification:** Glitch during firmware signature check in the update agent -> install modified firmware.

**Countermeasures and their limitations:**

| Countermeasure | Effectiveness | Bypass |
|---------------|--------------|--------|
| Voltage glitch detectors | Catches simple glitches | EMFI bypasses; very short glitches may evade |
| Double verification | Requires two faults | Repeated glitching; both checks in same timing window |
| Instruction duplication | Requires fault on both copies | Laser/EMFI spatial targeting |
| Sensor mesh (tamper detect) | Detects decapsulation | Non-invasive EMFI; voltage glitching without decap |
| Randomized timing (jitter) | Widens search space | More attempts needed, not a fundamental barrier |

### 15.6 Fault Injection Threat Model

| Attack | Target | Prerequisite | Impact | Repeatability |
|--------|--------|-------------|--------|---------------|
| Secure boot bypass (VGlitch) | Boot signature verification | Physical access + power rail tap | Boot unsigned firmware | Per-ECU, minutes to hours |
| Debug unlock (VGlitch) | Debug access check | Physical access + power rail tap | Full firmware dump/debug | Per-ECU (Melching RH850 demonstrated) |
| Privilege escalation (VGlitch) | Linux kernel credential check | Physical access + power rail tap | Root on Linux ECU | Per-device, applicable to IVI |
| PC corruption -> RCE | Instruction execution | Physical access + power rail tap | Arbitrary code execution | Probabilistic, requires parameter tuning |
| Secure boot bypass (EMFI) | Boot signature verification | Physical access + EM probe | Boot unsigned firmware | Per-ECU, bypasses glitch detectors |
| Key extraction (DFA) | Crypto operation | Physical access + fault + traces | Secret key recovery | Per-key, requires multiple faulted operations |

---

## 16. Side-Channel Analysis

### 16.1 Power Analysis Fundamentals (Stefan Mangard, TU Graz)

Mangard (TU Graz, now also NXP Semiconductors) authored "Power Analysis Attacks: Revealing the Secrets of Smart Cards" (Springer, 2007, with Elisabeth Oswald and Thomas Popp) -- the foundational textbook for hardware side-channel analysis.

**Physical basis:** CMOS logic gates consume measurable current during state transitions (0->1 and 1->0). The instantaneous power consumption of a chip correlates with the data being processed. This creates an information leakage channel from the physical layer to an external observer with an oscilloscope on the power supply.

**Simple Power Analysis (SPA):**
- Direct visual inspection of a single power trace during cryptographic operation.
- AES rounds, RSA square-and-multiply pattern visible in the trace.
- RSA: square operations (short pattern) vs multiply operations (longer pattern) reveal individual key bits.
- Requires: oscilloscope, current probe or shunt resistor on VCC/GND.

**Differential Power Analysis (DPA, Kocher et al. 1999):**
- Statistical analysis of many power traces (hundreds to thousands) captured during repeated cryptographic operations with known or partially known inputs.
- Attack model: hypothesize a subkey value -> predict intermediate value (e.g., S-box output) -> correlate prediction with measured power at that time point.
- The correct subkey hypothesis produces a statistically significant correlation; incorrect hypotheses produce noise.
- Breaks AES-128 key byte-by-byte: 16 x 256 hypotheses = 4,096 correlation tests.

**Correlation Power Analysis (CPA, Brier et al. 2004):**
- Refined DPA using Pearson correlation coefficient with a power model (Hamming weight or Hamming distance of intermediate values).
- More efficient: requires fewer traces than classical DPA.
- Standard attack for AES, DES, and other block ciphers in hardware.

**Electromagnetic Analysis (EMA/DEMA):**
- Same statistical methods as DPA/CPA but using electromagnetic emanations instead of power consumption.
- EM probe (near-field) placed close to the chip surface captures local emissions.
- Advantages: spatial resolution (different chip regions emit independently), non-invasive, works even with on-chip power filtering/decoupling.

**Template Attacks (Chari et al. 2002):**
- Most powerful side-channel attack in an information-theoretic sense.
- Phase 1 (profiling): attacker has an identical device with known key. Captures many traces, builds multivariate Gaussian templates for each possible key value.
- Phase 2 (attack): capture a single trace from the target device. Maximum likelihood classification against templates.
- Can succeed with as few as ONE trace from the target.

### 16.2 Microarchitectural Side Channels (TU Graz -- Gruss, Lipp, Schwarz)

The TU Graz IAIK group (Daniel Gruss, Moritz Lipp, Michael Schwarz, with collaborators) discovered the class of microarchitectural side-channel attacks that broke fundamental CPU security assumptions.

**Meltdown (CVE-2017-5754, 2018):**
- Exploits out-of-order execution on Intel CPUs to read arbitrary kernel memory from user space.
- CPU speculatively accesses kernel memory before the permission check completes; speculative access leaves cache footprint.
- Attacker measures cache timing (Flush+Reload) to extract the speculatively accessed data.
- Breaks kernel address space layout randomization (KASLR) and all kernel memory isolation.
- Affected: all Intel CPUs from 2011-2018, some ARM Cortex-A75.

**Spectre (CVE-2017-5753 / CVE-2017-5715, 2018, with Paul Kocher et al.):**
- Variant 1 (bounds check bypass): Speculative execution past array bounds check leaks out-of-bounds data through cache side channel.
- Variant 2 (branch target injection): Attacker trains the branch predictor to speculatively execute attacker-chosen code (gadgets) in victim's context.
- Affects virtually all modern CPUs (Intel, AMD, ARM).
- Much harder to mitigate than Meltdown; requires software changes (retpolines, LFENCE) and microcode updates.

**Cache Side-Channel Primitives:**

| Technique | Mechanism | Shared Resource | Resolution |
|-----------|-----------|----------------|------------|
| Flush+Reload | Evict cache line, time reload | Shared memory (e.g., shared library) | Cache line (64 bytes) |
| Prime+Probe | Fill cache set, time own access | Cache set | Cache set |
| Evict+Reload | Evict via cache contention | Cache set | Cache set |
| Flush+Flush | Evict, time the flush itself | Shared memory | Cache line |

**Platypus (2020, Lipp et al.):**
- Software-based power side channel using Intel RAPL (Running Average Power Limit) interface.
- No physical access required -- reads power consumption from software via unprivileged MSR.
- Demonstrated AES key recovery and SGX enclave data extraction through software power monitoring.

**Automotive relevance of microarchitectural attacks:**
- **Zonal HPC platforms** consolidate IVI (untrusted, internet-connected) and ADAS (safety-critical) on a single high-performance SoC with shared caches and memory hierarchy.
- Spectre/Meltdown-class attacks threaten isolation between domains on shared CPUs, especially under hypervisors (ACRN, Xen, QNX Hypervisor).
- Cache side channels could leak ADAS sensor data or cryptographic keys to a compromised IVI partition.
- ARM big.LITTLE and DynamIQ configurations in automotive SoCs (NXP S32G, Qualcomm SA8155P) share L3 cache across heterogeneous cores.
- AUTOSAR Adaptive applications sharing an SoC are vulnerable if cache partitioning (Intel CAT, ARM MPAM) is not enforced.

### 16.3 Automotive Cryptographic Attacks (KU Leuven COSIC Group)

The COSIC (Computer Security and Industrial Cryptography) research group at KU Leuven (Bart Preneel, Ingrid Verbauwhede, Benedikt Gierlichs, Flavio Garcia, Lennert Wouters) has produced the most impactful series of automotive key system attacks.

**Dismantling Megamos Crypto (Garcia et al., USENIX Security 2015):**

Target: Megamos transponder -- immobilizer system used across the VW Group (VW, Audi, Seat, Skoda) and other manufacturers in hundreds of millions of vehicles.

Attack: Reverse-engineered the proprietary Megamos Crypto cipher. Three attacks demonstrated:
1. Correlation attack recovering the 96-bit secret key from ~10 authentication traces.
2. Algebraic attack reducing key space to practical brute-force.
3. Cryptographic weakness in the cipher's LFSR structure.

**Legal note:** VW obtained a UK High Court injunction delaying publication by two years (2013-2015). The court required redacting one key table. This is the most significant legal challenge to automotive security research publication.

**Gone in 360 Seconds: Hijacking with Hitag2 (Garcia et al., USENIX Security 2012):**

Target: NXP Hitag2 transponder -- immobilizer in millions of vehicles (Opel, Fiat, Citroen, Peugeot, Nissan, and others).

Attack: Hitag2 uses a 48-bit LFSR cipher with a 48-bit secret key. Developed a cryptanalytic attack requiring:
1. Eavesdrop 4-8 authentication sessions (wireless, using Proxmark or equivalent).
2. Offline key recovery in minutes on a laptop.
3. Emulate the transponder to start the vehicle.

**Relay and Crypto Attacks on Passive Keyless Entry (Wouters et al.):**

**Tesla Model S Key Fob Cloning (IACR TCHES 2019):**
- Tesla Model S used DST40 cipher (Texas Instruments) with a 40-bit key in the key fob.
- 40-bit key space brute-forceable: built 6TB precomputation table (time-memory trade-off).
- Attack: capture two authentication challenges/responses via Proxmark3 -> table lookup -> clone key fob in seconds.
- Tesla patched via OTA: added PIN-to-drive, upgraded to more secure fob cipher.

**Tesla Model X Key Fob Takeover (CCS 2021, Wouters):**
- BLE-based firmware update mechanism in Model X key fob had no authentication.
- Attack chain:
  1. Wake the key fob via BLE (within ~5m of car or fob).
  2. Push malicious firmware update to the fob via BLE (firmware downgrade, no signature verification on fob).
  3. Extract the pairing secret from the fob's modified firmware.
  4. Use the secret to send valid unlock/start commands to the vehicle.
- Total attack time: ~90 seconds once setup is prepared.
- Equipment: Raspberry Pi + CAN shield + modified key fob + BLE adapter (~$200 total).

**KeeLoq Cryptanalysis (Garcia et al., 2008):**
- KeeLoq: Microchip Technology rolling code cipher used in garage doors and some aftermarket car alarm/key systems.
- Broke the cipher via side-channel analysis of the key fob's KeeLoq IC.
- DPA on the key fob during transmission -> extracted device key.
- Algebraic attack on the cipher: reduced effective key space.

### 16.4 Side-Channel Testing Methodology for Automotive

**Power/EM analysis workflow:**
1. **Probe placement:** Shunt resistor on VCC/GND rail for power, or EM near-field probe over target IC.
2. **Trigger:** GPIO pin, SPI chip-select, or pattern trigger on oscilloscope.
3. **Trace acquisition:** Capture 1,000-100,000 traces of the target operation with known/varied inputs.
4. **Alignment:** Time-align traces using cross-correlation or pattern matching.
5. **Attack:** Apply CPA/DPA against hypothesized intermediate values.
6. **Validation:** Verify recovered key against known test vectors.

**Microarchitectural testing:**
1. Identify shared resources between security domains on the automotive SoC.
2. Test cache partitioning enforcement (Intel CAT, ARM MPAM).
3. Measure cross-domain information leakage via Flush+Reload or Prime+Probe.
4. Test Spectre gadget availability in kernel and hypervisor code paths.
5. Verify RAPL/power monitoring is restricted from unprivileged contexts.

### 16.5 Side-Channel and Fault Injection Threat Model

| Attack | Target | Prerequisite | Impact | Repeatability |
|--------|--------|-------------|--------|---------------|
| DPA/CPA on HSM | AES/CMAC key during SecOC operation | Physical access + EM/power probe | SecOC key extraction | Per-ECU, 1000+ traces |
| SPA on RSA/ECC | Secure boot signature verification | Physical access + oscilloscope | Private key recovery | Per-device, single trace possible |
| Template attack | Any crypto operation | Identical reference device + physical access | Key recovery from few traces | Per-device family |
| Key fob crypto (Megamos) | Immobilizer authentication | Wireless eavesdrop (Proxmark3) | Vehicle theft | Per-vehicle, minutes |
| Key fob crypto (Hitag2) | Immobilizer authentication | Wireless eavesdrop | Vehicle theft | Per-vehicle, minutes |
| Key fob clone (DST40) | PKES authentication | Wireless eavesdrop + precomputation | Vehicle theft | Per-vehicle, seconds |
| Key fob BLE takeover | Firmware update mechanism | BLE proximity (~5m) | Vehicle theft | Per-vehicle, ~90 seconds |
| Cache side channel | Cross-domain isolation | Code execution in less-trusted domain | ADAS/crypto data leak | Architecture-dependent |
| Spectre on shared SoC | Speculative execution | Code execution in any domain | Cross-domain data read | CPU-dependent |

---

## 17. AV Computing Platforms and NVIDIA Jetson Security

### 17.1 NVIDIA Jetson Platform Architecture

The NVIDIA Jetson family is the dominant compute platform for autonomous driving development and production ADAS, running the perception, planning, and control stacks that make vehicles drive themselves.

**Jetson module family (security research relevant):**

| Module | CPU | GPU | Use Case |
|--------|-----|-----|----------|
| Jetson AGX Xavier | 8-core Carmel (ARMv8.2) | 512-core Volta | L2+ ADAS dev, robotaxi prototyping |
| Jetson AGX Orin | 12-core Cortex-A78AE (lockstep-capable) | 2048-core Ampere | L2+/L4 ADAS production, AV compute |
| Jetson Orin NX | 8-core Cortex-A78AE | 1024-core Ampere | Mid-range ADAS, sensor processing |
| Jetson Orin Nano | 6-core Cortex-A78AE | 512-core Ampere | Edge inference, low-cost ADAS |

**NVIDIA DRIVE platform (automotive-grade Jetson):**

| Platform | Configuration | Target |
|----------|---------------|--------|
| DRIVE AGX Orin | Dual Orin SoCs, ASIL-D certified paths | L2+/L4 production vehicles |
| DRIVE Thor | Next-gen centralized compute (2000 TOPS), Blackwell GPU arch | L4 robotaxi, centralized vehicle computer |
| DRIVE Hyperion | Full AV reference platform (compute + sensors + software) | Development and validation |

**Boot chain (Jetson AGX Orin):**
```
BootROM (mask ROM, immutable)
  -> MB1 (Microboot1, runs on BPMP-FW / Boot and Power Management Processor)
    -> MB2 (Microboot2, ARM Cortex-R5 or A78AE boot core)
      -> TOS / OP-TEE (Trusted OS in ARM TrustZone Secure World)
        -> CBoot / UEFI (bootloader in Normal World)
          -> Linux kernel / DriveOS (QNX on DRIVE platform)
```

**Security features:**
- **PKC Secure Boot:** RSA-2048 or RSA-3072 chain of trust. Public key hash burned into ODM fuses. Each boot stage verifies the next stage's signature against the fused key hash.
- **SBK (Secure Boot Key):** AES-256 key burned into fuses for firmware encryption-at-rest. Prevents offline firmware analysis without key extraction.
- **Trusty / OP-TEE:** ARM TrustZone TEE for key storage, DRM, secure operations. Runs alongside Normal World OS.
- **Debug authentication:** JTAG/debug access gated by authentication certificate chain. Debug fuse disables unauthenticated debug in production.
- **ODM production fuse lock:** One-time programmable fuses that lock boot security configuration. Once blown, cannot be reverted.

### 17.2 Jetson Boot Chain Security Research (Berard & Music, Quarkslab/Synacktiv)

David Berard and Vincent Music (Quarkslab, later Synacktiv) presented the definitive Jetson security research at OffensiveCon 2023 and SSTIC 2023: "A Deep Dive into the Security of NVIDIA Jetson."

**Methodology:**
1. **Boot chain mapping:** Identify every stage and its trust boundary. Enumerate which stages are ROM-based (immutable) vs flash-based (mutable).
2. **Recovery mode analysis:** Jetson's USB Recovery Mode (RCM/APX) is a BootROM-level USB interface activated by holding the recovery button during power-on. It accepts signed payloads for flashing.
3. **Parser attack surface:** MB1 and MB2 parse device tree blobs (DTB), BCT (Boot Configuration Table), and other binary structures. Parser bugs in these stages execute before signature verification completes on some configurations.
4. **CBoot/UEFI analysis:** CBoot (legacy) and UEFI (Orin+) are large codebases with standard bootloader attack surface -- file system parsing, image loading, device tree handling.

**Key findings:**
- **RCM as persistent attack surface:** Even on production-fused devices, the RCM USB interface remains active. While it only accepts signed payloads, the RCM handler itself is BootROM code that parses USB descriptors and binary headers -- any parser bug here is unfixable.
- **MB1/MB2 device tree parsing:** Buffer overflow vulnerabilities in device tree blob parsing. The DTB is loaded from flash before full signature chain completion in certain boot flows, creating a window for attack from modified flash contents.
- **Secure boot bypass chain:** On pre-Orin platforms (Xavier), demonstrated a chain: flash modification -> parser bug in early boot -> code execution before PKC verification -> persistent compromise despite secure boot being enabled.
- **CBoot vulnerabilities:** Multiple memory corruption bugs in CBoot's filesystem and image handling code. UEFI replacement on Orin addresses some but introduces the standard UEFI attack surface (efivar, capsule update, runtime services).

**Fault injection angle (connects to Section 15):**
- Orin's Cortex-A78AE cores run in split-lock or lockstep mode. Lockstep provides redundancy against single-event upsets but does NOT protect against deliberate fault injection where both cores receive the same glitch.
- BPMP (Cortex-R5) runs MB1 as a single core -- standard voltage/EMFI glitching applies (see Timmers methodology, Section 15.3).
- PKC signature verification in MB1 is the primary fault injection target: glitch the RSA verification return value to accept a modified MB2.

### 17.3 NVIDIA DRIVE Platform Security Architecture

DRIVE platforms add automotive-grade features on top of Jetson silicon:

**DriveOS architecture:**
- **Hypervisor layer:** QNX Hypervisor (see Section 18) partitions the SoC into safety and non-safety domains.
- **Safety domain:** QNX RTOS running ASIL-D certified perception/planning (lockstep Cortex-A78AE cores, ECC memory).
- **Linux/Android guest:** IVI, connectivity, OTA update client -- treated as untrusted.
- **GPU partitioning:** Multi-Instance GPU (MIG) on Orin/Thor allows hardware-isolated GPU slices per VM. Critical for ensuring compromised IVI cannot read ADAS neural network inference data via shared GPU memory.

**Inter-SoC communication (dual-Orin DRIVE AGX):**
- Two Orin SoCs connected via high-speed NVLink or PCIe fabric.
- Primary/secondary architecture: one SoC handles sensor input pipeline, the other runs planning/control.
- Security boundary: a compromised secondary SoC can send malicious planning outputs to the primary SoC's actuator interface.
- Communication integrity: NVLink does not provide cryptographic authentication -- relies on the hypervisor and hardware isolation for security.

### 17.4 AV Sensor Stack Attack Surface

**Physical sensor attacks (direct relevance to AV board security):**

| Sensor | Attack | Research | Equipment |
|--------|--------|----------|-----------|
| Camera | Adversarial patches (stop signs, lane markers) | Eykholt et al. 2018 "Robust Physical-World Attacks on Deep Learning" | Printed patches, projector |
| Camera | Blinding / saturation | Petit & Shladover 2015 "Potential Cyberattacks on Automated Vehicles" | Laser pointer, IR LED array |
| LiDAR | Spoofing (inject phantom objects) | Cao et al. 2019 "Adversarial Objects Against LiDAR-Based AV Systems" (USENIX Security) | Laser + pulse generator (~$500) |
| LiDAR | Relay/replay attack | Shin et al. 2017 "Illusion and Dazzle" | Photodetector + laser |
| Radar | Ghost target injection | Chauhan et al. 2014 "Platform for Automotive Radar Spoofing" | SDR + RF amplifier |
| Ultrasonic | Jamming / spoofing | Yan et al. 2016 "Can You Trust Autonomous Vehicles" | Ultrasonic transducer (~$10) |
| GNSS/GPS | Spoofing (route deviation) | Humphreys et al. 2008 (UT Austin), Regulus Cyber 2019 (Tesla) | HackRF + GPS-SDR-SIM (~$300) |
| IMU | Acoustic injection (resonant frequency) | Tu et al. 2018 "Injected and Delivered: Fabricating Implicit Control over Actuation Systems" | Speaker at resonant freq |

**Sensor fusion confusion:**
- Multi-sensor fusion (camera + LiDAR + radar) is designed for redundancy but creates attack opportunities when sensors disagree.
- Inject a phantom object on LiDAR that is invisible to camera: the fusion algorithm must decide whether to trust the LiDAR or camera. Different fusion strategies (early fusion, late fusion, mid-level) have different failure modes.
- Research: Cao et al. 2021 "Invisible for both Camera and LiDAR" (CVPR) -- simultaneous physical-domain attack fooling both modalities.

### 17.5 AV Platform Debug and Development Interfaces

**Attack surfaces specific to Jetson/DRIVE boards:**

| Interface | Location | Security State | Attack Use |
|-----------|----------|---------------|------------|
| USB Recovery Mode (RCM) | Micro-USB / USB-C | Always active (BootROM) | Signed payload delivery, parser attack surface |
| JTAG (cJTAG/SWD) | 10-pin header or test points | Fuse-gated (debug auth) | Full system debug if unfused or auth bypassed |
| UART debug console | 40-pin header pins 8/10 | Often enabled in dev, disabled in prod | U-Boot/kernel shell, boot log analysis |
| eMMC / UFS direct access | BGA pads (requires rework) | No auth (physical access = read/write) | Firmware extraction, modification before boot |
| PCIe | M.2 / standard connector | DMA-capable | DMA attacks against host memory, IOMMU bypass |
| Ethernet (management) | RJ45 | SSH/serial-over-LAN in dev | Network-based access to dev builds |
| SPI flash (boot) | SOIC-8/16 on carrier board | No auth (physical) | BCT/bootloader modification |

**Production lock-down gaps:**
- Developer kits ship with debug UART active, JTAG unfused, and RCM accepting unsigned payloads. Production fusing locks these down, but many OEM prototypes and early production units have incomplete fusing.
- ODM fuse lock is irreversible: a single mistake in the fuse configuration bricks the module. This creates incentive for OEMs to delay fusing, leaving debug interfaces open longer than intended.
- eMMC/UFS physical access bypasses all software security: an attacker who desolders the storage can read/modify firmware regardless of secure boot configuration.

### 17.6 Key AV Security Research Talks and Publications

| Researcher / Group | Topic | Venue | Key Finding |
|-------------------|-------|-------|-------------|
| David Berard & Vincent Music (Quarkslab/Synacktiv) | Jetson boot chain exploitation | OffensiveCon 2023, SSTIC 2023 | MB1/MB2 parser bugs, secure boot bypass on Xavier |
| Kevin Chung (NCC Group) | NVIDIA Jetson security assessment | NCC Group blog 2022 | JTAG debug access, UART console exposure, dev-kit default security |
| Riscure | Jetson Orin secure boot analysis | Riscure blog/whitepaper | Fault injection on BPMP MB1, PKC bypass feasibility |
| Regulus Cyber | Tesla Autopilot GPS spoofing | 2019 demonstration | Caused route deviation via GPS spoofing on Model 3 |
| Keen Security Lab (Tencent) | Tesla Autopilot lane recognition | REcon 2020, Black Hat USA 2020 | Adversarial examples causing lane departure, Autopilot manipulation via crafted road markings |
| Takahiro Matsuki (Panasonic) | Vehicle SOC security analysis | escar / JSAE conferences | ADAS SoC boot security, HSM integration gaps |
| Erazo & GoblinSec | IVI head unit firmware extraction | DEF CON CHV, YouTube | Jetson-based IVI teardown, UART/eMMC extraction |
| Petit & Shladover | Automated vehicle cyber-physical attacks | Transportation Research Record 2015 | Taxonomy of sensor attacks on AV (camera, LiDAR, radar, GPS) |
| Cao et al. (Michigan) | LiDAR spoofing on AV | USENIX Security 2019, CCS 2019 | Injected phantom obstacles causing emergency braking |
| Jonathan Petit (Argus/Continental) | AV sensor security | Multiple (2015-2023) | Systematic sensor attack/defense framework |

---

## 18. Automotive Hypervisor Security Patterns

### 18.1 Automotive Hypervisor Landscape

Modern automotive SoCs consolidate multiple domains (ADAS, IVI, cluster, body control) onto a single chip. Hypervisors provide the isolation between these domains.

**Type 1 (bare-metal) hypervisors used in automotive:**

| Hypervisor | Vendor | Architecture | Automotive Use | Safety Cert |
|-----------|--------|--------------|---------------|-------------|
| QNX Hypervisor | BlackBerry QNX | Microkernel, ARM/x86 | DRIVE platform, most OEM production | ISO 26262 ASIL-D |
| Xen on ARM | Open source (Xilinx/AMD, EPAM) | Type 1, para-virtualization | Renesas R-Car, some OEM platforms | ASIL-B (with patches) |
| ACRN | Intel (open source) | Lightweight Type 1 | Intel-based IVI + ADAS | Pre-certification |
| PikeOS | SYSGO | Separation kernel | Avionics crossover, some OEM | DO-178C DAL-A, ASIL-D |
| L4Re / Fiasco.OC | Kernkonzept (TU Dresden) | L4-family microkernel | Research, some European OEM | ASIL-D (pending) |
| COQOS Hypervisor SDK | OpenSynergy (Continental) | Virtualization layer | Continental platforms | ISO 26262 |
| Gunyah | Qualcomm (open source, BSD) | Capability-based microkernel at EL2 | Snapdragon SA8155P/SA8295P/SA8775P (GM, BMW, Mercedes, Stellantis) | Targeting ASIL-B/D |
| seL4 | UNSW/CSIRO (Proofcraft) | Formally verified microkernel | Research, defense, emerging automotive | Formally proven isolation |

**Mixed-criticality consolidation pattern:**
```
+-------------------------------------------------------------------+
| SoC (e.g., Qualcomm SA8155P / NXP S32G / Renesas R-Car H3)      |
|                                                                   |
|  +-------------+  +-------------+  +-------------+  +---------+  |
|  |  ADAS VM    |  |  IVI VM     |  | Cluster VM  |  | OTA VM  |  |
|  |  QNX RTOS   |  |  Linux/     |  | QNX RTOS    |  | Linux   |  |
|  |  ASIL-D     |  |  Android    |  | ASIL-B      |  | QM      |  |
|  |  (trusted)  |  |  (untrusted)|  | (trusted)   |  | (QM)    |  |
|  +------+------+  +------+------+  +------+------+  +----+----+  |
|         |                |                |               |       |
|  +------+----------------+----------------+---------------+----+  |
|  |              Hypervisor (Type 1)                            |  |
|  |   CPU scheduling, memory partitioning, interrupt routing    |  |
|  +-------------------------------------------------------------+  |
|                                                                   |
|  +-------------------------------------------------------------+  |
|  |  Hardware: ARM cores, GPU, DLA, ISP, shared L3 cache,       |  |
|  |  DRAM controller, SMMU/IOMMU, GIC, timers                  |  |
|  +-------------------------------------------------------------+  |
+-------------------------------------------------------------------+
```

The fundamental security question: can a compromised IVI (internet-connected, app store, browser, media codecs) reach the ADAS domain through the shared hardware?

### 18.2 QNX Hypervisor Security Research

QNX is the dominant automotive hypervisor, present in 175M+ vehicles (BlackBerry claim). Its microkernel architecture makes it a unique target.

**Microkernel security model:**
- Minimal kernel (~100K lines of code): only scheduling, IPC, interrupt dispatch, and memory management run in kernel mode.
- All drivers, filesystems, networking, and services run as user-space processes with restricted privileges.
- IPC via message passing: processes communicate through the kernel's message-passing facility, creating explicit, auditable communication channels.
- Process-level memory protection: each process has its own virtual address space; a crash in one driver does not affect others.

**Security research and CVEs:**

| CVE / Research | Description | Impact | Researcher |
|---------------|-------------|--------|------------|
| CVE-2021-22156 (BadAlloc) | Integer overflow in memory allocator (C runtime) | RCE in affected services | Microsoft Section 52 |
| CVE-2021-32025/32026 | Kernel IPC resource exhaustion | DoS from unprivileged process | QNX advisory |
| Alexander Plasencia | QNX exploitation techniques | Kernel exploit methodology | Multiple conf. talks |
| NCC Group | QNX IPC audit methodology | IPC channel enumeration, service hardening | NCC blog/whitepapers |
| Argus Cyber Security | QNX hypervisor escape research | VM boundary testing | Argus (Continental) |

**QNX-specific attack surface:**
- **IPC message parsing:** Every QNX service receives IPC messages. A malformed message to a privileged service (e.g., `io-pkt` networking, `devc-*` serial drivers) can trigger memory corruption in that service.
- **Resource manager interface:** QNX exposes hardware as resource managers (like `/dev/` nodes in Linux). Open, read, write, devctl calls to resource managers are IPC messages -- each is a parser attack surface.
- **`procnto` kernel:** While small, the QNX kernel handles all IPC routing. Bugs in the kernel's message dispatch, timer handling, or scheduler are privilege escalation to hypervisor level.
- **Adaptive partitioning:** QNX's CPU budget partitioning can be misconfigured, allowing a runaway IVI guest to starve the ADAS partition of CPU time.

### 18.3 Qualcomm Gunyah Hypervisor

Gunyah is Qualcomm's open-source (BSD license) Type 1 hypervisor, purpose-built for Snapdragon automotive and mobile SoCs. Open-sourced 2022-2023 via `quic/gunyah-hypervisor` on GitHub. Increasingly relevant as Qualcomm's Snapdragon Digital Chassis wins production automotive sockets.

**Architecture -- split-privilege design:**

The key architectural difference from QNX: Gunyah separates the hypervisor core from VM management.

```
Gunyah Architecture:
+----------------------------------------------------------+
|  Resource Manager VM (privileged Linux guest)            |
|  - VM lifecycle management (create, destroy, configure)  |
|  - Device assignment (passthrough, virtio backends)      |
|  - Memory mapping between VMs                            |
|  - Runs full Linux -- LARGE attack surface               |
+---------------------------+------------------------------+
                            |  hypercalls (capability-gated)
+---------------------------+------------------------------+
|  Gunyah Hypervisor Core (EL2, ~50K LOC)                 |
|  - Capability enforcement (unforgeable integer handles)  |
|  - Stage-2 page tables (memory isolation per VM)         |
|  - vCPU scheduling                                       |
|  - Doorbell dispatch (inter-VM notifications)            |
|  - SMMU/SID configuration                                |
+----------------------------------------------------------+
|  Hardware: Snapdragon SoC (Kryo/Cortex-A, Adreno GPU,   |
|  Hexagon DSP, Spectra ISP, NPU)                         |
+----------------------------------------------------------+
```

**Capability-based security model:**
- Every resource (memory region, vCPU, interrupt, doorbell, message queue) is represented by a capability -- an unforgeable integer handle scoped to the owning VM.
- VMs can only operate on resources they hold capabilities for. The hypervisor core enforces this at every hypercall.
- Capabilities can be delegated (a VM grants a subset of its capabilities to another VM) but cannot be forged or escalated.
- Contrast with QNX: QNX uses POSIX-style permissions and channel IDs; Gunyah uses object capabilities -- a stricter model when implemented correctly.

**Automotive deployment (Snapdragon Digital Chassis):**

| SoC | Cores | Use Case | Known OEM Deployments |
|-----|-------|----------|----------------------|
| SA8155P | 8-core Kryo 495 (Cortex-A76 derivative) | Current-gen cockpit (IVI + cluster) | GM (Ultifi), BMW, Volvo |
| SA8295P | 8-core Kryo (Cortex-A78 derivative) | Next-gen cockpit + ADAS L2+ | Mercedes, Stellantis, Renault |
| SA8775P | 8-core Kryo + Hexagon NPU | High-compute ADAS + cockpit consolidation | Multiple OEM design wins |
| SA8650P | Oryon cores (custom ARM) | Snapdragon Ride Flex (cockpit + ADAS + parking) | Announced 2024 |

**Gunyah vs QNX -- security comparison:**

| Aspect | QNX Hypervisor | Gunyah |
|--------|---------------|--------|
| TCB size | ~100K LOC (kernel) | ~50K LOC (hypervisor core) -- smaller |
| Source availability | Proprietary (closed) | Open source (BSD, auditable) |
| Resource management | Kernel manages everything | Delegated to Resource Manager VM (Linux guest) |
| IPC model | Synchronous message passing | Capability-gated doorbells + shared memory grants |
| Privilege model | POSIX-style channels + permissions | Object capabilities (unforgeable handles) |
| Highest-value target | `procnto` kernel (~100K LOC) | Resource Manager VM (full Linux kernel + userspace) |
| Auditability | Black-box fuzzing only | Source-guided fuzzing, static analysis, formal review |
| CVE history | BadAlloc, IPC exhaustion, Plasencia research | Thinner public CVE history (newer, open source helps) |

**Gunyah-specific attack surfaces:**

1. **Resource Manager VM** -- The highest-value target. It runs a full Linux kernel with elevated Gunyah capabilities (can create/destroy VMs, assign devices, map memory). Compromising the RM = effective hypervisor escape. Attack this like any Linux privilege escalation, then abuse its Gunyah capabilities.

2. **Hypercall interface** -- Each VM issues hypercalls to the Gunyah core at EL2. The hypercall handler validates capability handles and arguments. Fuzz target: invalid capability handles, out-of-range memory addresses, race conditions between concurrent hypercalls from multi-vCPU VMs.

3. **Capability system implementation** -- Capabilities are integer indices into per-VM capability tables. Bugs to look for:
   - Use-after-free: VM destroys a resource but another VM still holds a stale capability to it.
   - TOCTOU: check capability validity, then use it -- race between check and use on multi-core.
   - Capability table overflow/confusion: create many capabilities to exhaust table space or cause index collision.

4. **Doorbell mechanism** -- Lightweight inter-VM notification (essentially a shared flag + interrupt). Abuse vectors:
   - Timing side channel: doorbell delivery latency leaks information about peer VM state (is it running? what core?).
   - DoS: doorbell flooding delays real-time VM interrupt delivery.
   - Covert channel: encode data in doorbell timing between colluding VMs.

5. **Shared memory grants** -- Memory sharing between VMs is done by granting a memory capability from one VM to another via the Resource Manager. If the RM's policy logic has a bug, IVI could receive a grant to ADAS memory. The grant mechanism itself (in the hypervisor core) must correctly update stage-2 page tables for both VMs atomically.

6. **Qualcomm-specific hardware** -- Snapdragon SoCs have Qualcomm-proprietary components (Hexagon DSP, Adreno GPU, Spectra ISP) with their own DMA engines and firmware. If these are passed through to the IVI VM, their DMA must be properly constrained by the SMMU. Qualcomm's SMMU implementation is their own (not ARM's reference), adding a proprietary attack surface.

**Research advantage -- open source:**
- `quic/gunyah-hypervisor` on GitHub contains the full hypervisor core.
- Linux kernel patches for Gunyah guest support are upstream (drivers/virt/gunyah/).
- Resource Manager source available through Qualcomm's Code Aurora / GitHub.
- This makes Gunyah one of the few automotive hypervisors where you can do source-level code review, build custom fuzzing harnesses targeting specific hypercall handlers, and trace capability enforcement logic line by line.

### 18.4 Shared Hardware Attack Vectors

The hypervisor controls software isolation, but physical hardware is shared. These side channels and covert channels exist below the hypervisor's visibility.

**CPU cache attacks (cross-VM):**

| Attack | Shared Resource | Cross-VM? | Mitigation |
|--------|----------------|-----------|------------|
| Flush+Reload | Shared memory pages (KSM, shared libs) | Yes, if pages shared | Disable KSM between security domains |
| Prime+Probe | L2/L3 cache sets | Yes, shared last-level cache | Cache partitioning (ARM MPAM, Intel CAT) |
| Cache timing (Spectre V1) | Branch predictor, cache | Yes | Retpolines, SSBS, speculation barriers |
| Spectre V2 (BTI) | Branch target buffer | Yes, shared BTB | SMCCC firmware calls, CSV2 |

**Memory subsystem:**
- **DRAM row buffer timing:** Shared DRAM controller means memory access timing depends on which row is currently open. Cross-VM covert channel at ~1 Mbit/s demonstrated (Pessl et al., USENIX Security 2016).
- **Rowhammer:** Repeated access to DRAM rows can flip bits in adjacent rows. In a hypervisor context, Rowhammer from IVI guest can corrupt ADAS guest memory or hypervisor page tables. ARM ECC DRAM (required for ASIL-D) detects single-bit and corrects, but multi-bit flips remain possible.

**DMA and IOMMU/SMMU:**
- **ARM SMMU (System Memory Management Unit):** Translates and restricts DMA-capable device addresses. Each device or VM's devices are assigned to a SMMU stream ID with restricted address ranges.
- **Misconfiguration attack:** If the SMMU is not configured to restrict a PCIe device assigned to the IVI guest, that device can DMA into ADAS memory. This is a configuration error, not a hardware bypass -- but it is common in development builds.
- **SMMU bypass research:** Markettos et al. "Thunderclap" (NDSS 2019) demonstrated that IOMMU protections are routinely insufficient -- devices granted broad DMA access can read/write arbitrary physical memory despite nominal IOMMU presence.
- **GPU DMA:** Automotive GPUs (NVIDIA, Imagination, ARM Mali) perform DMA to/from video memory and system memory. GPU passthrough to an untrusted VM (IVI) must use SMMU to restrict GPU DMA to that VM's memory only. MIG (Multi-Instance GPU) on NVIDIA provides hardware-level GPU partitioning.

**Interrupt controller (ARM GIC):**
- ARM GICv3/v4 supports virtual interrupts for hypervisor guests. Each VM receives only its assigned interrupts.
- **Interrupt storm DoS:** A malicious VM generating high-frequency interrupts via a passed-through device can consume GIC bandwidth, delaying interrupt delivery to the ADAS VM. Real-time guarantee violation without memory corruption.
- **GIC misconfiguration:** Shared Peripheral Interrupts (SPIs) incorrectly routed to the wrong VM can cause data corruption or info leak from the wrong device.

### 18.5 Inter-VM Communication Security

Automotive hypervisors provide controlled communication channels between VMs for legitimate cross-domain data flow (e.g., IVI displaying ADAS camera feed, cluster reading vehicle speed from ADAS).

**Communication mechanisms:**

| Mechanism | Description | Security Risk |
|-----------|-------------|---------------|
| Shared memory regions | Pre-allocated memory visible to both VMs | Buffer overflow in parser → code execution in peer VM |
| virtio (virtual I/O) | Standardized para-virtualized device interface | virtio descriptor chain manipulation (VENOM-style) |
| Hypervisor IPC (QNX) | QNX message-passing across VM boundary | Message format vulnerabilities |
| Virtual Ethernet (veth/tap) | Bridged networking between VMs | Network-level attacks (ARP spoofing, IP-based exploits) |
| SOME/IP over shared memory | Service discovery + RPC across domains | Serialization bugs, unauthorized service access |

**Attack scenario -- IVI to ADAS lateral movement:**
1. Attacker compromises IVI VM (via browser exploit, malicious media file, compromised app).
2. IVI has legitimate shared memory channel to ADAS (e.g., for displaying camera preview).
3. Attacker crafts malicious data in the shared memory region, exploiting a parser bug in the ADAS VM's reader.
4. Code execution in ADAS VM with safety-critical privileges.

**Defensive patterns:**
- **Minimal cross-domain interfaces:** Reduce shared memory regions to the absolute minimum. Each region is an attack surface.
- **Data diodes (one-way):** Camera feed flows ADAS → IVI only. IVI cannot write to ADAS shared memory.
- **Input validation at boundary:** ADAS VM must validate all data read from shared memory as untrusted input, same rigor as external network input.
- **Watchdog monitoring:** Independent hardware watchdog (Cortex-M safety island) monitors ADAS VM liveness and triggers safe state if ADAS stops responding.

### 18.6 ARM TrustZone vs Hypervisor Isolation

Automotive SoCs use both ARM TrustZone and hypervisors simultaneously. Understanding their complementary and overlapping roles is essential.

**Isolation model comparison:**

| Property | ARM TrustZone | Type 1 Hypervisor |
|----------|--------------|-------------------|
| Isolation mechanism | Hardware (bus-level filtering via TZASC/TZPC) | Software (stage-2 page tables, SMMU config) |
| Number of domains | 2 (Secure World / Normal World) | Many (limited by memory/CPU) |
| Performance overhead | Near-zero (hardware switch) | Low (stage-2 TLB, VMCS exits) |
| Attack surface | TEE OS + trusted apps (small) | Hypervisor kernel + all device models (larger) |
| Crypto key storage | Secure World fuse-derived keys | Per-VM virtual TPM or paravirtualized HSM |
| Common automotive TEE | OP-TEE, Trusty, Kinibi (Trustonic) | N/A (hypervisor is the host, TEE is orthogonal) |

**Combined automotive pattern:**
```
+-------------------------------------------------------+
| ARM TrustZone Secure World                            |
| +--------------------------------------------------+  |
| | OP-TEE / Trusty                                  |  |
| | - HSM key derivation                             |  |
| | - Secure boot verification                       |  |
| | - DRM decryption                                 |  |
| | - Secure storage (RPMB)                          |  |
| +--------------------------------------------------+  |
+-----+---+---+-----------------------------------------+
      |   |   |  (SMC calls)
+-----+---+---+-----------------------------------------+
| ARM TrustZone Normal World                            |
| +--------------------------------------------------+  |
| | Hypervisor (QNX / Xen)                           |  |
| | +-------------+ +-------------+ +-------------+  |  |
| | | ADAS VM     | | IVI VM      | | Cluster VM  |  |  |
| | | (ASIL-D)    | | (untrusted) | | (ASIL-B)    |  |  |
| | +-------------+ +-------------+ +-------------+  |  |
| +--------------------------------------------------+  |
+-------------------------------------------------------+
```

**Security implications:**
- TrustZone protects keys and crypto even if the hypervisor is compromised (Secure World cannot be accessed from Normal World regardless of privilege level).
- A hypervisor escape gives attacker EL2 (hypervisor) privilege in Normal World -- they can access all VMs but NOT TrustZone Secure World.
- However: TEE communication from VMs goes through SMC (Secure Monitor Call) handlers. A compromised hypervisor can intercept, modify, or replay SMC calls between a VM and the TEE.
- Research: "TruSpy" (Zhang et al., 2016) demonstrated cache side-channel from Normal World into Secure World across the TrustZone boundary on ARM -- the hardware isolation is not perfect against cache-based attacks.

### 18.7 Hypervisor Security Testing Methodology

**Phase 1 -- Architecture review:**
1. Identify hypervisor type and version (QNX, Xen, ACRN, proprietary).
2. Map all VMs: guest OS, ASIL level, assigned devices, shared memory regions, communication channels.
3. Enumerate SMMU/IOMMU configuration: which devices are assigned to which VMs, what address ranges are permitted.
4. Review CPU cache partitioning: is MPAM/CAT configured? Which cache ways are assigned to which VMs?
5. Identify inter-VM communication interfaces (shared memory, virtio, virtual networks, SOME/IP).

**Phase 2 -- Isolation testing:**
1. **Memory isolation:** From each VM, attempt to map/access physical addresses belonging to other VMs or the hypervisor. Use `/dev/mem`, kernel module, or DMA-capable device.
2. **Cache side channel:** Run Prime+Probe from IVI VM, perform crypto operation in ADAS VM, check for timing leakage across the cache.
3. **DMA probing:** If a PCIe/USB device is passed through to the IVI VM, attempt DMA to addresses outside the VM's assigned range. Verify SMMU generates fault.
4. **Interrupt isolation:** Generate rapid interrupts from IVI device, measure latency impact on ADAS VM's real-time task.
5. **DRAM timing:** Measure memory access timing from IVI VM while ADAS VM accesses known addresses (row buffer side channel).

**Phase 3 -- Communication interface fuzzing:**
1. Fuzz every shared memory region's protocol from the less-trusted side (IVI → ADAS direction).
2. Fuzz virtio descriptor chains: malformed descriptors, out-of-bounds buffer addresses, overlapping regions.
3. Fuzz SOME/IP service calls across VM boundaries: malformed serialization, oversized payloads, rapid service (un)registration.
4. Test hypervisor management interface: if the IVI VM can issue hypercalls, fuzz hypercall parameters.

**Phase 4 -- Escape attempts:**
1. Exploit any memory corruption found in Phase 3 to attempt code execution in the peer VM or hypervisor.
2. Chain with SMMU bypass: if DMA device in IVI can be redirected, use it to write shellcode into ADAS VM memory.
3. Attempt Rowhammer from IVI VM targeting hypervisor page tables or ADAS VM memory.
4. Test TrustZone boundary: from compromised hypervisor (EL2), attempt to access Secure World memory or intercept SMC traffic.

---

## 19. Equipment Reference

### 19.1 Logic Analyzers

| Model | Channels | Max Rate | Price |
|-------|----------|----------|-------|
| Saleae Logic 8 | 8 digital | 100 MSPS | ~$480 |
| Saleae Logic Pro 16 | 16 digital + 16 analog | 500 MSPS | ~$1,500 |
| DSLogic Plus | 16 digital | 400 MSPS | ~$150 |

### 19.2 Oscilloscopes

| Model | Channels | Bandwidth | Price |
|-------|----------|-----------|-------|
| Rigol DS1054Z | 4 | 50 MHz (hackable to 100) | ~$350 |
| PicoScope 4425A | 4 | 20 MHz (automotive-specific SW) | ~$1,500 |
| Siglent SDS1204X-E | 4 | 200 MHz | ~$500 |

### 19.3 Programmers

| Model | Interface | Price |
|-------|-----------|-------|
| CH341A (with 1.8V adapter!) | SPI/I2C | ~$5-15 |
| FlashcatUSB xPort | SPI/QSPI/I2C/JTAG | ~$30-60 |
| Xeltek SuperPro 6100N | ZIF socket, 20K+ devices | ~$1,000-2,000 |
| Bus Pirate | SPI/I2C/UART/1-Wire | ~$30 |

### 19.4 Debug Probes

| Model | Architectures | Price |
|-------|---------------|-------|
| **Lauterbach TRACE32** | TriCore, RH850, ARM, Power Architecture (gold standard) | $5,000-20,000+ |
| **iSYSTEM winIDEA** | TriCore, RH850, ARM, Power Architecture | $3,000-15,000 |
| SEGGER J-Link | ARM Cortex, RISC-V | $60 (EDU) / $400+ |
| ST-Link V2/V3 | STM32 only | $3 (clone) / $35 |
| PEmicro Multilink | ARM Cortex, NXP | $100-300 |

### 19.5 CAN Bus Interfaces

| Model | Features |
|-------|----------|
| comma.ai panda | OBD-II to USB, safety modes, openpilot integration |
| Peak PCAN-USB | Industry standard, Windows/Linux driver support |
| CANable / Canable 2.0 | Open source, slcan/candleLight, ~$25 |
| Intrepid ValueCAN | Professional, multi-bus, J2534 |
| Vector VN1610/VN1630 | Industry standard for OEM work, CANoe/CANalyzer |

### 19.6 RF/Wireless

| Tool | Use Case |
|------|----------|
| Proxmark3 RDV4 | RFID/NFC assessment (125 kHz + 13.56 MHz) |
| HackRF One | Sub-GHz TX/RX SDR (key fob analysis, 433/868 MHz) |
| RTL-SDR | Receive-only SDR (~$25, passive monitoring) |
| ChipWhisperer Husky | Voltage glitching, side-channel analysis |

### 19.7 Bluetooth/BLE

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

### 19.8 LIN Bus Interfaces

| Tool | Use Case | Price |
|------|----------|-------|
| PEAK PLIN-USB | Standard LIN analysis and injection | ~$200 |
| Vector VN series | Professional LIN/CAN combined interfaces | $1,000+ |
| comma.ai panda | LIN via K-line/LIN transceiver + CAN | ~$100 |
| Arduino + MCP2003/TJA1020 | DIY LIN injector (github.com/idzeravianka/linbus) | ~$10 |
| BUSMASTER (software) | Open-source LIN/CAN frame analysis | Free/OSS |

### 19.9 Automotive Ethernet

| Tool | Use Case | Price |
|------|----------|-------|
| Intrepid RAD-Galaxy | Automotive Ethernet tap/inject (100BASE-T1/1000BASE-T1) | $2,000+ |
| Vector VN5610/VN5640 | Professional automotive Ethernet interface | $3,000+ |
| Technica TERA | Automotive Ethernet traffic capture | $2,000+ |
| 100BASE-T1 media converter | BroadR-Reach ↔ standard Ethernet conversion | ~$200-500 |
| Wireshark (software) | SOME/IP and DoIP dissectors (built-in 3.x+) | Free/OSS |
| vsomeip (software) | COVESA open-source SOME/IP implementation | Free/OSS |
| someipy (software) | Python SOME/IP library for scripted testing | Free/OSS |
| python-doip (software) | Python DoIP client library | Free/OSS |

### 19.10 EVSE / Charging Infrastructure

| Tool | Use Case | Price |
|------|----------|-------|
| Raspberry Pi 4/5 | CP/PP signal relay and UDS transport | ~$35-75 |
| USB-CAN adapter (SWCAN modified) | SWCAN communication on Control Pilot line | ~$50-100 |
| IEC 61851 test jig | Simulated EVSE/vehicle CP states | Custom build |
| HomePlug Green PHY eval board | ISO 15118 PLC testing | ~$100-200 |
| Oscilloscope (any from 19.2) | CP PWM analysis, state machine verification | See 19.2 |
| Logic analyzer (any from 19.1) | CP/PP signal analysis, SWCAN decode | See 19.1 |

### 19.11 Fault Injection

| Tool | Use Case | Price |
|------|----------|-------|
| ChipWhisperer Husky | Voltage glitching + power trace capture + CPA/DPA | ~$550 |
| ChipWhisperer Pro | Higher bandwidth capture, advanced glitching | ~$3,500 |
| Riscure EM-FI Transient Probe | Electromagnetic fault injection with XYZ positioner | ~$5,000-10,000 |
| ChipWhisperer CW521 EM Probe | Budget EMFI + EM side-channel capture | ~$300 |
| Raspberry Pi Pico | DIY crowbar glitch trigger (fast GPIO, Melching methodology) | ~$4 |
| NewAE CW308 UFO Board | Target board with swappable MCU targets | ~$250 |
| PicoEMP (Colin O'Flynn) | Open-source EMFI tool (github.com/newaetech/PicoEMP) | ~$50 DIY |

### 19.12 Side-Channel Analysis

| Tool | Use Case | Price |
|------|----------|-------|
| ChipWhisperer Husky | Power/EM trace capture for CPA/DPA (also in 17.11) | ~$550 |
| Riscure Inspector | Professional SCA platform (DPA, DEMA, template attacks) | $50,000+ |
| Langer EMV-Technik probes (set) | Near-field EM probes for DEMA | ~$2,000-5,000 |
| PicoScope 5000D | High-resolution oscilloscope for trace capture (12-bit) | ~$2,500 |
| Lascar (software) | Ledger Python SCA library (CPA, DPA, template) | Free/OSS |
| SCALib (software) | TU Graz SCA library, advanced leakage assessment | Free/OSS |
| SCARED (software) | ANSSI Python SCA evaluation framework | Free/OSS |
| Jlsca (software) | Riscure Julia SCA framework | Free/OSS |
| ChipWhisperer Jupyter (software) | Built-in CPA/DPA/glitching tutorials | Free/OSS |

### 19.13 AV Platform / Jetson

| Tool | Use Case | Price |
|------|----------|-------|
| NVIDIA Jetson AGX Orin Developer Kit | AV compute security research target | ~$1,999 |
| NVIDIA Jetson Orin Nano Developer Kit | Budget AV compute target | ~$499 |
| USB-A to Micro-USB/USB-C recovery cable | RCM (Recovery Mode) access | ~$5 |
| NVIDIA SDK Manager (software) | Jetson flashing, BSP management | Free |
| Tegra RCM tool (`fusee-launcher` / `tegrarcm++`) | RCM payload delivery, fuse reading | Free/OSS |
| Lauterbach TRACE32 (ARM Cortex-A/R) | JTAG debug on Jetson (if unfused) | $5,000-20,000+ |
| Bus Pirate / FlashcatUSB | SPI flash read on Jetson carrier board | ~$30-60 |
| eMMC reader (Allsocket / SD-eMMC adapter) | Direct eMMC firmware extraction (requires BGA rework) | ~$30-150 |
| GPS-SDR-SIM + HackRF (software+hw) | GNSS spoofing for AV sensor testing | ~$300 total |
| Laser + pulse generator | LiDAR spoofing (Cao et al. methodology) | ~$500 |

### 19.14 Hypervisor / Virtualization Testing

| Tool | Use Case | Price |
|------|----------|-------|
| NXP S32G-VNP-EVB | Zonal gateway with Xen hypervisor support | ~$500 (NXP partner) |
| Renesas R-Car H3 Starter Kit | Xen on ARM automotive reference | ~$800 |
| Qualcomm SA8155P ADP | Snapdragon Ride AV platform (QNX/Linux) | OEM-only |
| Intel ACRN (software) | Open-source automotive hypervisor for x86 | Free/OSS |
| Xen Project (software) | Type 1 hypervisor with ARM automotive support | Free/OSS |
| QEMU/KVM (software) | Hypervisor escape development and testing | Free/OSS |
| Virtio-fuzz (software) | virtio descriptor chain fuzzer | Free/OSS |
| PCILeech + FPGA (Squirrel/Screamer) | DMA attack via PCIe for IOMMU/SMMU bypass testing | ~$500-2,000 |
| AFL++ / LibFuzzer (software) | Shared memory protocol fuzzing | Free/OSS |

### 19.15 Soldering/Rework

| Equipment | Models |
|-----------|--------|
| Soldering station | JBC CD-2BE, Hakko FX-951, Weller WE1010 |
| Hot air rework | JBC JNA-1C, Quick TR1300A (budget) |
| Stereo microscope | AmScope SM-4TZ-144A, Mantis Elite |
| SOIC-8 test clips | Pomona 5250/5252 |

---

## 20. Threat Modeling Integration

### 20.1 Attack Surface Map (by Domain)

```
VEHICLE ATTACK SURFACES
|
+-- Physical Bus
|   +-- CAN injection (Melching: VW Golf, Toyota SecOC)
|   +-- CAN remote via cellular (Miller/Valasek: Jeep Cherokee 1.4M recall)
|   +-- CAN remote via WiFi/browser (Keen: Tesla Model S/X gateway reflash)
|   +-- FlexRay MITM (Melching: Audi Q8 FPGA)
|   +-- CAN diagnostic abuse (UDS/KWP2000/CCP)
|   +-- UDS SecurityAccess brute-force (seed XOR constant, 2-byte brute)
|   +-- UDS reflashing (0x34/0x36/0x37 unsigned firmware upload)
|   +-- CAN FD DoS flooding (higher throughput amplifies impact)
|   +-- LIN bus master impersonation (Takahashi: rogue master)
|   +-- LIN go-to-sleep DoS (NAD 0x00 broadcast)
|   +-- LIN response collision (sensor data corruption)
|   +-- LIN diagnostic reprogramming (UDS over 0x3C/0x3D)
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
+-- Automotive Ethernet
|   +-- SOME/IP SD spoofing (MitM all service communication)
|   +-- SOME/IP method handler fuzzing (Ori greybox fuzzer)
|   +-- DoIP diagnostic abuse (port 13400, full UDS over IP)
|   +-- Gateway reflash via Ethernet (Keen: Tesla unsigned gateway)
|   +-- VLAN hopping (double-tagging to reach protected segments)
|   +-- CAM table overflow (switch → hub mode, full traffic visibility)
|   +-- PCP priority override (AVB/TSN ADAS traffic preemption)
|   +-- AVTP stream injection (falsified camera/sensor data)
|
+-- Zonal Architecture
|   +-- Central compute HPC compromise (single point of failure)
|   +-- Zone ECU lateral movement (sensor → actuator across zones)
|   +-- Hypervisor escape IVI→ADAS (theorized, no public PoC)
|   +-- AUTOSAR Adaptive IAM bypass (weakest app determines security)
|   +-- OTA supply chain (signing server compromise, rollback)
|   +-- BadAlloc CVE-2021-22156 (QNX calloc integer overflow, 195M vehicles)
|
+-- Telematics / Connected Services
|   +-- API authentication bypass (Curry: VIN-only, CRLF injection)
|   +-- Dealer portal privilege escalation (Curry: Kia dealer token)
|   +-- Third-party supplier APIs (Curry: SiriusXM, Spireon)
|   +-- SSO/OAuth misconfiguration (Curry: BMW TOTP, Mercedes LDAP)
|   +-- Client-side 2FA bypass (Curry: Subaru)
|
+-- Fault Injection
|   +-- Secure boot bypass via voltage glitching (Mune: ARM TrustZone verification)
|   +-- Debug unlock via voltage glitching (Melching: RH850 programmer-disabled)
|   +-- Linux privilege escalation via VGlitch (Timmers: kernel credential check)
|   +-- PC corruption to RCE (Timmers: ARM program counter manipulation, FDTC 2016)
|   +-- EMFI secure boot bypass (bypasses on-chip voltage glitch detectors)
|   +-- Differential Fault Analysis for AES key recovery
|   +-- OTA update signature bypass via fault during verification
|
+-- Side Channels
|   +-- DPA/CPA on automotive HSM (AES/CMAC key extraction during SecOC)
|   +-- SPA on RSA/ECC secure boot (private key bit recovery from power trace)
|   +-- Template attacks on crypto (single-trace key recovery with profiling)
|   +-- Megamos Crypto immobilizer break (Garcia: VW Group, 96-bit key, LFSR)
|   +-- Hitag2 immobilizer break (Garcia: 48-bit key, 4-8 eavesdropped sessions)
|   +-- DST40 key fob clone (Wouters: Tesla Model S, 6TB precomputation table)
|   +-- Key fob BLE firmware takeover (Wouters: Tesla Model X, 90 seconds)
|   +-- KeeLoq rolling code DPA (Garcia: device key extraction from fob IC)
|   +-- Cache side channels on shared SoC (Spectre/Meltdown class, IVI to ADAS)
|   +-- Software power monitoring (Platypus: RAPL-based, no physical access)
|
+-- AV Compute Platform (Jetson/DRIVE)
|   +-- RCM USB recovery mode parser attack surface (Berard/Music: BootROM handler)
|   +-- MB1/MB2 device tree parser overflow (Berard/Music: pre-signature-verify execution)
|   +-- CBoot/UEFI memory corruption (filesystem/image parsing)
|   +-- Secure boot bypass via BPMP fault injection (Riscure: MB1 PKC glitch)
|   +-- eMMC/UFS direct extraction (physical access bypasses all software security)
|   +-- JTAG debug on unfused production units (NCC Group: common OEM gap)
|   +-- UART debug console enabled in dev builds
|   +-- NVLink inter-SoC communication (no crypto auth on dual-Orin DRIVE)
|   +-- GPU memory read across MIG boundaries (misconfiguration)
|   +-- LiDAR spoofing (Cao et al.: phantom obstacle injection)
|   +-- Camera adversarial patches (Eykholt et al.: stop sign misclassification)
|   +-- GPS spoofing route deviation (Regulus Cyber: Tesla Model 3)
|   +-- Sensor fusion confusion (simultaneous multi-sensor attack)
|
+-- Hypervisor / VM Isolation
|   +-- Cache side channel IVI→ADAS (Prime+Probe on shared L3 cache)
|   +-- Spectre V1/V2 cross-VM (branch predictor shared across VMs)
|   +-- SMMU/IOMMU misconfiguration (DMA to wrong VM's memory, Thunderclap)
|   +-- GPU passthrough DMA escape (IVI GPU accesses ADAS memory)
|   +-- Shared memory parser exploit (IVI→ADAS lateral movement via shared region)
|   +-- virtio descriptor chain manipulation (VENOM-style hypervisor escape)
|   +-- QNX IPC message corruption (malformed message to privileged service)
|   +-- QNX procnto kernel exploit (scheduler/IPC dispatch bug → EL2)
|   +-- Gunyah Resource Manager compromise (Linux guest with elevated capabilities → VM control)
|   +-- Gunyah hypercall handler bugs (capability validation, TOCTOU on multi-vCPU)
|   +-- Gunyah capability use-after-free (stale handle to destroyed resource)
|   +-- Gunyah doorbell timing side channel / DoS (inter-VM notification abuse)
|   +-- Gunyah shared memory grant misconfiguration (IVI granted ADAS memory region)
|   +-- Qualcomm SMMU implementation bugs (proprietary, Hexagon/Adreno DMA escape)
|   +-- Interrupt storm DoS (IVI device saturates GIC, starves ADAS real-time)
|   +-- Rowhammer cross-VM (IVI flips bits in ADAS/hypervisor page tables)
|   +-- DRAM row buffer covert channel (~1 Mbit/s cross-VM, Pessl et al.)
|   +-- SMC interception (compromised hypervisor replays TEE calls)
|   +-- TrustZone cache side channel (TruSpy: Normal→Secure World leak)
|   +-- Adaptive partitioning CPU starvation (misconfigured budget → ADAS starved)
|
+-- Charging Infrastructure (EVSE)
    +-- EVSE controller exploitation (Scharnowski: Tesla Wall Connector)
    +-- Control Pilot SWCAN diagnostic access (CAN ID 0x604)
    +-- Firmware downgrade via absent anti-rollback (Synacktiv CVE-2025-8321)
    +-- Anti-rollback bypass via partition table race (Synacktiv Part 2)
    +-- Signature verification integer overflow → stack OOB write (Scharnowski)
    +-- Secure boot bypass → unsigned code persistence (Scharnowski)
    +-- Cross-device worm: Wall Connector WiFi → IVI → Autel BT → ChargePoint BT
    +-- ISO 15118 SLAC vulnerability (SwRI, CISA ICSA-25-303-01)
    +-- HomePlug Green PHY PLC interception on CP line
```

### 20.2 Testing Procedure Template

For each attack surface, the testing procedure follows:

**1. Reconnaissance:**
- Hardware: PCB photography, component identification, datasheet collection.
- CAN/FlexRay: CAN traffic capture, bus topology mapping, gateway identification.
- LIN: Bus enumeration via diagnostic master requests (0x3C), NAD scanning.
- Automotive Ethernet: Passive capture, SOME/IP SD multicast monitoring, DoIP port scan.
- Zonal: Zone ECU identification, HPC partition mapping, AUTOSAR Adaptive service enumeration.
- Wireless: RF spectrum analysis, protocol identification.
- Bluetooth: BT/BLE scan, chipset fingerprinting (Blue2thprinting), profile/GATT enumeration.
- Web/API: subdomain enumeration, mobile app JS extraction, API route discovery.
- Fault Injection: Power trace capture during boot (identify signature verification window), MCU power rail mapping.
- Side Channel: Shunt resistor/EM probe placement, trigger identification, trace acquisition setup, SoC cache architecture review.
- AV Platform: Jetson module identification, fuse state check (tegra-fuse), RCM/UART/JTAG availability, eMMC layout, boot log capture.
- Hypervisor: VM topology mapping, shared memory region enumeration, SMMU configuration dump, cache partitioning assessment, inter-VM communication interface inventory.
- EVSE: CP line signal analysis, SWCAN traffic capture, hardware identification.

**2. Access:**
- Hardware: UART shell, JTAG/SWD connection, SPI flash read.
- CAN/FlexRay: UDS session establishment, security access attempts.
- LIN: Master impersonation, diagnostic frame injection (0x3C/0x3D).
- Automotive Ethernet: SOME/IP SD spoofing, DoIP diagnostic session, VLAN assessment.
- Zonal: IAM policy testing, hypervisor management interface probing, OTA chain verification.
- Wireless: signal capture, key recovery.
- Bluetooth: KNOB/BIAS/BLUFFS protocol tests, BLE pairing capture, LMP fuzzing.
- Web/API: authentication testing, registration flow abuse.
- Fault Injection: Voltage glitch parameter sweep (amplitude, width, timing), EMFI coil positioning, boot mode entry.
- Side Channel: CPA/DPA trace collection during crypto operations, key fob eavesdropping, cache timing measurements.
- AV Platform: RCM payload delivery testing, MB1/MB2 DTB fuzzing, CBoot/UEFI shell access, eMMC dump and analysis, JTAG auth probe.
- Hypervisor: Memory isolation testing (/dev/mem from each VM), DMA probing via passed-through device, cache side-channel measurement, shared memory protocol fuzzing.
- EVSE: SWCAN UDS access, SecurityAccess testing, firmware version enumeration.

**3. Exploitation:**
- Hardware: firmware extraction, bootloader analysis, fault injection.
- CAN/FlexRay: message injection, firmware upload, key extraction.
- LIN: response spoofing, go-to-sleep DoS, UDS reflashing over LIN.
- Automotive Ethernet: Gateway reflash, SOME/IP MitM, CAM table overflow, PCP override.
- Zonal: Lateral movement across zones, privilege escalation between Adaptive Applications.
- Wireless: replay, relay, brute-force.
- Bluetooth: BLE relay (PaaK), firmware RCE, BT impersonation, connection hijacking.
- Web/API: IDOR, privilege escalation, command execution.
- Fault Injection: Secure boot bypass, debug unlock, privilege escalation, OTA signature bypass.
- Side Channel: HSM key extraction (DPA/CPA), key fob cloning (DST40/Megamos/Hitag2), cross-domain cache leakage.
- AV Platform: Secure boot chain bypass (MB1 glitch / DTB overflow), firmware extraction/modification, sensor spoofing (LiDAR/camera/GPS), NVLink MitM.
- Hypervisor: VM escape via shared memory corruption, SMMU bypass DMA attack, Rowhammer page table corruption, Spectre cross-VM read, QNX IPC exploit.
- EVSE: firmware downgrade, signature bypass, cross-device worm propagation.

**4. Validation:**
- Reproduce on researcher-owned/consented hardware.
- Document full attack chain with exact steps.
- Assess blast radius (single vehicle vs fleet-wide).
- Test vendor mitigations.

### 20.3 Key Research Sources

| Researcher | Domain | Key Repos / Resources |
|-----------|--------|----------------------|
| Tobias Scharnowski | Firmware rehosting/fuzzing, EVSE worm | `fuzzware-fuzzer/fuzzware`, `fuzzware-fuzzer/hoedur-experiments`, BH USA 2026 "Pedal to the Bare Metal" |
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
| Charlie Miller & Chris Valasek | Remote CAN exploitation | IOActive white paper (2013), BH USA 2015/2016 Jeep Cherokee |
| Karl Koscher & Stephen Checkoway | Foundational automotive security | IEEE S&P 2010 CARSHARK, USENIX Security 2011 remote vectors |
| Keen Security Lab (Tencent) | Remote Tesla exploitation | BH USA 2017/2018, CISA ICSA-16-341-01 |
| Willem Melching | CAN/FlexRay/SecOC | `I-CAN-hack/secoc`, `pq-flasher`, `flexray-interceptor`, `rh850-glitch` |
| Nils Weiss & Enrico Pozzobon | Automotive Scapy/Ethernet | ScapyCon Automotive, dissecto GmbH, TROOPERS |
| Takahashi, Matsumoto, Goto | LIN bus attacks | IPSJ 2017, response/header collision, master impersonation |
| De Vincenzi et al. | Automotive Ethernet security | ACM Computing Surveys 2024, systematic review |
| Jing et al. | Automotive attack surfaces | IEEE S&P 2024, CarVal tool |
| Synacktiv | EVSE exploitation | Pwn2Own Automotive 2025, CVE-2025-8321, anti-rollback bypass |
| Autocrypt | SOME/IP fuzzing | DEF CON Car Hacking Village, Ori greybox fuzzer |
| Sam Curry | Web/API automotive | samcurry.net |
| Cristofaro Mune | Secure boot fault injection | Riscure/Keysight, Hardwear.io 2017, Black Hat, RECON |
| Niek Timmers | Voltage glitching ARM | FDTC 2016 (PC control), FDTC 2017 (Linux privesc), Riscure whitepapers |
| Stefan Mangard | Power analysis fundamentals | "Power Analysis Attacks" (Springer 2007), TU Graz / NXP |
| Daniel Gruss, Moritz Lipp, Michael Schwarz | Microarchitectural side channels | Meltdown, Spectre, Platypus, ZombieLoad, TU Graz IAIK |
| Flavio Garcia | Automotive key system crypto | USENIX Security 2012 (Hitag2), 2015 (Megamos), KU Leuven COSIC |
| Lennert Wouters | Key fob attacks | IACR TCHES 2019 (Tesla Model S DST40), CCS 2021 (Tesla Model X BLE), KU Leuven |
| Danilo Erazo | RF/head units | `revers3everything/AutoRFKiller`, `revers3everything/hack-iRTOS` |
| David Berard & Vincent Music (Quarkslab/Synacktiv) | Jetson boot chain exploitation | OffensiveCon 2023, SSTIC 2023 "Deep Dive into NVIDIA Jetson Security" |
| Kevin Chung (NCC Group) | Jetson security assessment | NCC Group blog 2022, dev-kit default security analysis |
| Riscure | Jetson Orin secure boot FI | Riscure whitepaper, BPMP MB1 fault injection |
| Alexander Plasencia | QNX exploitation | Multiple conference talks, QNX kernel exploit methodology |
| Markettos et al. (Cambridge) | IOMMU/DMA attacks | NDSS 2019 "Thunderclap", PCIe DMA bypass |
| Pessl et al. | DRAM side channels | USENIX Security 2016, row buffer covert channel |
| Jonathan Petit (Argus/Continental) | AV sensor attacks | Systematic sensor attack/defense framework (2015-2023) |
| Cao et al. (Michigan) | LiDAR spoofing | USENIX Security 2019, CCS 2019, phantom obstacle injection |
| Regulus Cyber | GNSS spoofing | 2019 Tesla Autopilot GPS spoofing demonstration |
| Keen Security Lab (Tencent) | Tesla Autopilot attacks | REcon 2020, BH USA 2020, adversarial lane marking |
| Qualcomm (QIC) | Gunyah hypervisor | `quic/gunyah-hypervisor` (GitHub, BSD), Linux upstream drivers/virt/gunyah/ |

### 20.4 Standards and Regulations

| Standard | Scope |
|----------|-------|
| ISO 11898 | CAN bus physical and data link layer |
| ISO 11898-1:2015 | CAN FD (Flexible Data-rate, 64-byte payload, 8 Mbit/s) |
| ISO 14229 | UDS (Unified Diagnostic Services) |
| ISO 14229:2020 | UDS with Service 0x29 PKI authentication |
| ISO 14230 | KWP2000 (predecessor to UDS) |
| LIN 2.2A / ISO 17987 | LIN bus specification (19.2 kbaud, single-wire) |
| IEEE 100BASE-T1 | Automotive Ethernet physical layer (BroadR-Reach) |
| IEEE 1000BASE-T1 | Gigabit automotive Ethernet |
| SOME/IP | Scalable service-Oriented MiddlewarE over IP |
| ISO 13400 (DoIP) | Diagnostics over Internet Protocol (port 13400) |
| IEEE 802.1Q | VLAN tagging, AVB/TSN (PCP priority, time-sensitive networking) |
| IEEE 1149.1 | JTAG boundary scan |
| AUTOSAR SecOC | Secure Onboard Communication (CAN/CAN FD/Ethernet CMAC) |
| AUTOSAR Adaptive | Service-oriented platform (ara::iam, IdsM, Crypto Stack) |
| HIS SHE | Secure Hardware Extension |
| EVITA | Automotive HSM security tiers |
| SAE J3101 | HSM requirements (physical attack resistance) |
| ISO 26262 | Functional safety |
| ISO/SAE 21434 | Automotive cybersecurity engineering |
| IEC 61851-1 | EV conductive charging, CP/PP signaling |
| SAE J1772 | AC charging coupler (Type 1), Control Pilot states |
| ISO 15118-2 | Vehicle-to-grid PLC communication (Plug & Charge, TLS) |
| DIN 70121 | DC fast charging communication |
| SAE J3400 | NACS (North American Charging Standard, Tesla connector) |
| FIPS 140-3 | Cryptographic module security levels (Level 3+: side-channel resistance) |
| ISO 17825 | Test methods for mitigation of non-invasive attack classes (SPA, DPA, DEMA, timing) |
| Common Criteria (ISO 15408) | Security evaluation with AVA_VAN attack potential analysis |
| NIST SP 800-57 | Key management recommendation (key lifecycle, HSM requirements) |
| Bluetooth Core Spec 5.4 | BR/EDR and BLE protocol (KNOB/BIAS/BLUFFS errata apply) |
| Bluetooth Core Spec 6.0 | Channel sounding for secure ranging (BLE relay defense) |
| UNECE R155/R156 | Vehicle cybersecurity and software update regulations |
| SAE J3016 | Levels of driving automation (L0-L5 definitions) |
| ISO 22737 | Low-speed automated driving safety requirements |
| UL 4600 | Safety evaluation of autonomous products (AV safety case) |
| ARM SMMU (SMMUv3) | System Memory Management Unit specification (DMA isolation) |
| ARM MPAM | Memory Partitioning and Monitoring (cache partitioning for mixed-criticality) |
| GlobalPlatform TEE | Trusted Execution Environment specification (OP-TEE compliance) |
| NIST Cybersecurity Framework | Risk-based cybersecurity management (automotive OEM adoption) |
