# Ford Focus MK3 (MY2012) BCMii Reverse Engineering

Reverse-engineering tooling, documentation, C99 reconstruction, and code-cave patching workflow for the **Ford Focus MK3 (MY2012) Body Control Module (BCMii / CEM, `0x726`)**, hardware `DS-BV6N-14A073-BE`, running on a Freescale/NXP **MC9S12XEP768** (**16-bit HCS12X** + **XGATE** coprocessor).

> **Note on OEM Firmware:** Proprietary Ford `.VBF` firmware files, unpacked blocks, Ghidra project databases, generated disassembly, and build outputs are intentionally excluded via `.gitignore`. Place your own VBF files in `vbf/` to reproduce the analysis and build pipeline.

## Repository Layout

- `tools/` — Self-contained Python 3 tooling and Ghidra headless scripts:
  - `vbf_unpack.py` — VBF v2.x parser, CRC-16/CRC-32 verifier, unpacker, and Ghidra block manifest generator
  - `hcs12x_asm.py` — Zero-dependency two-pass HCS12X + XGATE V3 assembler
  - `asm_rebuild.py` — Disassembly reassembler, `--patch` overlay driver, and `.bin`/`.s19`/`.hex`/`.VBF` builder
  - `vbf_pack.py` — VBF v2.x packer and byte-level verifier
  - `func_fingerprint.py`, `body_app_features.py`, `build_function_map.py` — Automated subsystem/feature classification for all 3,305 functions
  - `ghidra_scripts/` — `BcmVbfAnalyzeAndExport.java`, `SblAnalyzeAndExport.java`, `ApplyFunctionNames.java`
- `src/` — Human-readable C99 reconstruction of the fixed upper flash (`0x7FC000..0x7FEBFF`: startup, OSEK/VDX OS, CodeWarrior runtime, Cat-1 ISR wrappers, and Volcano CAN XGATE engine)
- `patches/` — Assembly code-cave patches (e.g., `auto_rear_wiper_follow_front.asm`)
- `docs/` — Reverse-engineering documentation:
  - [BCM Memory Map](docs/bcm_memory_map.md)
  - [Boot, Vectors & RAM Layout](docs/boot_and_vectors.md)
  - [XGATE & Configuration](docs/xgate_and_config.md)
  - [Fixed Upper Flash C99 Reconstruction](docs/fixed_upper_flash_re.md)
  - [Feature & Function Map](docs/feature_map.md)
  - [Body App Features (75 Modules + ASIL Task 2)](docs/body_app_features.md)
  - [SBL & Integrity Trailers](docs/sbl_and_integrity_trailers.md)
  - [Rebuild & VBF Packing](docs/rebuild_and_vbf_packing.md)
- `AGENTS.md` & `.agents/skills/ford-bcm-vbf-re/` — Workspace instructions and agent workflow skill

## Prerequisites

- **Python 3.10+** (no external packages required)
- **Ghidra 12.2+** with **JDK 25+** (e.g., `JAVA_HOME=/usr/lib/jvm/java-27-openjdk`) for disassembly/re-export
- **GCC** (optional, for syntax-checking `src/` with `gcc -fsyntax-only -Wall -Wextra -std=c99 -Isrc src/*.c`)
- **OEM VBF files** placed in `vbf/`:
  - `BV6N-14C094-AS.VBF` (BCMii Application EXE)
  - `BV6N-14C095-AS.VBF` (BCMii Local Configuration DATA)
  - `BV6N-14C097-AC.vbf` (BCMii Secondary Bootloader SBL)
  - `BV6N-14C403-BA.vbf` (BCMii Signal Configuration SIGCFG)

## Quickstart

### 1. Verify and unpack VBF firmware

```bash
python3 tools/vbf_unpack.py --verify-only vbf/BV6N-14C094-AS.VBF
python3 tools/vbf_unpack.py vbf/BV6N-14C094-AS.VBF vbf/BV6N-14C095-AS.VBF --out extracted
```

### 2. Run Ghidra headless analysis and export disassembly

```bash
JAVA_HOME=/usr/lib/jvm/java-27-openjdk /usr/bin/ghidra-analyzeHeadless \
  "$PWD/ghidra_proj" BCMii_BV6N_14C094_AS \
  -import "$PWD/extracted/ghidra_bins/FLASH_PFF_8000.bin" \
  -loader BinaryLoader -processor HCS-12X:BE:24:default -cspec default \
  -noanalysis -overwrite \
  -scriptPath "$PWD/tools/ghidra_scripts" \
  -postScript BcmVbfAnalyzeAndExport.java "$PWD"
```

### 3. Build function map and apply names in Ghidra

```bash
python3 tools/build_function_map.py
JAVA_HOME=/usr/lib/jvm/java-27-openjdk /usr/bin/ghidra-analyzeHeadless \
  "$PWD/ghidra_proj" BCMii_BV6N_14C094_AS \
  -process FLASH_PFF_8000.bin -noanalysis \
  -scriptPath "$PWD/tools/ghidra_scripts" \
  -postScript ApplyFunctionNames.java "$PWD/disasm/function_map.json"
```

### 4. Reassemble / patch and pack VBF

```bash
# Bit-exact rebuild
python3 tools/asm_rebuild.py \
  --asm disasm/BV6N-14C094-AS_full.asm \
  --extracted extracted/BV6N-14C094-AS \
  --out build/BV6N-14C094-AS \
  --verify-vbf vbf/BV6N-14C094-AS.VBF

# Build with a code-cave patch
python3 tools/asm_rebuild.py \
  --asm disasm/BV6N-14C094-AS_full.asm \
  --extracted extracted/BV6N-14C094-AS \
  --patch patches/auto_rear_wiper_follow_front.asm \
  --out build/BV6N-14C094-AS_auto_rear_wiper
```

> **Warning:** Flashing modified firmware to a live vehicle ECU carries risk. Review [docs/sbl_and_integrity_trailers.md](docs/sbl_and_integrity_trailers.md) regarding ECU-side integrity trailers (`0x00FFABF0..0x00FFABFB` in `14C094`, `0x00FCBFF8..0x00FCBFF9` in `14C095`) before attempting to flash patched VBFs.
