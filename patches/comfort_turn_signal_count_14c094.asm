; ============================================================================
; Ford Focus MK3 (MY2012) BCMii (BV6N-14C094-AS, MC9S12XEP768 / HCS12X)
; Patch: Comfort (Lane-Change) Turn Signal Blink Count (Application EXE)
; ============================================================================
;
; Behavior (CONFIRMED):
;   Alternative to patching BV6N-14C095-AS (0x00FCB19E) when modifying only
;   BV6N-14C094-AS (e.g., alongside patches/auto_rear_wiper_follow_front.asm).
;
;   Inside ext_turn_hazard_sm_DD_9094 (DD:9094, VBF blk_13 0x00DD8000):
;     DD:9174  FC 65 61     LDD 0x6561       ; active T_on
;     DD:9177  F3 65 5D     ADDD 0x655D      ; + active T_off
;     DD:917A  7C 65 5B     STD 0x655B       ; T_cycle (normal 800 ms / fast 350 ms)
;     DD:917D  18 F6 31 9E  GLDAB 0x319E     ; <-- 4 bytes replaced in-place
;     DD:9181  87           CLRA             ; D = (uint16_t)count
;     DD:9182  FD 65 5B     LDY 0x655B       ; Y = T_cycle
;     DD:9185  13           EMUL             ; 0x656B = count * T_cycle
;
;   Replacing the 4-byte `GLDAB 0x319E` (`18 F6 31 9E`) in-place with
;   `LDAB #COMFORT_BLINK_COUNT; NOP; NOP` (`C6 <N> A7 A7`) requires zero
;   code-cave space, shifts zero branch/instruction offsets, and is register-
;   and flag-safe (`CLRA` immediately clears A and sets N/Z/V=0 before EMUL).
;
; Customization:
;   Set COMFORT_BLINK_COUNT below to any count 1..81 (keeping 16-bit EMUL
;   product count * 800 < 65536 ms at stock flash timing).
;
; Build & Verify:
;   python3 tools/asm_rebuild.py \
;     --asm disasm/BV6N-14C094-AS_full.asm \
;     --manifest extracted/BV6N-14C094-AS/memory_map.json \
;     --fallback-blocks-dir extracted/BV6N-14C094-AS \
;     --header extracted/BV6N-14C094-AS/header.txt \
;     --mode hybrid \
;     --patch patches/comfort_turn_signal_count_14c094.asm \
;     --out-dir build/BV6N-14C094-AS_comfort5 \
;     --pack-vbf build/BV6N-14C094-AS_comfort5.VBF \
;     --verify
;   python3 tools/vbf_unpack.py --verify-only build/BV6N-14C094-AS_comfort5.VBF
;
; ECU Integrity Warning:
;   BV6N-14C094-AS carries an UNKNOWN 12-byte integrity trailer at
;   0x00FFABF0..0x00FFABFB (delegated by SBL to Primary Bootloader ROM via
;   vtable 0xFEC8; see docs/sbl_and_integrity_trailers.md). Test on a spare
;   bench BCMii before flashing modified payloads to a live vehicle.
; ============================================================================

.arch hcs12x

; Desired comfort turn signal blink count (stock: 3; valid at 800 ms cycle: 1..81)
COMFORT_BLINK_COUNT = 5

; ----------------------------------------------------------------------------
; Patch site in ext_turn_hazard_sm_DD_9094 (DD:917D / Ghidra 0x77517D)
; Replaces original 4-byte: 18 F6 31 9E  (GLDAB 0x319E)
; ----------------------------------------------------------------------------
ORG 0x77517D
    LDAB #COMFORT_BLINK_COUNT
    NOP
    NOP
