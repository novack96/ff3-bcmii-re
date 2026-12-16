; ============================================================================
; Ford Focus MK3 (MY2012) BCMii (BV6N-14C095-AS, MC9S12XEP768 / HCS12X)
; Patch: Comfort (Lane-Change) Turn Signal Blink Count (Local Config DATA)
; ============================================================================
;
; Behavior (CONFIRMED):
;   In stock firmware, Module M42 (ext_turn_hazard) runs every 10 ms via
;   ext_turn_hazard_tick (DD:A4D5, sched_app_slot_2) and calls the comfort
;   turn signal state machine ext_turn_hazard_sm_DD_9094 (DD:9094).
;   When gated on by BV6N-14C095-AS[0x3019] bit 5 (0x20, stock 0x7E -> 1)
;   and PowerMode 6/7 (0x1310 == 6 || 7), a new stalk tap reads the comfort
;   blink count from Local Configuration BV6N-14C095-AS:
;     - DD:917D: 18 F6 31 9E   GLDAB 0x319E   (GPAGE = 0x7F -> VBF 0x00FCB19E)
;     - DD:9185: 13            EMUL           (0x656B = count * (T_on + T_off))
;     - Normal cycle (stock 0x3190/91): 350 ms ON + 450 ms OFF = 800 ms
;       (stock count 0x03 -> 3 * 800 ms = 2400 ms)
;     - Bulb-outage fast cycle (0x3192/93): 200 ms ON + 150 ms OFF = 350 ms
;       (stock count 0x03 -> 3 * 350 ms = 1050 ms)
;
; Customization:
;   Edit the `.byte 0x05` literal below to any desired blink count in
;   0x01..0x51 (1..81 blinks at the stock 800 ms cycle, keeping 16-bit
;   EMUL product count * 800 < 65536 ms). Note: tools/hcs12x_asm.py does
;   not resolve symbol assignments in .byte directives, so use a numeric
;   literal directly.
;
; Build & Verify:
;   python3 tools/asm_rebuild.py \
;     --asm disasm/pages/page_FC.asm \
;     --manifest extracted/BV6N-14C095-AS/memory_map.json \
;     --fallback-blocks-dir extracted/BV6N-14C095-AS \
;     --header extracted/BV6N-14C095-AS/header.txt \
;     --mode hybrid \
;     --patch patches/comfort_turn_signal_count_14c095.asm \
;     --out-dir build/BV6N-14C095-AS_comfort5 \
;     --pack-vbf build/BV6N-14C095-AS_comfort5.VBF \
;     --verify
;   python3 tools/vbf_unpack.py --verify-only build/BV6N-14C095-AS_comfort5.VBF
;
; ECU Integrity Warning:
;   BV6N-14C095-AS carries an UNKNOWN 2-byte trailing signature 0xCBBA at
;   0x00FCBFF8..0x00FCBFF9 (delegated by SBL to Primary Bootloader ROM via
;   vtable 0xFEC8; see docs/sbl_and_integrity_trailers.md). Test on a spare
;   bench BCMii before flashing modified payloads to a live vehicle.
; ============================================================================

.arch hcs12x

; Comfort turn signal blink count in BV6N-14C095-AS (VBF 0x00FCB19E / GPAGE 0x7F:0x319E)
; Stock: 0x03 (3 blinks). Valid range at stock 800 ms cycle: 0x01..0x51 (1..81 blinks).
ORG 0x7F319E
    .byte 0x05
