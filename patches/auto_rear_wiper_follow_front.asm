; ============================================================================
; Ford Focus MK3 (MY2012) BCMii (BV6N-14C094-AS, MC9S12XEP768 / HCS12X)
; Patch: Auto Rear Wiper Follows Auto Front Windshield Wiper
; ============================================================================
;
; Behavior:
;   In stock firmware, M58 (wiper_rear_tick @ E2:965D) only asserts the auto
;   rear wiper flag (0x601F) when Reverse gear is engaged (0x140B == 1).
;
;   This patch hooks CALL 0x9337, 0xE2 at E2:9954 (0x789954) -> D3:8000
;   (0x74C000, unused 0x3F-filled VBF block #3). Before running the rear wiper
;   FSM (wiper_rear_scale_timers -> wiper_rear_sm_dispatch), if:
;     1. Power/safety gating is valid (caller sp[0x03] == 1: PowerMode 6/7,
;        not Crash Mode 5, not BMS Load-Shed 7),
;     2. IPC/NVM Auto Rear Wiper user setting is enabled (0x1594 & 0x01 != 0),
;     3. Rear wiper stalk is OFF (0x1226 == 0, preserving manual INT/CONT),
;     4. Auto Front Windshield Wiper mode is active (M50 flag 0x1317 & 0x80),
;     5. LIN Rain Sensor is actively requesting front wipes (0x1227 != 0),
;   then:
;     - Light/moderate rain (1 <= 0x1227 < 14C095[0x3066], default 1..4):
;       sets 0x601F = 1 (rear intermittent wipe: 1.0 s ON / 9.6 s pause).
;     - Heavy rain (0x1227 >= 14C095[0x3066], default >= 5):
;       sets 0x601F = 1, 0x6024 = 1, 0x6020 = 0 (rear continuous wipe).
;   Stock reverse-gear auto-wipe and manual rear INT/CONT/WASH remain intact.
; ============================================================================

.arch hcs12x

; ----------------------------------------------------------------------------
; 1. Hook site in wiper_rear_tick (E2:9954 / Ghidra 0x789954)
;    Replaces original 4-byte: 4A 93 37 E2  (CALL 0x9337, 0xE2)
; ----------------------------------------------------------------------------
ORG 0x789954
    CALL 0x8000, 0xD3

; ----------------------------------------------------------------------------
; 2. Hook implementation in unused PPAGE 0xD3 flash (D3:8000 / Ghidra 0x74C000)
; ----------------------------------------------------------------------------
ORG 0x74C000
wiper_rear_auto_follow_hook:
    ; Caller sp[0x03] (power_ok) is at 0x06,SP after 3-byte CALL return frame
    LDAB 0x6, SP
    BEQ  call_orig

    ; Respect IPC/NVM "Auto Rear Wiper" user enable bit (0x1594:01)
    BRCLR 0x1594, 0x01, call_orig

    ; Only auto-operate when rear wiper stalk is OFF (0x1226 == 0)
    LDAB 0x1226
    BNE  call_orig

    ; Require M50 Auto Front Windshield Wiper mode active (0x1317:80)
    BRCLR 0x1317, 0x80, call_orig

    ; Check LIN Rain Sensor front wipe speed/demand (0x1227 != 0)
    LDAB 0x1227
    BEQ  call_orig

    ; Auto front wiper is actively operating -> assert auto rear wipe (0x601F = 1)
    LDAA #0x01
    STAA 0x601F

    ; Match front auto high-speed threshold from 14C095 (GPAGE=0x7F, addr 0x3066)
    LDAA #0x7F
    STAA GPAGE
    GLDAA 0x3066                ; A = 14C095[0x3066] (default 5)
    CBA                         ; Compare A - B (threshold - 0x1227)
    BHI  call_orig              ; If threshold > 0x1227, intermittent mode only

    ; Heavy rain (0x1227 >= threshold) -> mirror with continuous rear wipe
    LDAA #0x01
    STAA 0x6024
    CLR  0x6020

call_orig:
    CALL 0x9337, 0xE2           ; Original wiper_rear_scale_timers + FSM dispatch
    RTC
