; ============================================================================
; Ford Focus MK3 (MY2012) BCMii (BV6N-14C094-AS, MC9S12XEP768 / HCS12X)
; Patch: Standard Cruise Control 5-Second Clutch-Cancel Auto-Resume
; ============================================================================
;
; Goal (Zero-PCM-Flash Workaround):
;   Leave PCM firmware (BV61-14C204-NK / SP) completely stock. Inside BCMii,
;   monitor PCM HS-CAN frames already received by XGATE on MSCAN1 (500 kbps)
;   and pulse RES (b5 = 0x0020) on HS-CAN 0x030 CcButtnStat (RAM 0x132F) when
;   standard Cruise Control was active, the driver presses the clutch pedal
;   (cancelling CC), and releases the clutch (< 25.0%) within 5.0 s.
;
; Verified Static Bindings (CONFIRMED in BV6N-14C094-AS, SIGCFG, BV61-14C204):
;   Scheduler hook site (100 ms / 10 Hz cadence, Slot 5 period=20 x 5 ms):
;     - 0x7A3B06 [E8:BB06] in sched_app_slot_6 (VBF blk_25_0x00E88000 + 0x3B06)
;       Original 4 bytes: 4A 9B 6B E2  (CALL 0x9B6B, 0xE2 -> sensor_fallback_tick)
;       Patched  4 bytes: 4A 80 00 D2  (CALL 0x8000, 0xD2 -> cc_clutch_auto_resume_hook)
;     - M60 sensor_fallback_tick is the sole writer of 0x132F and sets 0x37B8=0xFF
;       every 100 ms; Slot 8 (E9:8000 -> E9:AC52, SIGCFG 0x7C:1212) packs 0x132F
;       into HS-CAN 0x030 B4..B5 (34|11@0+) and sets CcButtnStat_UB every 10 ms.
;   Code cave (unused 0x3F-filled VBF blk_02_0x00D28000, MPU Desc 5 exec OK):
;     - 0x748000 [D2:8000] (no overlap with D3:8000 auto_rear_wiper or DD:917D comfort_turn)
;   Unused RAM state block (MPU Desc 0 R/W OK, outside Task 2 0x7A00..0x7A9F,
;   above BSS[2] 0x5002..0x7207, below XGATE RAM 0x7C00..0x7FFF, 0 refs in stock):
;     - 0x7900: magic byte (0xA5 once initialized; also reset on M60 0x6063 != 0)
;     - 0x7901: FSM state (0=IDLE, 1=ARMED, 2=SETTLE, 3=PULSE)
;     - 0x7902: tick timer (100 ms/tick)
;     - 0x7903: active-CC grace counter (catches early top-switch cancel <= 300 ms)
;   Live BCMii RAM signals (zero SIGCFG edits required):
;     - 0x1414 (u16 BE): HS 0x138 Clutch Pedal Pos (17|10@0+, 0.1%/bit, 0..1000;
;                        25.0% = 250 = 0x00FA; > 1000 = invalid/SNA)
;     - 0x25F1 & 0x07  : HS 0x060 B7 CC State (0=OFF, 1=STANDBY, 2=ACTIVE,
;                        3=ACTIVE_OVR, 4=FAULT/INHIBITED)
;     - 0x259D & 0x0E  : HS 0x200 B6 CcModeActl<<1 (0=NotActive, non-zero=Active)
;     - 0x132F (u16 BE): HS 0x030 CcButtnStat (0x0000=idle, 0x002F=LIN fallback)
;     - 0xED18         : CCC #23 Cruise Control (0x02=Standard CC only)
;     - 0x1310         : Power Mode (0x07=Ignition RUN)
;     - 0x130F         : Vehicle Mode (0x00=Normal; rejects Transport 3 / Crash 5)
;     - 0x140B         : Reverse Gear Active (0x00=not in Reverse)
;     - 0x14EE:02      : M60 SWM LIN error/timeout flag (1=fault)
;     - 0x110B:80      : Hardwired brake pedal switch (1=pressed)
;     - 0x1212:20      : CAN brake pedal switch (1=pressed)
;     - 0x110C:10      : Hardwired clutch bottom switch (1=pressed)
;     - 0x6063         : M60 cold-boot / wakeup init request flag (cleared by M60)
;
; PCM Button Encoding Safety Note (CONFIRMED in BV61-14C204-NK / SP):
;   - PCM 0x8017DBA4..0x8017DC4E sums all 11 bits of CcButtnStat (b0..b10) and
;     rejects any frame with popcount > 1. NEVER set b5|b6 (0x0060) together!
;   - b5 (0x0020) = dedicated RES (accepted unconditionally for RES_REQUEST).
;   - b6 (0x0040) = combo CAN/RES (alternative single-bit value if needed on
;     specific SWM variants; still strictly single-bit).
;   - 2 ticks @ 100 ms = 200 ms pulse (~20 HS-CAN 0x030 frames across ~5 PCM 40 ms
;     cycles; well below PCM's 60-tick stuck-button monitor).
;
; Build & Verify:
;   python3 tools/asm_rebuild.py \
;     --asm disasm/BV6N-14C094-AS_full.asm \
;     --manifest extracted/BV6N-14C094-AS/memory_map.json \
;     --fallback-blocks-dir extracted/BV6N-14C094-AS \
;     --header extracted/BV6N-14C094-AS/header.txt \
;     --mode hybrid \
;     --patch patches/cc_clutch_auto_resume_14c094.asm \
;     --out-dir build/BV6N-14C094-AS_cc_clutch_resume \
;     --pack-vbf build/BV6N-14C094-AS_cc_clutch_resume.VBF \
;     --verify
;   python3 tools/vbf_unpack.py --verify-only build/BV6N-14C094-AS_cc_clutch_resume.VBF
;   python3 tools/test_cc_clutch_auto_resume.py
;
; Composability:
;   Fully compatible with patches/auto_rear_wiper_follow_front.asm (E2:9954 -> D3:8000)
;   and patches/comfort_turn_signal_count_14c094.asm (DD:917D inline).
;
; ECU Integrity Warning:
;   BV6N-14C094-AS carries an UNKNOWN 12-byte integrity trailer at
;   0x00FFABF0..0x00FFABFB (delegated by SBL to Primary Bootloader ROM via
;   vtable 0xFEC8; see docs/sbl_and_integrity_trailers.md). Test on a spare
;   bench BCMii before flashing modified payloads to a live vehicle.
; ============================================================================

.arch hcs12x

; --- Tunable Parameters ---
CC_CLUTCH_THRESH_RAW = 0x00FA   ; 250 * 0.1% = 25.0% clutch release threshold
CC_CLUTCH_MAX_VALID  = 0x03E8   ; 1000 * 0.1% = 100.0% max valid 10-bit reading
CC_RESUME_WINDOW_TKS = 0x32     ; 50 ticks * 100 ms = 5.0 s max clutch-down window
CC_ACTIVE_MEM_TKS    = 0x03     ; 3 ticks * 100 ms = 300 ms early top-switch grace
CC_RES_PULSE_REM     = 0x01     ; 1 extra tick after initial inject -> 200 ms pulse
CC_RES_BTN_MASK      = 0x0020   ; b5 dedicated RES (alt single-bit: 0x0040; NEVER 0x0060)

; --- Unallocated Safe RAM State Block (MPU Desc 0 R/W, 0x0FF900..0x0FF903) ---
RAM_MAGIC            = 0x7900
RAM_STATE            = 0x7901
RAM_TIMER            = 0x7902
RAM_ACTIVE_MEM       = 0x7903
MAGIC_VAL            = 0xA5

; --- FSM States ---
ST_IDLE              = 0x00
ST_ARMED             = 0x01
ST_SETTLE            = 0x02
ST_PULSE             = 0x03

; ----------------------------------------------------------------------------
; 1. Hook site in sched_app_slot_6 (E8:BB06 / Ghidra 0x7A3B06)
;    Replaces original 4-byte: 4A 9B 6B E2  (CALL 0x9B6B, 0xE2)
; ----------------------------------------------------------------------------
ORG 0x7A3B06
    CALL 0x8000, 0xD2

; ----------------------------------------------------------------------------
; 2. Hook implementation in unused PPAGE 0xD2 flash (D2:8000 / Ghidra 0x748000)
; ----------------------------------------------------------------------------
ORG 0x748000
cc_clutch_auto_resume_hook:
    ; Step 1: Cold-boot / wakeup init BEFORE M60 clears 0x6063
    LDAB 0x6063
    BNE  do_init
    LDAB RAM_MAGIC
    CMPB #MAGIC_VAL
    BEQ  init_done
do_init:
    CLR  RAM_STATE
    CLR  RAM_TIMER
    CLR  RAM_ACTIVE_MEM
    LDAB #MAGIC_VAL
    STAB RAM_MAGIC

init_done:
    ; Step 2: Run original M60 sensor_fallback_tick (populates 0x132F, 0x37B8, clears 0x6063)
    CALL 0x9B6B, 0xE2

    ; Step 3: Global safety & variant guards (any failure aborts without touching 0x132F)
    LDAB 0xED18                 ; CCC #23 Cruise Control: 0x02 = Standard CC only
    CMPB #0x02
    LBNE abort_reset

    LDAB 0x1310                 ; Power Mode: 0x07 = Ignition RUN
    CMPB #0x07
    LBNE abort_reset

    LDAB 0x130F                 ; Vehicle Mode: 0x00 = Normal
    LBNE abort_reset

    LDAB 0x140B                 ; Reverse Gear Active: 0x00 = not in Reverse
    LBNE abort_reset

    BRSET 0x14EE, 0x02, guard_abort  ; M60 SWM LIN error / timeout
    BRSET 0x110B, 0x80, guard_abort  ; Hardwired brake pedal pressed
    BRSET 0x1212, 0x20, guard_abort  ; CAN brake pedal pressed

    LDD  0x132F                 ; Manual CC button or M60 fallback (0x002F) active?
    LBNE abort_reset

    LDD  0x1414                 ; HS 0x138 Clutch Pedal Pos: must be <= 1000 (100.0%)
    CPD  #CC_CLUTCH_MAX_VALID
    LBHI abort_reset
    BRA  dispatch_state

guard_abort:
    LBRA abort_reset

    ; Step 4: FSM dispatch
dispatch_state:
    LDAB RAM_STATE
    CMPB #ST_IDLE
    LBEQ state_idle
    CMPB #ST_ARMED
    LBEQ state_armed
    CMPB #ST_SETTLE
    LBEQ state_settle
    CMPB #ST_PULSE
    LBEQ state_pulse
    LBRA abort_reset

; --- ST_IDLE (0): track active CC and arm on clutch press ---
state_idle:
    LDD  0x1414
    CPD  #CC_CLUTCH_THRESH_RAW
    BCC  idle_clutch_down       ; 0x1414 >= 250 (25.0%) -> clutch pressed
    BRSET 0x110C, 0x10, idle_clutch_down  ; hardwired clutch bottom switch pressed

idle_clutch_up:
    LDAA 0x25F1
    ANDA #0x07                  ; A = HS 0x060 CC state (0..4)
    LDAB 0x259D
    ANDB #0x0E                  ; B = HS 0x200 CcModeActl << 1
    CMPA #0x02
    BEQ  idle_up_chk_200
    CMPA #0x03
    BNE  idle_up_not_active
idle_up_chk_200:
    CMPB #0x00
    BEQ  idle_up_not_active
    LDAB #CC_ACTIVE_MEM_TKS     ; CC actively controlling -> refresh 300 ms grace
    STAB RAM_ACTIVE_MEM
    RTC

idle_up_not_active:
    CMPA #0x01                  ; Standby?
    BNE  idle_up_clr_mem        ; OFF (0) or Fault (>=4) -> clear memory
    LDAB RAM_ACTIVE_MEM
    BEQ  idle_up_done
    DEC  RAM_ACTIVE_MEM         ; Decay grace counter by 100 ms
idle_up_done:
    RTC

idle_up_clr_mem:
    CLR  RAM_ACTIVE_MEM
    RTC

idle_clutch_down:
    LDAA 0x25F1
    ANDA #0x07                  ; A = HS 0x060 CC state (0..4)
    LDAB 0x259D
    ANDB #0x0E                  ; B = HS 0x200 CcModeActl << 1
    CMPA #0x02
    BEQ  idle_down_chk_200
    CMPA #0x03
    BNE  idle_down_chk_mem
idle_down_chk_200:
    CMPB #0x00
    BNE  idle_do_arm            ; CC active (2/3 && 0x200 != 0) -> ARM
idle_down_chk_mem:
    CMPA #0x01                  ; Standby?
    BNE  idle_down_clr_mem
    LDAB RAM_ACTIVE_MEM
    BEQ  idle_down_clr_mem      ; Not recently active -> do not arm
idle_do_arm:
    LDAB #ST_ARMED
    STAB RAM_STATE
    CLR  RAM_TIMER
    CLR  RAM_ACTIVE_MEM
    RTC

idle_down_clr_mem:
    CLR  RAM_ACTIVE_MEM
    RTC

; --- ST_ARMED (1): clutch held down, timing up to 5.0 s ---
state_armed:
    LDAA 0x25F1
    ANDA #0x07                  ; A = HS 0x060 CC state
    BEQ  armed_abort            ; CC turned OFF -> abort
    CMPA #0x04
    BCC  armed_abort            ; CC Fault/Inhibited -> abort

    INC  RAM_TIMER
    LDAB RAM_TIMER
    CMPB #CC_RESUME_WINDOW_TKS
    BHI  armed_abort            ; > 50 ticks (> 5.0 s) -> expired

    LDD  0x1414
    CPD  #CC_CLUTCH_THRESH_RAW
    BCC  armed_still_down       ; still >= 25.0%
    BRSET 0x110C, 0x10, armed_still_down  ; hardwired switch still pressed

    ; Clutch released within 5.0 s: require STANDBY (0x060=1) and NotActive (0x200=0)
    LDAA 0x25F1
    ANDA #0x07
    CMPA #0x01
    BNE  armed_abort
    LDAB 0x259D
    ANDB #0x0E
    CMPB #0x00
    BNE  armed_abort

    LDAB #ST_SETTLE             ; Wait 100 ms before injecting RES
    STAB RAM_STATE
armed_still_down:
    RTC

armed_abort:
    LBRA abort_reset

; --- ST_SETTLE (2): 100 ms released settle before pulsing RES ---
state_settle:
    LDAA 0x25F1
    ANDA #0x07
    CMPA #0x01
    BNE  settle_abort
    LDAB 0x259D
    ANDB #0x0E
    CMPB #0x00
    BNE  settle_abort

    LDD  0x1414
    CPD  #CC_CLUTCH_THRESH_RAW
    BCC  settle_repressed
    BRSET 0x110C, 0x10, settle_repressed

    ; Cleanly released in STANDBY -> inject first 100 ms tick of RES pulse
    LDD  #CC_RES_BTN_MASK
    STD  0x132F
    LDAB #ST_PULSE
    STAB RAM_STATE
    LDAB #CC_RES_PULSE_REM
    STAB RAM_TIMER
    RTC

settle_repressed:
    ; Double-clutch: stay within original 5.0 s budget
    INC  RAM_TIMER
    LDAB RAM_TIMER
    CMPB #CC_RESUME_WINDOW_TKS
    BHI  settle_abort
    LDAB #ST_ARMED
    STAB RAM_STATE
    RTC

settle_abort:
    LBRA abort_reset

; --- ST_PULSE (3): sustain RES pulse for remaining ticks ---
state_pulse:
    LDD  0x1414
    CPD  #CC_CLUTCH_THRESH_RAW
    BCC  abort_reset            ; Clutch re-pressed -> abort immediately
    BRSET 0x110C, 0x10, abort_reset

    LDAA 0x25F1
    ANDA #0x07
    CMPA #0x01
    BNE  abort_reset            ; Stop early if PCM resumed (2/3) or OFF/Fault
    LDAB 0x259D
    ANDB #0x0E
    CMPB #0x00
    BNE  abort_reset

    LDAB RAM_TIMER
    BEQ  abort_reset
    DEC  RAM_TIMER
    LDD  #CC_RES_BTN_MASK
    STD  0x132F
    LDAB RAM_TIMER
    BNE  pulse_done
    CLR  RAM_STATE
pulse_done:
    RTC

abort_reset:
    CLR  RAM_STATE
    CLR  RAM_TIMER
    CLR  RAM_ACTIVE_MEM
    RTC
