/**
 * @file bcm_com_signals.c
 * @brief Reverse-engineered Volcano Communications Signal / DTC Fault Monitor
 *        Engine & Periodic Dispatchers (PPAGE 0xF6 / 0xF8) for Ford Focus MK3
 *        (MY2012) BCMii (BV6N-14C094-AS.VBF).
 *
 * Covers all 15 functions in disasm/decompiled_comms/group_c3_com_signals.c,
 * cross-checked directly against disasm/pages/page_F6.asm, page_F8.asm,
 * page_FD.asm, page_D6.asm, and PPAGE 0xF4 / 0xD4 binary tables:
 *   - Shared Signal / DTC Monitor Helpers (PPAGE 0xF6):
 *       1. com_sig_bitflag_set   @ 0x7DB40E [F6:B40E] (312 callers)
 *       2. com_sig_state_helper  @ 0x7DB428 [F6:B428] (156 callers)
 *   - Signal / DTC Monitor Engine Initialization (PPAGE 0xF6):
 *       3. com_init_F6_B77F      @ 0x7DB77F [F6:B77F] (159 unique callees / 160 calls)
 *   - Main 20 ms Comms Tick Sub-Handlers (PPAGE 0xF6 / 0xF8, via sched_com_tick FD:9417):
 *       4. com_tick_F6_B4C4      @ 0x7DB4C4 [F6:B4C4] ( 2 callees, 20 ms slot[1])
 *       5. com_tick_F8_956C      @ 0x7E156C [F8:956C] ( 4 callees, 20 ms slot[1])
 *   - Periodic Comms Slot 0..2 Stubs (PPAGE 0xF6, via sched_com_slot_0..2 FD:9499..94A3):
 *       6. com_tick_F6_B4CD      @ 0x7DB4CD [F6:B4CD] ( 0 callees, 40 ms slot[2] stub)
 *       7. com_tick_F6_B4CE      @ 0x7DB4CE [F6:B4CE] ( 0 callees, 80 ms slot[3] stub)
 *       8. com_tick_F6_B4CF      @ 0x7DB4CF [F6:B4CF] ( 0 callees, 100 ms slot[4] stub)
 *   - Periodic Comms Slot 3 (200 ms, phase 3, slot[9] via sched_com_slot_3 FD:94A8):
 *       9. com_tick_F6_B4D0      @ 0x7DB4D0 [F6:B4D0] (68 callees: 64 monitors)
 *      10. com_tick_F8_AD66      @ 0x7E2D66 [F8:AD66] ( 0 callees)
 *      11. com_tick_F8_B6F8      @ 0x7E36F8 [F8:B6F8] ( 2 callees, 2000 ms timer)
 *   - Periodic Comms Slot 4 (200 ms, phase 5, slot[10] via sched_com_slot_4 FD:94B5):
 *      12. com_tick_F6_B5F6      @ 0x7DB5F6 [F6:B5F6] (62 callees: 51 + 9 warmup monitors)
 *      13. com_tick_F8_B09C      @ 0x7E309C [F8:B09C] ( 6 callees, RX buffer clear)
 *   - Periodic Comms Slot 5 (1000 ms, phase 53, slot[6] via sched_com_slot_5 FD:94BE):
 *      14. com_tick_F6_B6F9      @ 0x7DB6F9 [F6:B6F9] ( 1 callee: 6-ch 1 s debouncer)
 *   - Periodic Comms Slot 6 (2000 ms, phase 98, slot[7] via sched_com_slot_6 FD:94C3):
 *      15. com_tick_F6_B6FE      @ 0x7DB6FE [F6:B6FE] (32 callees: 31 monitors)
 *
 * Signal/DTC Partitioning Architecture (CONFIRMED from D4/D6/F4/F6/F8/FD):
 *   - Every one of the 156 channels initialized by com_init_F6_B77F owns a 4-byte
 *     RAM block (3-byte state/timer struct cleared by F8:B888 + 1-byte bitflag
 *     initialized to |= 0x0F by F6:B40E at global 0x0FBA4C..0x0FBCF9 -> local
 *     0x3A4C..0x3CF9) and a 24-byte descriptor in PPAGE 0xF4 (0x7D2C55..0x7D3ADD)
 *     executed via diag_com_helper_b736 (F8:B736) to drive the 246-entry DTC
 *     status table (0x7D20E3 = 0xF6, RAM 0x5020[246], FD:94C8 / FD:94E2 / FD:AAF9).
 *   - Partitioning across periodic slots is by execution cadence & phase load
 *     balancing in Task 1's 11-slot 10 ms time-slice table (0x36B6):
 *       * 20 ms (slot[1]):         1 fast monitor (F7:9D47 in F6:B4C4)
 *       * 200 ms phase 3 (slot[9]): 64 monitors (F6:B4D0) + refresh trigger (F6:B42C)
 *       * 200 ms phase 5 (slot[10]): 60 monitors (F6:B5F6: 51 unconditional + 9 gated
 *                                   on warmup counter 0x3D01 <= 3)
 *       * 1000 ms phase 53 (slot[6]): 6-channel 1 s status debouncer (F8:B89D)
 *       * 2000 ms phase 98 (slot[7]): 31 slow-cadence monitors (F6:B6FE)
 *     Sum: 1 + 64 + 60 + 31 = 156 monitor channels (+ F8:B890/B89D = 157).
 *
 * Ghidra Decompiler Artifacts Fixed Against Assembly:
 *   - Ghidra inverted BRSET branch polarity (`(~x & mask) == 0`) in
 *     com_tick_F8_956C (0x7E156C, 0x7E1599) and com_tick_F8_AD66 (0x7E2D6B).
 *   - Ghidra misread the HCS12X `0x8F 0xC6 0x01` (`CPS #0xC601` 2-byte skip over
 *     `LDAB #1`) in com_init_F6_B77F (0x7DBA03, 0x7DBA15) as `CPS 0x7dba04`.
 *   - Ghidra fabricated `extraout_A << 8` / `uVar6 & 0xff00` register arguments
 *     for `CLRB` (`0x00`) calls in com_tick_F8_B09C and com_tick_F8_B6F8, and
 *     missed the 1-byte stack argument `0` pushed before `CALL 0xB663, 0xF8`.
 *   - Ghidra assumed RPAGE=0xFD for 0x1xxx paged RAM (runtime RPAGE=0xF9).
 *
 * Evidence Rubric:
 *   - CONFIRMED : Exact instruction sequence, call targets, cadence slots,
 *                 RAM/GPAGE addresses, and F4 descriptor / DTC table mechanics.
 *   - INFERRED  : Semantic naming of unmapped RAM flags and individual
 *                 signal/DTC monitor channel roles.
 *   - UNKNOWN   : Specific vehicle signal/DTC meaning for individual F6/F7/F8
 *                 monitor callbacks not yet cross-referenced to a DBC/DTC ID.
 */

#include "bcm_fixed_upper.h"
#include "bcm_structs.h"

/* ========================================================================== */
/* 1. Constants, Intrinsics & External RAM Globals                            */
/* ========================================================================== */

#define COM_SIG_BITFLAG_INIT_MASK   0x0Fu   /* Low 4 flag bits set on init (F6:B40E) */
#define COM_FLAG_14BF_ACTIVE        0x10u   /* 0x14BF bit 4: COM stack active        */
#define COM_SIG_WARMUP_MAX_TICKS    3u      /* 4-tick (800 ms) post-init gate 0x3D01 */
#define COM_STATE_ACTIVE_40         0x40    /* FC:AD35 active/online state 0x40      */
#define COM_TIMER_2000MS            2000u   /* 2000 ms timeout passed to F8:B663     */

#define DTC_POLL_IDX_7D             0x007Du /* Polled via FD:BFB6 in B77F / BA42     */
#define DTC_POLL_IDX_7F             0x007Fu /* Polled via FD:BFB6 in B77F / BA42     */
#define DTC_POLL_STATUS_BIT3        0x08u   /* Bit 3 of FD:BFB6 return value         */

/* 23-bit global read intrinsic matching cpu_gstore8/16 in mc9s12xep768_regs.h */
extern uint8_t cpu_gread8(uint8_t gpage, uint16_t off); /* GLDAA 0,IX */

/* Paged RAM (0x1000..0x1FFF, RPAGE = 0xF9 -> global 0x0F9000..0x0F9FFF) */
extern volatile uint8_t  g_com_sig_1169;            /* 0x1169 (bit 0 -> 0x1519:7)    */
extern volatile uint8_t  g_app_com_flags_14BF;      /* 0x14BF (bit 4 = comms active) */
extern volatile uint8_t  g_com_sig_14EB;            /* 0x14EB (bits 1,0 mirror 3D02/3)*/
extern volatile uint8_t  g_com_sig_14ED;            /* 0x14ED (bit 5 gates F5:A916)  */
extern volatile uint8_t  g_com_sig_1519;            /* 0x1519 (bit 7 <- 0x1169:0)    */
extern volatile uint8_t  g_com_sig_1557;            /* 0x1557 (bit 1 cleared F8:AD66)*/
extern volatile uint8_t  g_com_sig_1577;            /* 0x1577 (bit 4 in F6:B42C)     */
extern volatile uint8_t  g_com_sig_15C6;            /* 0x15C6 (bits 2:1 cleared B4D0)*/
extern volatile uint16_t g_com_sig_174C;            /* 0x174C (latched to 0x3CFF)    */

/* Fixed RAM (0x2000..0x3FFF -> internal RAM under MMCCTL1 = 0x0F) */
extern volatile uint8_t  g_com_sig_3846;            /* 0x3846 (set 0xFF on 3D03 upd) */
extern volatile uint8_t  g_com_sig_3847;            /* 0x3847 (set 0xFF on 3D02 upd) */
extern volatile uint8_t  g_com_sig_3857;            /* 0x3857 (bit 1 atomic test&clr)*/
extern volatile uint8_t  g_com_sig_38C3;            /* 0x38C3 (set 0xFF in F8:AD66)  */
extern volatile uint8_t  g_com_sig_38F4;            /* 0x38F4 (bit 0 in F6:B42C)     */
extern volatile uint8_t  g_com_sig_39CC;            /* 0x39CC (set 1 when COM off)   */
extern volatile uint8_t  g_com_sig_3A3D;            /* 0x3A3D (2000 ms timer arm)    */

/* 6-channel 1 s signal debounce counter bank (`0x3A43..0x3A48`, com_sig_debounce_bank_t) */
#define g_com_sig_debounce_3A43  BCM_RAM_PTR(com_sig_debounce_bank_t, 0x3A43u)

/* 156 x 4-byte per-channel monitor RAM state (`0x3A4C..0x3CF9`, com_sig_channel_ram_t[156]) */
#define g_com_sig_channels_3A4C  BCM_RAM_PTR(com_sig_channel_ram_t, 0x3A4Cu)

/* Signal-engine refresh latches & warmup state (`0x3CFA..0x3D03`, com_sig_refresh_ctx_t) */
#define g_com_sig_refresh_ctx    BCM_RAM_PTR(com_sig_refresh_ctx_t, 0x3CFAu)

/* ========================================================================== */
/* 2. External Callee Prototypes                                              */
/* ========================================================================== */

/* --- Core & Cross-Module Helpers --- */
extern uint8_t sys_core_helper_9c17(uint8_t bit_idx, volatile uint8_t *flag_byte); /* 0x759C17 [D6:9C17] */
extern void    lib_sig_f5_fn_F5_A916(uint8_t arg);                                 /* 0x7D6916 [F5:A916] */
extern uint8_t mw_fd_fn_FD_BFB6(uint16_t dtc_idx);                                 /* 0x7F7FB6 [FD:BFB6] */
extern int16_t com_tick_FC_AD35(void);                                             /* 0x7F2D35 [FC:AD35] */
extern void    com_tick_F9_BD21(void);                                             /* 0x7E7D21 [F9:BD21] */

/* --- Refresh Latch & Status Accessors (PPAGE 0xF6 / 0xF8) --- */
extern void    sig_f6_fn_F6_B42C(void);             /* 0x7DB42C [F6:B42C] */
extern void    sig_f6_fn_F6_B46A(void);             /* 0x7DB46A [F6:B46A] */
extern void    rmw_ram3CFA_F6_B480(void);           /* 0x7DB480 [F6:B480] */
extern void    rmw_ram3CFA_F6_B491(void);           /* 0x7DB491 [F6:B491] */
extern void    rmw_ram3CFA_F6_B4A2(void);           /* 0x7DB4A2 [F6:B4A2] */
extern void    rmw_ram3CFA_F6_B4B3(void);           /* 0x7DB4B3 [F6:B4B3] */
extern void    sig_f6_fn_F6_BA42(void);             /* 0x7DBA42 [F6:BA42] */

extern void    set_ram39CD_F8_95AE(uint8_t val);    /* 0x7E15AE [F8:95AE] */
extern uint8_t get_ram39CD_F8_95B2(void);           /* 0x7E15B2 [F8:95B2] */
extern uint8_t get_ram39CF_F8_95B6(void);           /* 0x7E15B6 [F8:95B6] */
extern void    sig_f8_sm_F8_9F74(void);             /* 0x7E1F74 [F8:9F74] */
extern void    set_ram3A3C_F8_B0C2(uint8_t val);    /* 0x7E30C2 [F8:B0C2] */
extern uint8_t get_ram3A3C_F8_B0C6(void);           /* 0x7E30C6 [F8:B0C6] */
extern void    set_ram3A3B_F8_B0CA(uint8_t val);    /* 0x7E30CA [F8:B0CA] */
extern uint8_t get_ram3A3B_F8_B0CE(void);           /* 0x7E30CE [F8:B0CE] */
extern void    sig_f8_fn_F8_B62E(uint8_t ch);       /* 0x7E362E [F8:B62E] */
extern uint8_t sig_f8_fn_F8_B663(uint16_t ms, uint8_t ch); /* 0x7E3663 [F8:B663] */
extern void    set_ram3A43_F8_B890(void);           /* 0x7E3890 [F8:B890] */
extern void    sig_f8_fn_F8_B89D(void);             /* 0x7E389D [F8:B89D] */
/* --- 156 Signal/DTC Monitor Init Routines (called by com_init_F6_B77F) --- */
extern void sig_f8_fn_F8_B971(void); /* 0x7E3971 [F8:B971] */
extern void sig_f8_fn_F8_BA1D(void); /* 0x7E3A1D [F8:BA1D] */
extern void sig_f8_fn_F8_BACF(void); /* 0x7E3ACF [F8:BACF] */
extern void sig_f8_fn_F8_BB81(void); /* 0x7E3B81 [F8:BB81] */
extern void sig_f8_fn_F8_BC28(void); /* 0x7E3C28 [F8:BC28] */
extern void sig_f8_fn_F8_BCCD(void); /* 0x7E3CCD [F8:BCCD] */
extern void sig_f8_fn_F8_BD77(void); /* 0x7E3D77 [F8:BD77] */
extern void sig_f8_fn_F8_BE31(void); /* 0x7E3E31 [F8:BE31] */
extern void sig_f8_fn_F8_BEE6(void); /* 0x7E3EE6 [F8:BEE6] */
extern void sig_f8_fn_F8_BF99(void); /* 0x7E3F99 [F8:BF99] */
extern void sig_f7_fn_F7_804F(void); /* 0x7DC04F [F7:804F] */
extern void sig_f7_fn_F7_8101(void); /* 0x7DC101 [F7:8101] */
extern void sig_f7_fn_F7_81B1(void); /* 0x7DC1B1 [F7:81B1] */
extern void sig_f7_fn_F7_8267(void); /* 0x7DC267 [F7:8267] */
extern void sig_f7_fn_F7_8334(void); /* 0x7DC334 [F7:8334] */
extern void sig_f7_fn_F7_83EA(void); /* 0x7DC3EA [F7:83EA] */
extern void sig_f7_fn_F7_84A0(void); /* 0x7DC4A0 [F7:84A0] */
extern void sig_f7_fn_F7_8555(void); /* 0x7DC555 [F7:8555] */
extern void sig_f7_fn_F7_8608(void); /* 0x7DC608 [F7:8608] */
extern void sig_f7_fn_F7_86BA(void); /* 0x7DC6BA [F7:86BA] */
extern void sig_f7_fn_F7_8768(void); /* 0x7DC768 [F7:8768] */
extern void sig_f7_fn_F7_8850(void); /* 0x7DC850 [F7:8850] */
extern void sig_f7_fn_F7_8938(void); /* 0x7DC938 [F7:8938] */
extern void sig_f7_fn_F7_8A35(void); /* 0x7DCA35 [F7:8A35] */
extern void sig_f7_fn_F7_8B32(void); /* 0x7DCB32 [F7:8B32] */
extern void sig_f7_fn_F7_8BE6(void); /* 0x7DCBE6 [F7:8BE6] */
extern void sig_f7_fn_F7_8C9A(void); /* 0x7DCC9A [F7:8C9A] */
extern void sig_f7_fn_F7_8D4D(void); /* 0x7DCD4D [F7:8D4D] */
extern void sig_f7_fn_F7_8DFF(void); /* 0x7DCDFF [F7:8DFF] */
extern void sig_f7_fn_F7_8EB0(void); /* 0x7DCEB0 [F7:8EB0] */
extern void sig_f7_fn_F7_91D7(void); /* 0x7DD1D7 [F7:91D7] */
extern void sig_f7_fn_F7_9299(void); /* 0x7DD299 [F7:9299] */
extern void sig_f7_fn_F7_9356(void); /* 0x7DD356 [F7:9356] */
extern void sig_f7_fn_F7_9428(void); /* 0x7DD428 [F7:9428] */
extern void sig_f7_fn_F7_94EA(void); /* 0x7DD4EA [F7:94EA] */
extern void sig_f7_fn_F7_95BC(void); /* 0x7DD5BC [F7:95BC] */
extern void sig_f7_fn_F7_9668(void); /* 0x7DD668 [F7:9668] */
extern void sig_f7_fn_F7_972A(void); /* 0x7DD72A [F7:972A] */
extern void sig_f7_fn_F7_97D4(void); /* 0x7DD7D4 [F7:97D4] */
extern void sig_f7_fn_F7_B823(void); /* 0x7DF823 [F7:B823] */
extern void sig_f7_fn_F7_B8CF(void); /* 0x7DF8CF [F7:B8CF] */
extern void sig_f7_fn_F7_B97B(void); /* 0x7DF97B [F7:B97B] */
extern void sig_f7_fn_F7_BA2A(void); /* 0x7DFA2A [F7:BA2A] */
extern void sig_f7_fn_F7_8F79(void); /* 0x7DCF79 [F7:8F79] */
extern void sig_f7_fn_F7_903D(void); /* 0x7DD03D [F7:903D] */
extern void sig_f7_fn_F7_910A(void); /* 0x7DD10A [F7:910A] */
extern void sig_f7_fn_F7_BAD9(void); /* 0x7DFAD9 [F7:BAD9] */
extern void sig_f7_fn_F7_BBB4(void); /* 0x7DFBB4 [F7:BBB4] */
extern void sig_f7_fn_F7_9888(void); /* 0x7DD888 [F7:9888] */
extern void sig_f7_fn_F7_9934(void); /* 0x7DD934 [F7:9934] */
extern void sig_f7_fn_F7_99DF(void); /* 0x7DD9DF [F7:99DF] */
extern void sig_f7_fn_F7_9A8B(void); /* 0x7DDA8B [F7:9A8B] */
extern void sig_f7_fn_F7_9B37(void); /* 0x7DDB37 [F7:9B37] */
extern void sig_f7_fn_F7_9BE3(void); /* 0x7DDBE3 [F7:9BE3] */
extern void sig_f7_fn_F7_9C8C(void); /* 0x7DDC8C [F7:9C8C] */
extern void sig_f7_fn_F7_9D36(void); /* 0x7DDD36 [F7:9D36] */
extern void sig_f7_fn_F7_9F3C(void); /* 0x7DDF3C [F7:9F3C] */
extern void sig_f7_fn_F7_9E40(void); /* 0x7DDE40 [F7:9E40] */
extern void sig_f7_fn_F7_A002(void); /* 0x7DE002 [F7:A002] */
extern void sig_f7_fn_F7_A116(void); /* 0x7DE116 [F7:A116] */
extern void sig_f7_fn_F7_A1E3(void); /* 0x7DE1E3 [F7:A1E3] */
extern void sig_f7_fn_F7_A2A1(void); /* 0x7DE2A1 [F7:A2A1] */
extern void sig_f7_fn_F7_A35A(void); /* 0x7DE35A [F7:A35A] */
extern void sig_f7_fn_F7_A420(void); /* 0x7DE420 [F7:A420] */
extern void sig_f7_fn_F7_A4E6(void); /* 0x7DE4E6 [F7:A4E6] */
extern void sig_f7_fn_F7_A5B2(void); /* 0x7DE5B2 [F7:A5B2] */
extern void sig_f7_fn_F7_A65B(void); /* 0x7DE65B [F7:A65B] */
extern void sig_f7_fn_F7_A76C(void); /* 0x7DE76C [F7:A76C] */
extern void sig_f7_fn_F7_AA46(void); /* 0x7DEA46 [F7:AA46] */
extern void sig_f7_fn_F7_AAFA(void); /* 0x7DEAFA [F7:AAFA] */
extern void sig_f7_fn_F7_A868(void); /* 0x7DE868 [F7:A868] */
extern void sig_f7_fn_F7_A957(void); /* 0x7DE957 [F7:A957] */
extern void sig_f7_fn_F7_ABB0(void); /* 0x7DEBB0 [F7:ABB0] */
extern void sig_f7_fn_F7_AC7B(void); /* 0x7DEC7B [F7:AC7B] */
extern void sig_f7_fn_F7_AD27(void); /* 0x7DED27 [F7:AD27] */
extern void sig_f7_fn_F7_ADDE(void); /* 0x7DEDDE [F7:ADDE] */
extern void sig_f7_fn_F7_AEC6(void); /* 0x7DEEC6 [F7:AEC6] */
extern void sig_f7_fn_F7_AFAE(void); /* 0x7DEFAE [F7:AFAE] */
extern void sig_f7_fn_F7_B06C(void); /* 0x7DF06C [F7:B06C] */
extern void sig_f7_fn_F7_B121(void); /* 0x7DF121 [F7:B121] */
extern void sig_f7_fn_F7_B1D9(void); /* 0x7DF1D9 [F7:B1D9] */
extern void sig_f7_fn_F7_B2A5(void); /* 0x7DF2A5 [F7:B2A5] */
extern void sig_f7_fn_F7_B3C8(void); /* 0x7DF3C8 [F7:B3C8] */
extern void sig_f7_fn_F7_B470(void); /* 0x7DF470 [F7:B470] */
extern void sig_f7_fn_F7_B52A(void); /* 0x7DF52A [F7:B52A] */
extern void sig_f7_fn_F7_B5E2(void); /* 0x7DF5E2 [F7:B5E2] */
extern void sig_f7_fn_F7_B68E(void); /* 0x7DF68E [F7:B68E] */
extern void sig_f7_fn_F7_B75B(void); /* 0x7DF75B [F7:B75B] */
extern void sig_f7_fn_F7_BC8F(void); /* 0x7DFC8F [F7:BC8F] */
extern void sig_f7_fn_F7_BD4C(void); /* 0x7DFD4C [F7:BD4C] */
extern void sig_f7_fn_F7_BE8E(void); /* 0x7DFE8E [F7:BE8E] */
extern void sig_f7_fn_F7_BF5B(void); /* 0x7DFF5B [F7:BF5B] */
extern void sig_f7_fn_F7_BFEC(void); /* 0x7DFFEC [F7:BFEC] */
extern void sig_f6_fn_F6_80FB(void); /* 0x7D80FB [F6:80FB] */
extern void sig_f6_fn_F6_81A6(void); /* 0x7D81A6 [F6:81A6] */
extern void sig_f6_fn_F6_8272(void); /* 0x7D8272 [F6:8272] */
extern void sig_f6_fn_F6_833E(void); /* 0x7D833E [F6:833E] */
extern void sig_f6_fn_F6_840A(void); /* 0x7D840A [F6:840A] */
extern void sig_f6_fn_F6_84D5(void); /* 0x7D84D5 [F6:84D5] */
extern void sig_f6_fn_F6_857D(void); /* 0x7D857D [F6:857D] */
extern void sig_f6_fn_F6_864E(void); /* 0x7D864E [F6:864E] */
extern void sig_f6_fn_F6_871F(void); /* 0x7D871F [F6:871F] */
extern void sig_f6_fn_F6_87F0(void); /* 0x7D87F0 [F6:87F0] */
extern void sig_f6_fn_F6_88C1(void); /* 0x7D88C1 [F6:88C1] */
extern void sig_f6_fn_F6_8999(void); /* 0x7D8999 [F6:8999] */
extern void sig_f6_fn_F6_8A42(void); /* 0x7D8A42 [F6:8A42] */
extern void sig_f6_fn_F6_8B13(void); /* 0x7D8B13 [F6:8B13] */
extern void sig_f6_fn_F6_8BE2(void); /* 0x7D8BE2 [F6:8BE2] */
extern void sig_f6_fn_F6_8CB3(void); /* 0x7D8CB3 [F6:8CB3] */
extern void sig_f6_fn_F6_8D84(void); /* 0x7D8D84 [F6:8D84] */
extern void sig_f6_fn_F6_8E5C(void); /* 0x7D8E5C [F6:8E5C] */
extern void sig_f6_fn_F6_8F0F(void); /* 0x7D8F0F [F6:8F0F] */
extern void sig_f6_fn_F6_8FEE(void); /* 0x7D8FEE [F6:8FEE] */
extern void sig_f6_fn_F6_90CD(void); /* 0x7D90CD [F6:90CD] */
extern void sig_f6_fn_F6_91AC(void); /* 0x7D91AC [F6:91AC] */
extern void sig_f6_fn_F6_928B(void); /* 0x7D928B [F6:928B] */
extern void sig_f6_fn_F6_9371(void); /* 0x7D9371 [F6:9371] */
extern void sig_f6_fn_F6_9448(void); /* 0x7D9448 [F6:9448] */
extern void sig_f6_fn_F6_9526(void); /* 0x7D9526 [F6:9526] */
extern void sig_f6_fn_F6_9615(void); /* 0x7D9615 [F6:9615] */
extern void sig_f6_fn_F6_96EC(void); /* 0x7D96EC [F6:96EC] */
extern void sig_f6_fn_F6_97CA(void); /* 0x7D97CA [F6:97CA] */
extern void sig_f6_fn_F6_98A1(void); /* 0x7D98A1 [F6:98A1] */
extern void sig_f6_fn_F6_9978(void); /* 0x7D9978 [F6:9978] */
extern void sig_f6_fn_F6_9A50(void); /* 0x7D9A50 [F6:9A50] */
extern void sig_f6_fn_F6_9B36(void); /* 0x7D9B36 [F6:9B36] */
extern void sig_f6_fn_F6_9C0C(void); /* 0x7D9C0C [F6:9C0C] */
extern void sig_f6_fn_F6_9CF6(void); /* 0x7D9CF6 [F6:9CF6] */
extern void sig_f6_fn_F6_9DD1(void); /* 0x7D9DD1 [F6:9DD1] */
extern void sig_f6_fn_F6_9EAC(void); /* 0x7D9EAC [F6:9EAC] */
extern void sig_f6_fn_F6_9F87(void); /* 0x7D9F87 [F6:9F87] */
extern void sig_f6_fn_F6_A05E(void); /* 0x7DA05E [F6:A05E] */
extern void sig_f6_fn_F6_A19D(void); /* 0x7DA19D [F6:A19D] */
extern void sig_f6_fn_F6_A2E3(void); /* 0x7DA2E3 [F6:A2E3] */
extern void sig_f6_fn_F6_A3AD(void); /* 0x7DA3AD [F6:A3AD] */
extern void sig_f6_fn_F6_A4A1(void); /* 0x7DA4A1 [F6:A4A1] */
extern void sig_f6_fn_F6_A57E(void); /* 0x7DA57E [F6:A57E] */
extern void sig_f6_fn_F6_A639(void); /* 0x7DA639 [F6:A639] */
extern void sig_f6_fn_F6_A6EF(void); /* 0x7DA6EF [F6:A6EF] */
extern void sig_f6_fn_F6_A7B7(void); /* 0x7DA7B7 [F6:A7B7] */
extern void sig_f6_fn_F6_A8EE(void); /* 0x7DA8EE [F6:A8EE] */
extern void sig_f6_fn_F6_A9C2(void); /* 0x7DA9C2 [F6:A9C2] */
extern void sig_f6_fn_F6_AA6A(void); /* 0x7DAA6A [F6:AA6A] */
extern void sig_f6_fn_F6_AB14(void); /* 0x7DAB14 [F6:AB14] */
extern void sig_f6_fn_F6_ABBC(void); /* 0x7DABBC [F6:ABBC] */
extern void sig_f6_fn_F6_AC68(void); /* 0x7DAC68 [F6:AC68] */
extern void sig_f6_fn_F6_AD32(void); /* 0x7DAD32 [F6:AD32] */
extern void sig_f6_fn_F6_ADDE(void); /* 0x7DADDE [F6:ADDE] */
extern void sig_f6_fn_F6_AEA8(void); /* 0x7DAEA8 [F6:AEA8] */
extern void sig_f6_fn_F6_AF50(void); /* 0x7DAF50 [F6:AF50] */
extern void sig_f6_fn_F6_AFFC(void); /* 0x7DAFFC [F6:AFFC] */
extern void sig_f6_fn_F6_B0A7(void); /* 0x7DB0A7 [F6:B0A7] */
extern void sig_f6_fn_F6_B158(void); /* 0x7DB158 [F6:B158] */
extern void sig_f6_fn_F6_B209(void); /* 0x7DB209 [F6:B209] */
extern void sig_f6_fn_F6_B2B6(void); /* 0x7DB2B6 [F6:B2B6] */
extern void sig_f6_fn_F6_B362(void); /* 0x7DB362 [F6:B362] */

/* --- 1 Fast 20 ms Signal/DTC Monitor Tick (called by com_tick_F6_B4C4) --- */
extern void sig_f7_fn_F7_9D47(void); /* 0x7DDD47 [F7:9D47] */

/* --- 64 Periodic 200 ms (phase 3) Monitor Ticks (called by com_tick_F6_B4D0) --- */
extern void sig_f8_fn_F8_B982(void); /* 0x7E3982 [F8:B982] */
extern void sig_f8_fn_F8_BA2E(void); /* 0x7E3A2E [F8:BA2E] */
extern void sig_f8_fn_F8_BC39(void); /* 0x7E3C39 [F8:BC39] */
extern void sig_f8_fn_F8_BEF7(void); /* 0x7E3EF7 [F8:BEF7] */
extern void sig_f8_fn_F8_BFAA(void); /* 0x7E3FAA [F8:BFAA] */
extern void sig_f7_fn_F7_8060(void); /* 0x7DC060 [F7:8060] */
extern void sig_f7_fn_F7_8112(void); /* 0x7DC112 [F7:8112] */
extern void sig_f7_fn_F7_81C2(void); /* 0x7DC1C2 [F7:81C2] */
extern void sig_f7_fn_F7_8278(void); /* 0x7DC278 [F7:8278] */
extern void sig_f7_fn_F7_83FB(void); /* 0x7DC3FB [F7:83FB] */
extern void sig_f7_fn_F7_84B1(void); /* 0x7DC4B1 [F7:84B1] */
extern void sig_f7_fn_F7_8566(void); /* 0x7DC566 [F7:8566] */
extern void sig_f7_fn_F7_877E(void); /* 0x7DC77E [F7:877E] */
extern void sig_f7_fn_F7_8866(void); /* 0x7DC866 [F7:8866] */
extern void sig_f7_fn_F7_894E(void); /* 0x7DC94E [F7:894E] */
extern void sig_f7_fn_F7_8A4B(void); /* 0x7DCA4B [F7:8A4B] */
extern void sig_f7_fn_F7_8B43(void); /* 0x7DCB43 [F7:8B43] */
extern void sig_f7_fn_F7_8BF7(void); /* 0x7DCBF7 [F7:8BF7] */
extern void sig_f7_fn_F7_8CAB(void); /* 0x7DCCAB [F7:8CAB] */
extern void sig_f7_fn_F7_8D5E(void); /* 0x7DCD5E [F7:8D5E] */
extern void sig_f7_fn_F7_8E10(void); /* 0x7DCE10 [F7:8E10] */
extern void sig_f7_fn_F7_8EC1(void); /* 0x7DCEC1 [F7:8EC1] */
extern void sig_f7_fn_F7_91E8(void); /* 0x7DD1E8 [F7:91E8] */
extern void sig_f7_fn_F7_92AA(void); /* 0x7DD2AA [F7:92AA] */
extern void sig_f7_fn_F7_9367(void); /* 0x7DD367 [F7:9367] */
extern void sig_f7_fn_F7_9439(void); /* 0x7DD439 [F7:9439] */
extern void sig_f7_fn_F7_94FB(void); /* 0x7DD4FB [F7:94FB] */
extern void sig_f7_fn_F7_95CD(void); /* 0x7DD5CD [F7:95CD] */
extern void sig_f7_fn_F7_9679(void); /* 0x7DD679 [F7:9679] */
extern void sig_f7_fn_F7_973B(void); /* 0x7DD73B [F7:973B] */
extern void sig_f7_fn_F7_97E5(void); /* 0x7DD7E5 [F7:97E5] */
extern void sig_f7_fn_F7_8F8A(void); /* 0x7DCF8A [F7:8F8A] */
extern void sig_f7_fn_F7_904E(void); /* 0x7DD04E [F7:904E] */
extern void sig_f7_fn_F7_BAEA(void); /* 0x7DFAEA [F7:BAEA] */
extern void sig_f7_fn_F7_BBC5(void); /* 0x7DFBC5 [F7:BBC5] */
extern void sig_f7_fn_F7_9899(void); /* 0x7DD899 [F7:9899] */
extern void sig_f7_fn_F7_9945(void); /* 0x7DD945 [F7:9945] */
extern void sig_f7_fn_F7_99F0(void); /* 0x7DD9F0 [F7:99F0] */
extern void sig_f7_fn_F7_9A9C(void); /* 0x7DDA9C [F7:9A9C] */
extern void sig_f7_fn_F7_9B48(void); /* 0x7DDB48 [F7:9B48] */
extern void sig_f7_fn_F7_9BF4(void); /* 0x7DDBF4 [F7:9BF4] */
extern void sig_f7_fn_F7_9C9D(void); /* 0x7DDC9D [F7:9C9D] */
extern void sig_f7_fn_F7_9F4D(void); /* 0x7DDF4D [F7:9F4D] */
extern void sig_f7_fn_F7_9E51(void); /* 0x7DDE51 [F7:9E51] */
extern void sig_f7_fn_F7_A017(void); /* 0x7DE017 [F7:A017] */
extern void sig_f7_fn_F7_A127(void); /* 0x7DE127 [F7:A127] */
extern void sig_f7_fn_F7_A1F4(void); /* 0x7DE1F4 [F7:A1F4] */
extern void sig_f7_fn_F7_A36B(void); /* 0x7DE36B [F7:A36B] */
extern void sig_f7_fn_F7_A431(void); /* 0x7DE431 [F7:A431] */
extern void sig_f7_fn_F7_A4F7(void); /* 0x7DE4F7 [F7:A4F7] */
extern void sig_f7_fn_F7_A5C3(void); /* 0x7DE5C3 [F7:A5C3] */
extern void sig_f7_fn_F7_A77D(void); /* 0x7DE77D [F7:A77D] */
extern void sig_f7_fn_F7_A670(void); /* 0x7DE670 [F7:A670] */
extern void sig_f7_fn_F7_A87E(void); /* 0x7DE87E [F7:A87E] */
extern void sig_f7_fn_F7_A96D(void); /* 0x7DE96D [F7:A96D] */
extern void sig_f7_fn_F7_AA57(void); /* 0x7DEA57 [F7:AA57] */
extern void sig_f7_fn_F7_AB0B(void); /* 0x7DEB0B [F7:AB0B] */
extern void sig_f7_fn_F7_ABC1(void); /* 0x7DEBC1 [F7:ABC1] */
extern void sig_f7_fn_F7_B1EA(void); /* 0x7DF1EA [F7:B1EA] */
extern void sig_f7_fn_F7_B69F(void); /* 0x7DF69F [F7:B69F] */
extern void sig_f7_fn_F7_B98C(void); /* 0x7DF98C [F7:B98C] */
extern void sig_f7_fn_F7_BA3B(void); /* 0x7DFA3B [F7:BA3B] */
extern void sig_f6_fn_F6_8E6D(void); /* 0x7D8E6D [F6:8E6D] */
extern void sig_f6_fn_F6_A64A(void); /* 0x7DA64A [F6:A64A] */

/* --- 60 Periodic 200 ms (phase 5) Monitor Ticks (called by com_tick_F6_B5F6) --- */
extern void sig_f7_fn_F7_8345(void); /* 0x7DC345 [F7:8345] */
extern void sig_f7_fn_F7_8619(void); /* 0x7DC619 [F7:8619] */
extern void sig_f7_fn_F7_86CB(void); /* 0x7DC6CB [F7:86CB] */
extern void sig_f7_fn_F7_A2B2(void); /* 0x7DE2B2 [F7:A2B2] */
extern void sig_f7_fn_F7_AC8C(void); /* 0x7DEC8C [F7:AC8C] */
extern void sig_f7_fn_F7_ADF4(void); /* 0x7DEDF4 [F7:ADF4] */
extern void sig_f7_fn_F7_AEDC(void); /* 0x7DEEDC [F7:AEDC] */
extern void sig_f7_fn_F7_B132(void); /* 0x7DF132 [F7:B132] */
extern void sig_f7_fn_F7_B2BE(void); /* 0x7DF2BE [F7:B2BE] */
extern void sig_f7_fn_F7_B481(void); /* 0x7DF481 [F7:B481] */
extern void sig_f7_fn_F7_911B(void); /* 0x7DD11B [F7:911B] */
extern void sig_f7_fn_F7_BCA0(void); /* 0x7DFCA0 [F7:BCA0] */
extern void sig_f7_fn_F7_BD64(void); /* 0x7DFD64 [F7:BD64] */
extern void sig_f7_fn_F7_BE9F(void); /* 0x7DFE9F [F7:BE9F] */
extern void sig_f7_fn_F7_BF6C(void); /* 0x7DFF6C [F7:BF6C] */
extern void sig_f6_fn_F6_8063(void); /* 0x7D8063 [F6:8063] */
extern void sig_f6_fn_F6_81B7(void); /* 0x7D81B7 [F6:81B7] */
extern void sig_f6_fn_F6_8283(void); /* 0x7D8283 [F6:8283] */
extern void sig_f6_fn_F6_834F(void); /* 0x7D834F [F6:834F] */
extern void sig_f6_fn_F6_841B(void); /* 0x7D841B [F6:841B] */
extern void sig_f6_fn_F6_84E6(void); /* 0x7D84E6 [F6:84E6] */
extern void sig_f6_fn_F6_858E(void); /* 0x7D858E [F6:858E] */
extern void sig_f6_fn_F6_865F(void); /* 0x7D865F [F6:865F] */
extern void sig_f6_fn_F6_8730(void); /* 0x7D8730 [F6:8730] */
extern void sig_f6_fn_F6_8801(void); /* 0x7D8801 [F6:8801] */
extern void sig_f6_fn_F6_88D2(void); /* 0x7D88D2 [F6:88D2] */
extern void sig_f6_fn_F6_89AA(void); /* 0x7D89AA [F6:89AA] */
extern void sig_f6_fn_F6_8A53(void); /* 0x7D8A53 [F6:8A53] */
extern void sig_f6_fn_F6_8B24(void); /* 0x7D8B24 [F6:8B24] */
extern void sig_f6_fn_F6_8BF3(void); /* 0x7D8BF3 [F6:8BF3] */
extern void sig_f6_fn_F6_8CC4(void); /* 0x7D8CC4 [F6:8CC4] */
extern void sig_f6_fn_F6_8D95(void); /* 0x7D8D95 [F6:8D95] */
extern void sig_f6_fn_F6_8F20(void); /* 0x7D8F20 [F6:8F20] */
extern void sig_f6_fn_F6_8FFF(void); /* 0x7D8FFF [F6:8FFF] */
extern void sig_f6_fn_F6_90DE(void); /* 0x7D90DE [F6:90DE] */
extern void sig_f6_fn_F6_91BD(void); /* 0x7D91BD [F6:91BD] */
extern void sig_f6_fn_F6_929C(void); /* 0x7D929C [F6:929C] */
extern void sig_f6_fn_F6_A2F4(void); /* 0x7DA2F4 [F6:A2F4] */
extern void sig_f6_fn_F6_A58F(void); /* 0x7DA58F [F6:A58F] */
extern void sig_f6_fn_F6_A700(void); /* 0x7DA700 [F6:A700] */
extern void sig_f6_fn_F6_A7D0(void); /* 0x7DA7D0 [F6:A7D0] */
extern void sig_f6_fn_F6_A8FF(void); /* 0x7DA8FF [F6:A8FF] */
extern void sig_f6_fn_F6_ABCD(void); /* 0x7DABCD [F6:ABCD] */
extern void sig_f6_fn_F6_AC79(void); /* 0x7DAC79 [F6:AC79] */
extern void sig_f6_fn_F6_AD43(void); /* 0x7DAD43 [F6:AD43] */
extern void sig_f6_fn_F6_ADEF(void); /* 0x7DADEF [F6:ADEF] */
extern void sig_f6_fn_F6_B169(void); /* 0x7DB169 [F6:B169] */
extern void sig_f6_fn_F6_B21A(void); /* 0x7DB21A [F6:B21A] */
extern void sig_f6_fn_F6_AB25(void); /* 0x7DAB25 [F6:AB25] */
extern void sig_f6_fn_F6_AEB9(void); /* 0x7DAEB9 [F6:AEB9] */
extern void sig_f6_fn_F6_A073(void); /* 0x7DA073 [F6:A073] */
extern void sig_f8_fn_F8_BAE0(void); /* 0x7E3AE0 [F8:BAE0] */
extern void sig_f8_fn_F8_BB92(void); /* 0x7E3B92 [F8:BB92] */
extern void sig_f8_fn_F8_BCDE(void); /* 0x7E3CDE [F8:BCDE] */
extern void sig_f7_fn_F7_B834(void); /* 0x7DF834 [F7:B834] */
extern void sig_f7_fn_F7_B8E0(void); /* 0x7DF8E0 [F7:B8E0] */
extern void sig_f6_fn_F6_A9D3(void); /* 0x7DA9D3 [F6:A9D3] */
extern void sig_f6_fn_F6_AA7B(void); /* 0x7DAA7B [F6:AA7B] */
extern void sig_f6_fn_F6_AF61(void); /* 0x7DAF61 [F6:AF61] */
extern void sig_f6_fn_F6_B00D(void); /* 0x7DB00D [F6:B00D] */

/* --- 31 Slow 2000 ms (phase 98) Monitor Ticks (called by com_tick_F6_B6FE) --- */
extern void sig_f8_fn_F8_BD88(void); /* 0x7E3D88 [F8:BD88] */
extern void sig_f8_fn_F8_BE42(void); /* 0x7E3E42 [F8:BE42] */
extern void sig_f7_fn_F7_AD38(void); /* 0x7DED38 [F7:AD38] */
extern void sig_f7_fn_F7_B53B(void); /* 0x7DF53B [F7:B53B] */
extern void sig_f7_fn_F7_B5F3(void); /* 0x7DF5F3 [F7:B5F3] */
extern void sig_f7_fn_F7_AFBF(void); /* 0x7DEFBF [F7:AFBF] */
extern void sig_f7_fn_F7_B07D(void); /* 0x7DF07D [F7:B07D] */
extern void sig_f7_fn_F7_B3D9(void); /* 0x7DF3D9 [F7:B3D9] */
extern void sig_f7_fn_F7_B76C(void); /* 0x7DF76C [F7:B76C] */
extern void sig_f6_fn_F6_810C(void); /* 0x7D810C [F6:810C] */
extern void sig_f6_fn_F6_9382(void); /* 0x7D9382 [F6:9382] */
extern void sig_f6_fn_F6_9459(void); /* 0x7D9459 [F6:9459] */
extern void sig_f6_fn_F6_9537(void); /* 0x7D9537 [F6:9537] */
extern void sig_f6_fn_F6_9626(void); /* 0x7D9626 [F6:9626] */
extern void sig_f6_fn_F6_96FD(void); /* 0x7D96FD [F6:96FD] */
extern void sig_f6_fn_F6_97DB(void); /* 0x7D97DB [F6:97DB] */
extern void sig_f6_fn_F6_98B2(void); /* 0x7D98B2 [F6:98B2] */
extern void sig_f6_fn_F6_9989(void); /* 0x7D9989 [F6:9989] */
extern void sig_f6_fn_F6_9A61(void); /* 0x7D9A61 [F6:9A61] */
extern void sig_f6_fn_F6_9B47(void); /* 0x7D9B47 [F6:9B47] */
extern void sig_f6_fn_F6_9C1D(void); /* 0x7D9C1D [F6:9C1D] */
extern void sig_f6_fn_F6_9D07(void); /* 0x7D9D07 [F6:9D07] */
extern void sig_f6_fn_F6_9DE2(void); /* 0x7D9DE2 [F6:9DE2] */
extern void sig_f6_fn_F6_9EBD(void); /* 0x7D9EBD [F6:9EBD] */
extern void sig_f6_fn_F6_9F98(void); /* 0x7D9F98 [F6:9F98] */
extern void sig_f6_fn_F6_A1B1(void); /* 0x7DA1B1 [F6:A1B1] */
extern void sig_f6_fn_F6_A3BE(void); /* 0x7DA3BE [F6:A3BE] */
extern void sig_f6_fn_F6_A4B2(void); /* 0x7DA4B2 [F6:A4B2] */
extern void sig_f6_fn_F6_B0B8(void); /* 0x7DB0B8 [F6:B0B8] */
extern void sig_f6_fn_F6_B2C7(void); /* 0x7DB2C7 [F6:B2C7] */
extern void sig_f6_fn_F6_B373(void); /* 0x7DB373 [F6:B373] */

/* ========================================================================== */
/* 3. Shared Signal / DTC Monitor Helpers (PPAGE 0xF6)                        */
/* ========================================================================== */

/**
 * @brief Sets the 4 initialization bitflags (0x01, 0x02, 0x04, 0x08) in a
 *        23-bit GPAGE-addressed signal/DTC control byte.
 *
 * Original symbol: com_sig_bitflag_set @ 0x7DB40E [F6:B40E] (CONFIRMED)
 * Calling convention: B = gpage, IX = addr16 -> CALL 0xB40E, 0xF6 -> RTC
 * Callers: 312 sites across F6/F7/F8 signal/DTC channel init and tick paths.
 *
 * CONFIRMED: Sequential `GLDAA/ORAA/GSTAA` (`|= 1`, `|= 2`, `|= 4`, `|= 8`) on `gpage:addr16`.
 * INFERRED : Emitted by CodeWarrior HCS12X from four 1-bit `far` bitfield writes.
 * UNKNOWN  : Individual semantic meaning of bits 0..3 inside the control byte.
 *
 * @param gpage  23-bit GPAGE bank (typically 0x0F for RAM 0x0FBA4C..0x0FBCF9).
 * @param addr16 16-bit offset within GPAGE.
 */
void com_sig_bitflag_set(uint8_t gpage, uint16_t addr16)
{
    uint8_t val = cpu_gread8(gpage, addr16);

    val |= 0x01u;
    cpu_gstore8(gpage, addr16, val);
    val |= 0x02u;
    cpu_gstore8(gpage, addr16, val);
    val |= 0x04u;
    cpu_gstore8(gpage, addr16, val);
    val |= 0x08u;
    cpu_gstore8(gpage, addr16, val);
}

/**
 * @brief Returns the active signal-refresh / force-retransmit flag (0x3CFA)
 *        latched by the current periodic slot's `rmw_ram3CFA_F6_B480..B4B3`.
 *
 * Original symbol: com_sig_state_helper @ 0x7DB428 [F6:B428] (CONFIRMED)
 * Calling convention: CALL 0xB428, 0xF6 -> RTC (returns uint8_t in B)
 * Callers: 156 signal/DTC monitor ticks across F6/F7/F8.
 *
 * CONFIRMED: Reads `0x3CFA` (`LDAB 0x3cfa; RTC`).
 * INFERRED : Acts as per-slot bitflag-refresh trigger latched from `0x3CFB..0x3CFE`.
 *
 * @return Non-zero when the active slot must force a bitflag refresh via
 *         `com_sig_bitflag_set`.
 */
uint8_t com_sig_state_helper(void)
{
    return g_com_sig_refresh_ctx->refresh_active;
}

/* ========================================================================== */
/* 4. Signal / DTC Monitor Engine Initialization (PPAGE 0xF6)                 */
/* ========================================================================== */

/**
 * @brief Initializes all 156 signal/DTC monitor channels (in F8 -> F7 -> F6
 *        page order), clears the 6-channel 1 s debounce array (0x3A43..0x3A48),
 *        clears refresh flags (0x3CFA..0x3CFE), latches 0x174C into 0x3CFF, and
 *        performs initial status polling on DTC/config indices 0x007D & 0x007F.
 *
 * Original symbol: com_init_F6_B77F @ 0x7DB77F [F6:B77F] (CONFIRMED)
 * Calling convention: CALL 0xB77F, 0xF6 -> RTC
 * Caller: sched_com_init @ 0x7F53D2 [FD:93D2].
 *
 * CONFIRMED: Exact call sequence (160 calls / 159 unique callees: `F8:B890`,
 *            10 F8 + 83 F7 + 63 F6 channel inits, `F6:B46A`, 2x `FD:BFB6`).
 * INFERRED : `0x14EB:1:0` and `0x3847`/`0x3846` mirror change status of DTC
 *            indices `0x007D` and `0x007F`.
 * UNKNOWN  : Exact vehicle/DTC signal identities for indices `0x007D`/`0x007F`.
 */
void com_init_F6_B77F(void)
{
    uint8_t status_7d;
    uint8_t status_7f;

    /* Clear 6-channel 1 s debounce counters (0x3A43..0x3A48) */
    set_ram3A43_F8_B890();

    /* Initialize all 156 monitor channels (10 in F8, 83 in F7, 63 in F6) */
    sig_f8_fn_F8_B971();
    sig_f8_fn_F8_BA1D();
    sig_f8_fn_F8_BACF();
    sig_f8_fn_F8_BB81();
    sig_f8_fn_F8_BC28();
    sig_f8_fn_F8_BCCD();
    sig_f8_fn_F8_BD77();
    sig_f8_fn_F8_BE31();
    sig_f8_fn_F8_BEE6();
    sig_f8_fn_F8_BF99();
    sig_f7_fn_F7_804F();
    sig_f7_fn_F7_8101();
    sig_f7_fn_F7_81B1();
    sig_f7_fn_F7_8267();
    sig_f7_fn_F7_8334();
    sig_f7_fn_F7_83EA();
    sig_f7_fn_F7_84A0();
    sig_f7_fn_F7_8555();
    sig_f7_fn_F7_8608();
    sig_f7_fn_F7_86BA();
    sig_f7_fn_F7_8768();
    sig_f7_fn_F7_8850();
    sig_f7_fn_F7_8938();
    sig_f7_fn_F7_8A35();
    sig_f7_fn_F7_8B32();
    sig_f7_fn_F7_8BE6();
    sig_f7_fn_F7_8C9A();
    sig_f7_fn_F7_8D4D();
    sig_f7_fn_F7_8DFF();
    sig_f7_fn_F7_8EB0();
    sig_f7_fn_F7_91D7();
    sig_f7_fn_F7_9299();
    sig_f7_fn_F7_9356();
    sig_f7_fn_F7_9428();
    sig_f7_fn_F7_94EA();
    sig_f7_fn_F7_95BC();
    sig_f7_fn_F7_9668();
    sig_f7_fn_F7_972A();
    sig_f7_fn_F7_97D4();
    sig_f7_fn_F7_B823();
    sig_f7_fn_F7_B8CF();
    sig_f7_fn_F7_B97B();
    sig_f7_fn_F7_BA2A();
    sig_f7_fn_F7_8F79();
    sig_f7_fn_F7_903D();
    sig_f7_fn_F7_910A();
    sig_f7_fn_F7_BAD9();
    sig_f7_fn_F7_BBB4();
    sig_f7_fn_F7_9888();
    sig_f7_fn_F7_9934();
    sig_f7_fn_F7_99DF();
    sig_f7_fn_F7_9A8B();
    sig_f7_fn_F7_9B37();
    sig_f7_fn_F7_9BE3();
    sig_f7_fn_F7_9C8C();
    sig_f7_fn_F7_9D36();
    sig_f7_fn_F7_9F3C();
    sig_f7_fn_F7_9E40();
    sig_f7_fn_F7_A002();
    sig_f7_fn_F7_A116();
    sig_f7_fn_F7_A1E3();
    sig_f7_fn_F7_A2A1();
    sig_f7_fn_F7_A35A();
    sig_f7_fn_F7_A420();
    sig_f7_fn_F7_A4E6();
    sig_f7_fn_F7_A5B2();
    sig_f7_fn_F7_A65B();
    sig_f7_fn_F7_A76C();
    sig_f7_fn_F7_AA46();
    sig_f7_fn_F7_AAFA();
    sig_f7_fn_F7_A868();
    sig_f7_fn_F7_A957();
    sig_f7_fn_F7_ABB0();
    sig_f7_fn_F7_AC7B();
    sig_f7_fn_F7_AD27();
    sig_f7_fn_F7_ADDE();
    sig_f7_fn_F7_AEC6();
    sig_f7_fn_F7_AFAE();
    sig_f7_fn_F7_B06C();
    sig_f7_fn_F7_B121();
    sig_f7_fn_F7_B1D9();
    sig_f7_fn_F7_B2A5();
    sig_f7_fn_F7_B3C8();
    sig_f7_fn_F7_B470();
    sig_f7_fn_F7_B52A();
    sig_f7_fn_F7_B5E2();
    sig_f7_fn_F7_B68E();
    sig_f7_fn_F7_B75B();
    sig_f7_fn_F7_BC8F();
    sig_f7_fn_F7_BD4C();
    sig_f7_fn_F7_BE8E();
    sig_f7_fn_F7_BF5B();
    sig_f7_fn_F7_BFEC();
    sig_f6_fn_F6_80FB();
    sig_f6_fn_F6_81A6();
    sig_f6_fn_F6_8272();
    sig_f6_fn_F6_833E();
    sig_f6_fn_F6_840A();
    sig_f6_fn_F6_84D5();
    sig_f6_fn_F6_857D();
    sig_f6_fn_F6_864E();
    sig_f6_fn_F6_871F();
    sig_f6_fn_F6_87F0();
    sig_f6_fn_F6_88C1();
    sig_f6_fn_F6_8999();
    sig_f6_fn_F6_8A42();
    sig_f6_fn_F6_8B13();
    sig_f6_fn_F6_8BE2();
    sig_f6_fn_F6_8CB3();
    sig_f6_fn_F6_8D84();
    sig_f6_fn_F6_8E5C();
    sig_f6_fn_F6_8F0F();
    sig_f6_fn_F6_8FEE();
    sig_f6_fn_F6_90CD();
    sig_f6_fn_F6_91AC();
    sig_f6_fn_F6_928B();
    sig_f6_fn_F6_9371();
    sig_f6_fn_F6_9448();
    sig_f6_fn_F6_9526();
    sig_f6_fn_F6_9615();
    sig_f6_fn_F6_96EC();
    sig_f6_fn_F6_97CA();
    sig_f6_fn_F6_98A1();
    sig_f6_fn_F6_9978();
    sig_f6_fn_F6_9A50();
    sig_f6_fn_F6_9B36();
    sig_f6_fn_F6_9C0C();
    sig_f6_fn_F6_9CF6();
    sig_f6_fn_F6_9DD1();
    sig_f6_fn_F6_9EAC();
    sig_f6_fn_F6_9F87();
    sig_f6_fn_F6_A05E();
    sig_f6_fn_F6_A19D();
    sig_f6_fn_F6_A2E3();
    sig_f6_fn_F6_A3AD();
    sig_f6_fn_F6_A4A1();
    sig_f6_fn_F6_A57E();
    sig_f6_fn_F6_A639();
    sig_f6_fn_F6_A6EF();
    sig_f6_fn_F6_A7B7();
    sig_f6_fn_F6_A8EE();
    sig_f6_fn_F6_A9C2();
    sig_f6_fn_F6_AA6A();
    sig_f6_fn_F6_AB14();
    sig_f6_fn_F6_ABBC();
    sig_f6_fn_F6_AC68();
    sig_f6_fn_F6_AD32();
    sig_f6_fn_F6_ADDE();
    sig_f6_fn_F6_AEA8();
    sig_f6_fn_F6_AF50();
    sig_f6_fn_F6_AFFC();
    sig_f6_fn_F6_B0A7();
    sig_f6_fn_F6_B158();
    sig_f6_fn_F6_B209();
    sig_f6_fn_F6_B2B6();
    sig_f6_fn_F6_B362();

    /* Clear refresh latches 0x3CFA..0x3CFE and shadow 0x174C -> 0x3CFF */
    sig_f6_fn_F6_B46A();

    /* Poll DTC/message indices 0x007D and 0x007F (bit 3) and mirror to 0x14EB */
    status_7d = ((mw_fd_fn_FD_BFB6(DTC_POLL_IDX_7D) & DTC_POLL_STATUS_BIT3) != 0u) ? 1u : 0u;
    g_com_sig_refresh_ctx->dtc_7d_status = status_7d;

    status_7f = ((mw_fd_fn_FD_BFB6(DTC_POLL_IDX_7F) & DTC_POLL_STATUS_BIT3) != 0u) ? 1u : 0u;
    g_com_sig_refresh_ctx->dtc_7f_status = status_7f;

    if ((g_com_sig_refresh_ctx->dtc_7d_status & 0x01u) != 0u) {
        g_com_sig_14EB |= 0x02u;
    } else {
        g_com_sig_14EB &= ~0x02u;
    }
    g_com_sig_3847 = 0xFFu;

    if ((g_com_sig_refresh_ctx->dtc_7f_status & 0x01u) != 0u) {
        g_com_sig_14EB |= 0x01u;
    } else {
        g_com_sig_14EB &= ~0x01u;
    }
    g_com_sig_3846 = 0xFFu;
}

/* ========================================================================== */
/* 5. Main 20 ms Comms Tick Sub-Handlers (PPAGE 0xF6 / 0xF8)                  */
/* ========================================================================== */

/**
 * @brief Fast 20 ms signal/DTC monitor tick invoked by `sched_com_tick`
 *        (FD:9417, scheduled in Task 1 slot[1] every 20 ms).
 *
 * Original symbol: com_tick_F6_B4C4 @ 0x7DB4C4 [F6:B4C4] (CONFIRMED)
 * Calling convention: CALL 0xB4C4, 0xF6 -> RTC
 *
 * CONFIRMED: Latches `0x3CFB -> 0x3CFA` via `F6:B480` and invokes `F7:9D47`
 *            (descriptor `0x7D30ED`, DTC index 44).
 * UNKNOWN  : Exact vehicle/DTC meaning of DTC index 44 (`F7:9D47`).
 */
void com_tick_F6_B4C4(void)
{
    rmw_ram3CFA_F6_B480();
    sig_f7_fn_F7_9D47();
}

/**
 * @brief Main 20 ms signal state-machine tick invoked by `sched_com_tick`
 *        (FD:9417). Mirrors 0x1169:0 to 0x1519:7, drives `sig_f8_sm_F8_9F74`
 *        when 0x39CD or 0x39CF is active, and resets 0x39CD / sets 0x39CC = 1
 *        when COM becomes inactive (0x14BF:4 == 0).
 *
 * Original symbol: com_tick_F8_956C @ 0x7E156C [F8:956C] (CONFIRMED)
 * Calling convention: CALL 0x956C, 0xF8 -> RTC
 *
 * CONFIRMED: Control flow & BRSET polarity verified from page_F8.asm (Ghidra
 *            inverted `~0x1169 & 1` and `~0x14BF & 0x10`).
 * INFERRED : `0x39CC`/`0x39CD`/`0x39CF` manage COM-active session state for `F8:9F74`.
 * UNKNOWN  : Exact physical/bus signals mapped to `0x1169:0` and `0x1519:7`.
 */
void com_tick_F8_956C(void)
{
    if ((g_com_sig_1169 & 0x01u) != 0u) {
        g_com_sig_1519 |= 0x80u;
    } else {
        g_com_sig_1519 &= ~0x80u;
    }

    if ((get_ram39CD_F8_95B2() != 0u) || (get_ram39CF_F8_95B6() != 0u)) {
        sig_f8_sm_F8_9F74();

        if (get_ram39CF_F8_95B6() == 0u) {
            set_ram39CD_F8_95AE(0u);
        }

        if ((g_app_com_flags_14BF & COM_FLAG_14BF_ACTIVE) == 0u) {
            set_ram39CD_F8_95AE(0u);
            g_com_sig_39CC = 1u;
        }
    }
}

/* ========================================================================== */
/* 6. Periodic Comms Slot 0..2 Stubs (40 / 80 / 100 ms, PPAGE 0xF6)           */
/* ========================================================================== */

/**
 * @brief Empty periodic slot stub for `sched_com_slot_0` (FD:9499, slot[2],
 *        40 ms cadence).
 *
 * Original symbol: com_tick_F6_B4CD @ 0x7DB4CD [F6:B4CD] (CONFIRMED)
 * Calling convention: CALL 0xB4CD, 0xF6 -> RTC
 */
void com_tick_F6_B4CD(void)
{
}

/**
 * @brief Empty periodic slot stub for `sched_com_slot_1` (FD:949E, slot[3],
 *        80 ms cadence).
 *
 * Original symbol: com_tick_F6_B4CE @ 0x7DB4CE [F6:B4CE] (CONFIRMED)
 * Calling convention: CALL 0xB4CE, 0xF6 -> RTC
 */
void com_tick_F6_B4CE(void)
{
}

/**
 * @brief Empty periodic slot stub for `sched_com_slot_2` (FD:94A3, slot[4],
 *        100 ms cadence).
 *
 * Original symbol: com_tick_F6_B4CF @ 0x7DB4CF [F6:B4CF] (CONFIRMED)
 * Calling convention: CALL 0xB4CF, 0xF6 -> RTC
 */
void com_tick_F6_B4CF(void)
{
}

/* ========================================================================== */
/* 7. Periodic Comms Slot 3 Dispatchers (200 ms, phase 3, slot[9])            */
/* ========================================================================== */

/**
 * @brief Executes the 64 phase-3 (200 ms) signal/DTC monitors after checking
 *        the global refresh trigger (`sig_f6_fn_F6_B42C`) and latching `0x3CFC`
 *        into `0x3CFA` (`rmw_ram3CFA_F6_B491`). Post-tick, atomically tests &
 *        clears `0x3857:1` and, if `0x14ED:5` is set, clears `0x15C6:2:1` and
 *        notifies `lib_sig_f5_fn_F5_A916(0)`.
 *
 * Original symbol: com_tick_F6_B4D0 @ 0x7DB4D0 [F6:B4D0] (CONFIRMED)
 * Calling convention: CALL 0xB4D0, 0xF6 -> RTC
 * Caller: sched_com_slot_3 @ 0x7F54A8 [FD:94A8] (slot[9], 200 ms, phase 3).
 *
 * CONFIRMED: Exact call list (68 calls: `F6:B42C`, `F6:B491`, 64 monitors, `D6:9C17`, `F5:A916`).
 * UNKNOWN  : Exact vehicle/DTC meaning of `0x3857:1`, `0x14ED:5`, and `0x15C6:2:1`.
 */
void com_tick_F6_B4D0(void)
{
    sig_f6_fn_F6_B42C();
    rmw_ram3CFA_F6_B491();

    sig_f8_fn_F8_B982();
    sig_f8_fn_F8_BA2E();
    sig_f8_fn_F8_BC39();
    sig_f8_fn_F8_BEF7();
    sig_f8_fn_F8_BFAA();
    sig_f7_fn_F7_8060();
    sig_f7_fn_F7_8112();
    sig_f7_fn_F7_81C2();
    sig_f7_fn_F7_8278();
    sig_f7_fn_F7_83FB();
    sig_f7_fn_F7_84B1();
    sig_f7_fn_F7_8566();
    sig_f7_fn_F7_877E();
    sig_f7_fn_F7_8866();
    sig_f7_fn_F7_894E();
    sig_f7_fn_F7_8A4B();
    sig_f7_fn_F7_8B43();
    sig_f7_fn_F7_8BF7();
    sig_f7_fn_F7_8CAB();
    sig_f7_fn_F7_8D5E();
    sig_f7_fn_F7_8E10();
    sig_f7_fn_F7_8EC1();
    sig_f7_fn_F7_91E8();
    sig_f7_fn_F7_92AA();
    sig_f7_fn_F7_9367();
    sig_f7_fn_F7_9439();
    sig_f7_fn_F7_94FB();
    sig_f7_fn_F7_95CD();
    sig_f7_fn_F7_9679();
    sig_f7_fn_F7_973B();
    sig_f7_fn_F7_97E5();
    sig_f7_fn_F7_8F8A();
    sig_f7_fn_F7_904E();
    sig_f7_fn_F7_BAEA();
    sig_f7_fn_F7_BBC5();
    sig_f7_fn_F7_9899();
    sig_f7_fn_F7_9945();
    sig_f7_fn_F7_99F0();
    sig_f7_fn_F7_9A9C();
    sig_f7_fn_F7_9B48();
    sig_f7_fn_F7_9BF4();
    sig_f7_fn_F7_9C9D();
    sig_f7_fn_F7_9F4D();
    sig_f7_fn_F7_9E51();
    sig_f7_fn_F7_A017();
    sig_f7_fn_F7_A127();
    sig_f7_fn_F7_A1F4();
    sig_f7_fn_F7_A36B();
    sig_f7_fn_F7_A431();
    sig_f7_fn_F7_A4F7();
    sig_f7_fn_F7_A5C3();
    sig_f7_fn_F7_A77D();
    sig_f7_fn_F7_A670();
    sig_f7_fn_F7_A87E();
    sig_f7_fn_F7_A96D();
    sig_f7_fn_F7_AA57();
    sig_f7_fn_F7_AB0B();
    sig_f7_fn_F7_ABC1();
    sig_f7_fn_F7_B1EA();
    sig_f7_fn_F7_B69F();
    sig_f7_fn_F7_B98C();
    sig_f7_fn_F7_BA3B();
    sig_f6_fn_F6_8E6D();
    sig_f6_fn_F6_A64A();

    if ((sys_core_helper_9c17(1u, &g_com_sig_3857) != 0u) &&
        ((g_com_sig_14ED & 0x20u) != 0u)) {
        g_com_sig_15C6 &= ~0x06u;
        lib_sig_f5_fn_F5_A916(0u);
    }
}

/**
 * @brief Clears `0x1557:1` and sets `0x38C3 = 0xFF` when `0x1557:1` is armed
 *        and COM is inactive (`0x14BF:4 == 0`).
 *
 * Original symbol: com_tick_F8_AD66 @ 0x7E2D66 [F8:AD66] (CONFIRMED)
 * Calling convention: CALL 0xAD66, 0xF8 -> RTC
 * Caller: sched_com_slot_3 @ 0x7F54A8 [FD:94A8] (slot[9], 200 ms, phase 3).
 *
 * CONFIRMED: BRSET polarity verified from page_F8.asm (0x7E2D6B branches to
 *            RTC when `0x14BF & 0x10` is set, so action runs when COM is off).
 * UNKNOWN  : Exact signal/diagnostic purpose of `0x1557:1` and `0x38C3`.
 */
void com_tick_F8_AD66(void)
{
    if (((g_com_sig_1557 & 0x02u) != 0u) &&
        ((g_app_com_flags_14BF & COM_FLAG_14BF_ACTIVE) == 0u)) {
        g_com_sig_1557 &= ~0x02u;
        g_com_sig_38C3 = 0xFFu;
    }
}

/**
 * @brief Polls a 2000 ms software timer (`0x3A3E[0]`) when armed by `0x3A3D`;
 *        on expiry, disarms `0x3A3D` and resets the timer via `F8:B62E(0)`.
 *
 * Original symbol: com_tick_F8_B6F8 @ 0x7E36F8 [F8:B6F8] (CONFIRMED)
 * Calling convention: CALL 0xB6F8, 0xF8 -> RTC
 * Caller: sched_com_slot_3 @ 0x7F54A8 [FD:94A8] (slot[9], 200 ms, phase 3).
 *
 * CONFIRMED: Passes `(2000, 0)` to `F8:B663` and `0` to `F8:B62E` (`CLRB`).
 * INFERRED : 2000 ms oneshot timeout flag (`0x3A3D`).
 * UNKNOWN  : Downstream consumer checking `0x3A3D` clearing.
 */
void com_tick_F8_B6F8(void)
{
    if (g_com_sig_3A3D != 0u) {
        if (sig_f8_fn_F8_B663(COM_TIMER_2000MS, 0u) != 0u) {
            g_com_sig_3A3D = 0u;
            sig_f8_fn_F8_B62E(0u);
        }
    }
}

/* ========================================================================== */
/* 8. Periodic Comms Slot 4 Dispatchers (200 ms, phase 5, slot[10])           */
/* ========================================================================== */

/**
 * @brief Executes the 60 phase-5 (200 ms) signal/DTC monitors after latching
 *        `0x3CFD` into `0x3CFA` (`rmw_ram3CFA_F6_B4A2`): 51 unconditional
 *        monitors plus 9 startup-warmup-gated monitors (`0x3D01 <= 3`, i.e.,
 *        first 4 cycles / ~800 ms), followed by `sig_f6_fn_F6_BA42()` polling
 *        indices `0x007D` & `0x007F`.
 *
 * Original symbol: com_tick_F6_B5F6 @ 0x7DB5F6 [F6:B5F6] (CONFIRMED)
 * Calling convention: CALL 0xB5F6, 0xF6 -> RTC
 * Caller: sched_com_slot_4 @ 0x7F54B5 [FD:94B5] (slot[10], 200 ms, phase 5).
 *
 * CONFIRMED: Exact call list (62 calls: `F6:B4A2`, 51 unconditional + 9 gated
 *            monitors, `F6:BA42`) and warmup gate `0x3D01 <= 3`.
 * INFERRED : `0x3D01 <= 3` limits the 9 trailing monitors to the first 4 ticks (~800 ms).
 */
void com_tick_F6_B5F6(void)
{
    rmw_ram3CFA_F6_B4A2();

    /* 51 unconditional 200 ms (phase 5) signal/DTC monitors */
    sig_f7_fn_F7_8345();
    sig_f7_fn_F7_8619();
    sig_f7_fn_F7_86CB();
    sig_f7_fn_F7_A2B2();
    sig_f7_fn_F7_AC8C();
    sig_f7_fn_F7_ADF4();
    sig_f7_fn_F7_AEDC();
    sig_f7_fn_F7_B132();
    sig_f7_fn_F7_B2BE();
    sig_f7_fn_F7_B481();
    sig_f7_fn_F7_911B();
    sig_f7_fn_F7_BCA0();
    sig_f7_fn_F7_BD64();
    sig_f7_fn_F7_BE9F();
    sig_f7_fn_F7_BF6C();
    sig_f6_fn_F6_8063();
    sig_f6_fn_F6_81B7();
    sig_f6_fn_F6_8283();
    sig_f6_fn_F6_834F();
    sig_f6_fn_F6_841B();
    sig_f6_fn_F6_84E6();
    sig_f6_fn_F6_858E();
    sig_f6_fn_F6_865F();
    sig_f6_fn_F6_8730();
    sig_f6_fn_F6_8801();
    sig_f6_fn_F6_88D2();
    sig_f6_fn_F6_89AA();
    sig_f6_fn_F6_8A53();
    sig_f6_fn_F6_8B24();
    sig_f6_fn_F6_8BF3();
    sig_f6_fn_F6_8CC4();
    sig_f6_fn_F6_8D95();
    sig_f6_fn_F6_8F20();
    sig_f6_fn_F6_8FFF();
    sig_f6_fn_F6_90DE();
    sig_f6_fn_F6_91BD();
    sig_f6_fn_F6_929C();
    sig_f6_fn_F6_A2F4();
    sig_f6_fn_F6_A58F();
    sig_f6_fn_F6_A700();
    sig_f6_fn_F6_A7D0();
    sig_f6_fn_F6_A8FF();
    sig_f6_fn_F6_ABCD();
    sig_f6_fn_F6_AC79();
    sig_f6_fn_F6_AD43();
    sig_f6_fn_F6_ADEF();
    sig_f6_fn_F6_B169();
    sig_f6_fn_F6_B21A();
    sig_f6_fn_F6_AB25();
    sig_f6_fn_F6_AEB9();
    sig_f6_fn_F6_A073();

    /* 9 post-init warmup-gated monitors (executed for ticks 0..3 only) */
    if (g_com_sig_refresh_ctx->warmup_ticks <= COM_SIG_WARMUP_MAX_TICKS) {
        sig_f8_fn_F8_BAE0();
        sig_f8_fn_F8_BB92();
        sig_f8_fn_F8_BCDE();
        sig_f7_fn_F7_B834();
        sig_f7_fn_F7_B8E0();
        sig_f6_fn_F6_A9D3();
        sig_f6_fn_F6_AA7B();
        sig_f6_fn_F6_AF61();
        sig_f6_fn_F6_B00D();
        g_com_sig_refresh_ctx->warmup_ticks++;
    }

    sig_f6_fn_F6_BA42();
}

/**
 * @brief Deferred RX signal buffer clear triggered when `0x3A3B != 0` and
 *        either the comms manager state (`FC:AD35`) is not `0x40` or `0x3A3C != 0`.
 *
 * Original symbol: com_tick_F8_B09C @ 0x7E309C [F8:B09C] (CONFIRMED)
 * Calling convention: CALL 0xB09C, 0xF8 -> RTC
 * Caller: sched_com_slot_4 @ 0x7F54B5 [FD:94B5] (slot[10], 200 ms, phase 5).
 *
 * CONFIRMED: Exact call sequence and `CLRB` (`0`) arguments to `F8:B0C2`/`F8:B0CA`.
 * INFERRED : Deferred RX buffer clear (`F9:BD21`) when comms leaves `0x40` or `0x3A3C != 0`.
 * UNKNOWN  : Exact producers setting `0x3A3B` and `0x3A3C`.
 */
void com_tick_F8_B09C(void)
{
    if (get_ram3A3B_F8_B0CE() != 0u) {
        if ((com_tick_FC_AD35() != COM_STATE_ACTIVE_40) ||
            (get_ram3A3C_F8_B0C6() != 0u)) {
            com_tick_F9_BD21();
            set_ram3A3C_F8_B0C2(0u);
            set_ram3A3B_F8_B0CA(0u);
        }
    }
}

/* ========================================================================== */
/* 9. Periodic Comms Slot 5 & Slot 6 Dispatchers (1000 ms & 2000 ms)          */
/* ========================================================================== */

/**
 * @brief Runs the 1000 ms (1 s) 6-channel status debouncer (`F8:B89D`,
 *        counting `0x3A43..0x3A48` up to 20 when corresponding status bytes
 *        equal 3).
 *
 * Original symbol: com_tick_F6_B6F9 @ 0x7DB6F9 [F6:B6F9] (CONFIRMED)
 * Calling convention: CALL 0xB6F9, 0xF6 -> RTC
 * Caller: sched_com_slot_5 @ 0x7F54BE [FD:94BE] (slot[6], 1000 ms, phase 53).
 *
 * CONFIRMED: Single far call to `F8:B89D` (1 s cadence in `slot[6]`).
 * UNKNOWN  : Exact vehicle signals driving the 6 input status bytes (`0x13F5`, `0x13EB`, etc.).
 */
void com_tick_F6_B6F9(void)
{
    sig_f8_fn_F8_B89D();
}

/**
 * @brief Executes the 31 slow-cadence (2000 ms / 2 s) signal/DTC monitors
 *        after latching `0x3CFE` into `0x3CFA` (`rmw_ram3CFA_F6_B4B3`).
 *
 * Original symbol: com_tick_F6_B6FE @ 0x7DB6FE [F6:B6FE] (CONFIRMED)
 * Calling convention: CALL 0xB6FE, 0xF6 -> RTC
 * Caller: sched_com_slot_6 @ 0x7F54C3 [FD:94C3] (slot[7], 2000 ms, phase 98).
 *
 * CONFIRMED: Exact call list (32 calls: `F6:B4B3` + 31 monitors, 2 s cadence in `slot[7]`).
 * UNKNOWN  : Individual vehicle/DTC meanings for the 31 slow monitors.
 */
void com_tick_F6_B6FE(void)
{
    rmw_ram3CFA_F6_B4B3();

    sig_f8_fn_F8_BD88();
    sig_f8_fn_F8_BE42();
    sig_f7_fn_F7_AD38();
    sig_f7_fn_F7_B53B();
    sig_f7_fn_F7_B5F3();
    sig_f7_fn_F7_AFBF();
    sig_f7_fn_F7_B07D();
    sig_f7_fn_F7_B3D9();
    sig_f7_fn_F7_B76C();
    sig_f6_fn_F6_810C();
    sig_f6_fn_F6_9382();
    sig_f6_fn_F6_9459();
    sig_f6_fn_F6_9537();
    sig_f6_fn_F6_9626();
    sig_f6_fn_F6_96FD();
    sig_f6_fn_F6_97DB();
    sig_f6_fn_F6_98B2();
    sig_f6_fn_F6_9989();
    sig_f6_fn_F6_9A61();
    sig_f6_fn_F6_9B47();
    sig_f6_fn_F6_9C1D();
    sig_f6_fn_F6_9D07();
    sig_f6_fn_F6_9DE2();
    sig_f6_fn_F6_9EBD();
    sig_f6_fn_F6_9F98();
    sig_f6_fn_F6_A1B1();
    sig_f6_fn_F6_A3BE();
    sig_f6_fn_F6_A4B2();
    sig_f6_fn_F6_B0B8();
    sig_f6_fn_F6_B2C7();
    sig_f6_fn_F6_B373();
}
