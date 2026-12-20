/**
 * @file bcm_can_supervision.c
 * @brief Reverse-engineered CAN RX Supervision Groups A/B/C and Dual Redundant
 *        CAN Rolling-Counter/Checksum Monitor for Ford Focus MK3 (MY2012) BCMii
 *        (BV6N-14C094-AS.VBF, calibration BV6N-14C095-AS.VBF, SIGCFG BV6N-14C403-BA.vbf).
 *
 * Covers all 18 functions in disasm/decompiled_comms/group_c4_can_supervision.c,
 * cross-checked directly against disasm/pages/page_D7.asm, page_D8.asm,
 * page_DB.asm, page_E5.asm, page_E6.asm, page_EA.asm, fixed_FF_C000.asm, and
 * SIGCFG (GPAGE=0x7C) / FLASH_PF4 (GPAGE=0x7D):
 *
 *   - Section 1: CAN RX Supervision Group A (M66:can_rtc_speed, PPAGE 0xE5/0xE6, 4 fns)
 *       1.  can_mon_a_init       @ 0x79BFBD [E6:BFBD] (CONFIRMED)
 *       2.  can_mon_a_tick       @ 0x794B8B [E5:8B8B] (CONFIRMED)
 *       3.  can_mon_a_sm         @ 0x79463E [E5:863E] (CONFIRMED — switches @ E5:86B2, E5:881B decoded)
 *       4.  can_mon_a_poll_flags @ 0x794000 [E5:8000] (CONFIRMED)
 *
 *   - Section 2: CAN RX Supervision Group B (M69:can_rtc_speed, PPAGE 0xE6, 4 fns)
 *       5.  can_mon_b_init       @ 0x79B85F [E6:B85F] (CONFIRMED)
 *       6.  can_mon_b_tick       @ 0x79B722 [E6:B722] (CONFIRMED)
 *       7.  can_mon_b_sm         @ 0x79B16A [E6:B16A] (CONFIRMED — switch @ E6:B2AD decoded)
 *       8.  can_mon_b_poll_flags @ 0x79AA00 [E6:AA00] (CONFIRMED)
 *
 *   - Section 3: CAN RX Supervision Group C (M68:can_rtc_speed, PPAGE 0xE6, 4 fns)
 *       9.  can_mon_c_init       @ 0x79A64C [E6:A64C] (CONFIRMED)
 *      10.  can_mon_c_tick       @ 0x79A47C [E6:A47C] (CONFIRMED)
 *      11.  can_mon_c_sm         @ 0x799EF9 [E6:9EF9] (CONFIRMED — switches @ E6:A0B5, E6:A20B decoded)
 *      12.  can_mon_c_poll_flags @ 0x79954E [E6:954E] (CONFIRMED)
 *
 *   - Section 4: Dual Redundant CAN Counter/Checksum Monitor (M30:can_rtc_speed, PPAGE 0xD7/D8/DB, 6 fns)
 *      13.  can_redundant_mon_init          @ 0x763FDC [D8:BFDC] (CONFIRMED)
 *      14.  can_redundant_mon_tick          @ 0x76FFF7 [DB:BFF7] (CONFIRMED)
 *      15.  can_redundant_mon_run           @ 0x75C000 [D7:8000] (CONFIRMED — switches @ D7:8025, 80B6, 8145 decoded)
 *      16.  can_redundant_mon_eval_channels @ 0x763BD3 [D8:BBD3] (CONFIRMED)
 *      17.  can_redundant_mon_sample_inputs @ 0x763EF1 [D8:BEF1] (CONFIRMED)
 *      18.  can_redundant_mon_reset         @ 0x763F74 [D8:BF74] (CONFIRMED)
 *
 * Bus Supervision Mapping Finding (CONFIRMED from page_EA + SIGCFG + FLASH_PF4):
 *   Despite superficial expectations that can_mon_a / can_mon_b / can_mon_c map
 *   1-to-1 to HSCAN / MSCAN / ICAN, EVERY RX indication flag polled across all
 *   four supervision modules traces exclusively to MSCAN1 (0x0180, 500 kbps HS-CAN,
 *   Volcano network idx 0, net_flags 0x2000..0x2003, XGATE RX flags 0x2414..0x2419):
 *     - CAN0 (MSCAN0 @ 0x0140, 125 kbps, RX flags 0x248A..0x248E) and
 *       CAN2 (MSCAN2 @ 0x01C0, 125 kbps, RX flags 0x2500) have 0 unpack entries in
 *       SIGCFG targeting the 0x2574..0x25E5 signal buffers used by page_EA for these flags.
 *     - Instead, Groups A, B, and C supervise three distinct CCC-gated HS-CAN ECU
 *       supervision partitions on MSCAN1:
 *         * Group A (M66): CCC 0xED61, 10 RX flags (0x3717..0x37E5 -> CAN1 0x2576..0x25C5),
 *           DID 4090 (NVM 0x160A), DTC 0x007D U2107-53 (0x14EB:02 / 0x3847),
 *           drives 0x14CA and CAN1 TX 0x0C8 (0x1316:40 via 0x7C:1242).
 *         * Group B (M69): CCC 0xED18 ({3,4,6,7}), 7 RX flags (0x3714..0x37E6 -> CAN1 0x2577..0x25C2),
 *           DID 408B (NVM 0x1609), DTC 0x007F U2108-53 (0x14EB:01 / 0x3846),
 *           drives 0x14CB and CAN1 TX 0x310 (0x1316:20 via 0x7C:11BE).
 *         * Group C (M68): CCC 0xEDC1, 10 RX flags (0x3721..0x3762 -> CAN1 0x25CD..0x25D4),
 *           DID 40A7 (NVM 0x160B), DTC mirror 0x14EB:80 / 0x384B,
 *           drives 0x14CD/0x14CE and CAN1 TX 0x290 (0x131B:08 via 0x7C:124E).
 *         * Redundant Mon (M30): Polls 3 CAN1 RX flags (0x3730[7], 0x3732[2], 0x37E9[3] ->
 *           CAN1 0x25D7..0x261A) over dual speed/counter tuples 0x121A..0x121E and
 *           0x121F..0x1223, driving ESCL safety gate 0x14C2:04.
 *
 * Memory Map Note:
 *   With MMCCTL1 = 0x0F, local 0x4000..0x7FFF maps to internal RAM 0x0FC000..0x0FFFFF.
 *   Ghidra mislabeled state blocks 0x5B99..0x5D42 and 0x6C0E..0x6C3F as DAT_7f5xxx /
 *   DAT_7f6xxx; they are normal CPU-space RAM accessed directly below.
 *
 * Evidence Rubric:
 *   - CONFIRMED : Directly verified in disasm/pages/page_*.asm, fixed_FF_C000.asm, SIGCFG, or 0x7D.
 *   - INFERRED  : Semantic names/roles and bus-partition interpretations not tagged with ASCII strings.
 *   - UNKNOWN   : Uninspected external helper internals or PC-relative scratch pointers (0x35D9..0x3695).
 */

#include "bcm_fixed_upper.h"
#include "bcm_structs.h"

/* ========================================================================== */
/* Section 0: Shared External Helpers, Calibrations, and RAM Globals          */
/* ========================================================================== */

/** Period of Slot-3 (can_mon_a/b/c) and Slot-1 (can_redundant_mon) tasks in ms */
#define CAN_MON_SLOT3_STEP_MS  20u /* CONFIRMED: ADDD #0x14 in Groups A/B/C */
#define CAN_RMON_STEP_MS       10u /* CONFIRMED: LEAX 0xa, IX in M30        */

/** Core atomic RX/DTC flag reader & clearer @ 0x759C17 [D6:9C17] (CONFIRMED) */
extern uint8_t sys_core_helper_9c17(uint8_t bit_idx, volatile uint8_t *flag_byte);

/** Float rounding/clamping helper called before cw_ftol @ 0x7F4138 [FD:8138] (UNKNOWN body) */
extern float lib_mw_fd_fn_FD_8138(float x);

/* External helper functions outside group_c4 (PPAGE 0xE5/0xE6) */
extern void can_mon_a_fn_E5_8582(void); /* 0x794582 [E5:8582] (UNKNOWN body) */
extern void can_mon_a_fn_E6_B88C(void); /* 0x79B88C [E6:B88C] (UNKNOWN body) */
extern void can_mon_a_fn_E6_B9C9(void); /* 0x79B9C9 [E6:B9C9] (CONFIRMED checks CCC 0xED61) */
extern void can_mon_a_fn_E6_BA55(void); /* 0x79BA55 [E6:BA55] (UNKNOWN body) */
extern void can_mon_a_fn_E6_BED8(void); /* 0x79BED8 [E6:BED8] (UNKNOWN body) */
extern void can_mon_a_sm_E5_8415(void); /* 0x794415 [E5:8415] (CONFIRMED sub-SM w/ switch) */

extern void can_mon_b_fn_E6_B0BC(void); /* 0x79B0BC [E6:B0BC] (UNKNOWN body) */
extern void can_mon_b_fn_E6_A679(void); /* 0x79A679 [E6:A679] (UNKNOWN body) */
extern void can_mon_b_sm_E6_A79B(void); /* 0x79A79B [E6:A79B] (UNKNOWN body) */
extern void can_mon_b_fn_E6_A8E4(void); /* 0x79A8E4 [E6:A8E4] (UNKNOWN body) */
extern void can_mon_b_fn_E6_AD88(void); /* 0x79AD88 [E6:AD88] (UNKNOWN body) */

extern void can_mon_c_fn_E6_9E2A(void); /* 0x799E2A [E6:9E2A] (UNKNOWN body) */
extern void can_mon_c_fn_E6_9154(void); /* 0x799154 [E6:9154] (UNKNOWN body) */
extern void can_mon_c_fn_E6_9295(void); /* 0x799295 [E6:9295] (CONFIRMED checks CCC 0xEDC1) */
extern void can_mon_c_fn_E6_9316(void); /* 0x799316 [E6:9316] (UNKNOWN body) */
extern void can_mon_c_fn_E6_93F9(void); /* 0x7993F9 [E6:93F9] (UNKNOWN body) */
extern void can_mon_c_fn_E6_99EE(void); /* 0x7999EE [E6:99EE] (UNKNOWN body) */

/** Read 8-bit calibration byte from BV6N-14C095-AS (GPAGE=0x7F:offset16) [CONFIRMED] */
static inline uint8_t cal_14c095_read_u8(uint16_t cal_offset16)
{
    REG_GPAGE = 0x7Fu;
    return REG8(0x7F0000UL | cal_offset16);
}

/** Convert 8-bit calibration value scaled by (factor * 1000.0f) + 0.5f via FD_8138 [CONFIRMED] */
static inline uint16_t cal_14c095_scale_round_ms(uint16_t cal_offset16, float scale_sec)
{
    float raw = cal_14c095_read_u8(cal_offset16);
    float ms  = (raw * scale_sec) * 1000.0f + 0.5f;
    return (uint16_t)(int32_t)lib_mw_fd_fn_FD_8138(ms);
}

/** Common 2-bit supervision sub-state machine encoding [INFERRED names, CONFIRMED values] */
typedef enum {
    CAN_MON_STATE_UNINIT     = 0u,
    CAN_MON_STATE_IDLE       = 1u,
    CAN_MON_STATE_ACTIVE     = 2u,
    CAN_MON_STATE_FAULT_LATCH = 3u
} can_mon_state_t;

/* Common cross-module RAM locations (CONFIRMED addresses) */
#define RAM_CAN_SIG_120A         REG8(0x120Au) /* CAN1 unpacked signal status byte 0 */
#define RAM_CAN_SIG_120B         REG8(0x120Bu) /* CAN1 unpacked signal status byte 1 */
#define RAM_CAN_SIG_120E         REG8(0x120Eu) /* CAN1 unpacked signal status byte 4 */
#define RAM_CAN_SIG_1218         REG8(0x1218u) /* Redundant mon mode gate (valid 2/3) */
#define RAM_CAN_VEH_SPD_RAW      REG16(0x121Bu) /* VehSpeed_Raw (< 0x46 in M30)       */
#define RAM_CAN_SIG_122B         REG16(0x122Bu) /* 16-bit CAN signal monitored by Grp B */
#define RAM_CAN_SIG_1230         REG8(0x1230u) /* Signal monitored by Grp A sub-SM   */
#define RAM_CAN_SIG_1233         REG8(0x1233u) /* Signal monitored by Grp A sub-SM   */
#define RAM_SIG_1240             REG8(0x1240u) /* Auxiliary status byte (sampled M30)*/
#define RAM_CAN_SIG_1297         REG8(0x1297u) /* Signal monitored by Grp C sub-SM   */
#define RAM_CAN_SIG_129A         REG8(0x129Au) /* Mode/status 0xAA / 0x55 in Grp C   */
#define RAM_CAN_SIG_129B         REG8(0x129Bu) /* Signal monitored by Grp C sub-SM   */
#define RAM_VEH_MODE_130F        REG8(0x130Fu) /* VehMode (0=Norm, 3=Transp, 5=Crash) */
#define RAM_PWR_MODE_1310        REG8(0x1310u) /* PowerMode_0Off_9Crank (7=Run)      */
#define RAM_PWR_SUBMODE_1311     REG8(0x1311u) /* Power submode (3=stable run)       */
#define RAM_CAN_TX_FLAGS_1316    REG8(0x1316u) /* Packed onto CAN1 TX 0x0C8/0x310    */
#define RAM_CAN_IGN_LOCK_1319    REG8(0x1319u) /* Bit 0x10 checked by Grp A sub-SM   */
#define RAM_CAN_TX_FLAGS_131B    REG8(0x131Bu) /* Bit 0x08 packed on CAN1 TX 0x290   */
#define RAM_SIG_140C             REG8(0x140Cu) /* Mode/gear signal checked by Grp B  */
#define RAM_SIG_1411             REG16(0x1411u) /* Sampled (<< 1) -> 0x6C0E in M30    */
#define RAM_OUT_FLAGS_1416       REG8(0x1416u) /* Bit 0x01=GrpB fault, 0x02=GrpA     */
#define RAM_RMON_FAULT_14A9      REG8(0x14A9u) /* Bits 0x10/0x20 set by M30 channels */
#define RAM_ESCL_GATE_14C2       REG8(0x14C2u) /* Bit 0x04 = CanRedundMon_Fault04    */
#define RAM_CAN_MON_ENABLE_14C3  REG8(0x14C3u) /* Bit 0x20=GrpB en, 0x40=GrpA en     */
#define RAM_CAN_MON_GATE_14C4    REG8(0x14C4u) /* Bit 0x02 checked by Grp A & Grp B  */
#define RAM_CAN_MON_A_OUT_14CA   REG8(0x14CAu) /* Group A missing-msg/fault outputs  */
#define RAM_CAN_MON_B_OUT_14CB   REG8(0x14CBu) /* Group B missing-msg/fault outputs  */
#define RAM_CAN_MON_C_OUT1_14CD  REG8(0x14CDu) /* Group C sub-group flags (0x10/20/40) */
#define RAM_CAN_MON_C_OUT2_14CE  REG8(0x14CEu) /* Group C fault outputs (0x01/02/04) */
#define RAM_RMON_DTC_FLAGS_14D3  REG8(0x14D3u) /* Bits 0x80/0x40 M30 checksum OK     */
#define RAM_DTC_MIRROR_14EB      REG8(0x14EBu) /* 0x01=DTC7F(B), 0x02=DTC7D(A), 0x80=C */
#define RAM_NVM_DID408B_GRP_B    REG8(0x1609u) /* DID 408B NVM fault counter (Grp B) */
#define RAM_NVM_DID4090_GRP_A    REG8(0x160Au) /* DID 4090 NVM fault counter (Grp A) */
#define RAM_NVM_DID40A7_GRP_C    REG8(0x160Bu) /* DID 40A7 NVM fault counter (Grp C) */
#define RAM_NVM_DIRTY_46C4       REG8(0x46C4u) /* Bit 0x02 = NVM block dirty flag    */
#define RAM_CCC_ED18_GRP_B       REG8(0xED18u) /* CCC_WipersCanMon (en: 3,4,6,7)     */

/* DTC / event mirror bytes in fixed RAM (0x3798..0x384B) */
#define RAM_MON_B_EVT_3798       REG8(0x3798u)
#define RAM_MON_A_EVT_3799       REG8(0x3799u)
#define RAM_MON_C_EVT0_3828      REG8(0x3828u)
#define RAM_MON_C_EVT1_3829      REG8(0x3829u)
#define RAM_MON_C_EVT2_382A      REG8(0x382Au)
#define RAM_MON_C_EVT3_382C      REG8(0x382Cu)
#define RAM_MON_C_EVT4_382D      REG8(0x382Du)
#define RAM_MON_C_EVT5_382E      REG8(0x382Eu)
#define RAM_DTC7F_CHG_3846       REG8(0x3846u) /* DTC 0x007F U2108-53 change flag    */
#define RAM_DTC7D_CHG_3847       REG8(0x3847u) /* DTC 0x007D U2107-53 change flag    */
#define RAM_DTC_CHG_C_384B       REG8(0x384Bu) /* Group C DTC change flag            */

/* Typed struct pointers into BCMii internal RAM (via BCM_RAM_PTR) */
static volatile can_mon_a_ram_t       * const g_mon_a     = BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u);
static volatile can_mon_b_ram_t       * const g_mon_b     = BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u);
static volatile can_mon_c_ram_t       * const g_mon_c     = BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u);
static volatile rmon_state_ram_t      * const g_rmon      = BCM_RAM_PTR(rmon_state_ram_t, 0x6C0Eu);
static volatile rmon_ch_a_tuple_t     * const g_rmon_ch_a = BCM_RAM_PTR(rmon_ch_a_tuple_t, 0x121Au);
static volatile rmon_ch_b_tuple_t     * const g_rmon_ch_b = BCM_RAM_PTR(rmon_ch_b_tuple_t, 0x121Fu);
static volatile rmon_fault_counters_t * const g_rmon_cnt  = BCM_RAM_PTR(rmon_fault_counters_t, 0x1467u);

/** Zero-fill a volatile RAM struct or sub-range via far_memset_FD_821A. [CONFIRMED] */
static inline void bcm_ram_zero(volatile void *dst, uint16_t len)
{
    far_memset_FD_821A((void *)(uintptr_t)dst, 0u, len);
}

/**
 * @brief Saturating increment/decrement for 8-bit NVM DID counters (408B/4090/40A7).
 * Matches exact CodeWarrior assembly in E5:8854..88CF, E6:B332..B3AD, E6:A286..A301.
 * Sets RAM_NVM_DIRTY_46C4 |= 0x02 whenever *nvm_cnt changes. [CONFIRMED]
 */
static void can_mon_update_nvm_counter(volatile uint8_t *nvm_cnt,
                                       bool fault_present,
                                       uint16_t cal_inc_off,
                                       uint16_t cal_dec_off)
{
    uint8_t cur = *nvm_cnt;
    if (fault_present) {
        uint8_t inc = cal_14c095_read_u8(cal_inc_off);
        uint16_t rem = 0x00FFu - cur;
        uint8_t next = (inc >= rem) ? 0xFFu : cur + inc;
        if (next != cur) {
            RAM_NVM_DIRTY_46C4 |= 0x02u;
        }
        *nvm_cnt = next;
    } else {
        uint8_t dec = cal_14c095_read_u8(cal_dec_off);
        uint8_t next = 0u;
        if (dec < cur) {
            next = cur - dec;
        }
        if (next != cur) {
            RAM_NVM_DIRTY_46C4 |= 0x02u;
        }
        *nvm_cnt = next;
    }
}

/**
 * @brief Clear a 1-byte NVM DID counter on DTC heal, setting dirty flag if nonzero. [CONFIRMED]
 */
static inline void can_mon_clear_nvm_on_heal(volatile uint8_t *nvm_cnt)
{
    if (*nvm_cnt != 0u) {
        RAM_NVM_DIRTY_46C4 |= 0x02u;
    }
    *nvm_cnt = 0u;
}

/**
 * @brief Shared 20ms CAN RX flag timeout poller helper for Groups A/B/C. [CONFIRMED]
 */
static void can_mon_poll_single_flag(volatile uint8_t *rx_flag_byte,
                                     uint8_t bit_idx,
                                     volatile uint16_t *timer_ms,
                                     volatile uint16_t *limit_ms,
                                     uint16_t reload_ms,
                                     volatile uint8_t *timeout_byte,
                                     uint8_t timeout_mask,
                                     volatile uint16_t *clear_on_timeout)
{
    if (sys_core_helper_9c17(bit_idx, rx_flag_byte) == 0u) {
        if (*timer_ms < *limit_ms) {
            *timer_ms += CAN_MON_SLOT3_STEP_MS;
        } else {
            *timeout_byte |= timeout_mask;
            *clear_on_timeout = 0u;
            *timer_ms = 0u;
            *limit_ms = reload_ms;
        }
    } else {
        *timer_ms = 0u;
        *timeout_byte &= ~timeout_mask;
    }
}

/**
 * @brief Shared recovery/hold debounce for sub-group latch bits. [CONFIRMED]
 */
static void can_mon_update_latch_hold(bool any_timeout_active,
                                      volatile uint8_t *latch_byte,
                                      uint8_t latch_mask,
                                      volatile uint16_t *hold_timer_ms,
                                      volatile uint16_t *hold_limit_ms,
                                      uint16_t hold_reload_ms)
{
    if (any_timeout_active) {
        *latch_byte |= latch_mask;
    } else if ((*latch_byte & latch_mask) != 0u) {
        if (*hold_timer_ms < *hold_limit_ms) {
            *hold_timer_ms += CAN_MON_SLOT3_STEP_MS;
        } else {
            *latch_byte &= ~latch_mask;
            *hold_timer_ms = 0u;
            *hold_limit_ms = hold_reload_ms;
        }
    }
}

/**
 * @brief Shared output confirmation debounce for Groups A/B/C sub-group outputs. [CONFIRMED]
 */
static void can_mon_debounce_out_bit(bool latch_set,
                                     volatile uint8_t *out_byte,
                                     uint8_t out_mask,
                                     volatile uint8_t *evt_byte_opt,
                                     volatile uint16_t *tmr_ms,
                                     volatile uint16_t *lim_ms,
                                     uint16_t reload_ms)
{
    if (latch_set) {
        if (*tmr_ms < *lim_ms) {
            *tmr_ms += CAN_MON_SLOT3_STEP_MS;
        } else {
            *out_byte |= out_mask;
            if (evt_byte_opt != NULL) {
                *evt_byte_opt = 0xFFu;
            }
            *tmr_ms = 0u;
            *lim_ms = reload_ms;
        }
    } else {
        *out_byte &= ~out_mask;
        if (evt_byte_opt != NULL) {
            *evt_byte_opt = 0xFFu;
        }
        *tmr_ms = 0u;
    }
}

/* ========================================================================== */
/* Section 1: CAN RX Supervision Group A (M66:can_rtc_speed, PPAGE 0xE5/0xE6) */
/* ========================================================================== */

/* Group A RAM state block: 0x5CB7..0x5D42 (g_mon_a, can_mon_a_ram_t) */
static const can_mon_flag_cfg_t g_can_mon_a_flags[10] = {
    /* [0] CAN1 0x373D[0] -> 0x5D3E:40 */
    { &REG8(0x373Du), 0u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_f0_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->lim_f0_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->cfg_tmo_0_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tout_lo, 0x40u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_hold0_ms },
    /* [1] CAN1 0x3739[0] -> 0x5D3E:20 */
    { &REG8(0x3739u), 0u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_f1_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->lim_f1_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->cfg_tmo_1_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tout_lo, 0x20u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_hold0_ms },
    /* [2] CAN1 0x3717[0] -> 0x5D3E:10 */
    { &REG8(0x3717u), 0u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_f2_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->lim_f2_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->cfg_tmo_2_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tout_lo, 0x10u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_hold0_ms },
    /* [3] CAN1 0x373A[0] -> 0x5D3F:02 */
    { &REG8(0x373Au), 0u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_f3_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->lim_f3_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->cfg_tmo_3_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tout_hi, 0x02u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_hold0_ms },
    /* [4] CAN1 0x3719[0] -> 0x5D3F:04 */
    { &REG8(0x3719u), 0u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_f4_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->lim_f4_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->cfg_tmo_4_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tout_hi, 0x04u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_hold0_ms },
    /* [5] CAN1 0x373C[1] -> 0x5D3E:02 */
    { &REG8(0x373Cu), 1u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_f5_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->lim_f5_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->cfg_tmo_5_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tout_lo, 0x02u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_hold0_ms },
    /* [6] CAN1 0x3718[0] -> 0x5D3F:01 */
    { &REG8(0x3718u), 0u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_f6_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->lim_f6_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->cfg_tmo_6_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tout_hi, 0x01u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_hold0_ms },
    /* [7] CAN1 0x3729[1] -> 0x5D3E:01 */
    { &REG8(0x3729u), 1u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_f7_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->lim_f7_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->cfg_tmo_7_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tout_lo, 0x01u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_hold0_ms },
    /* [8] CAN1 0x37E2[0] -> 0x5D3E:80 */
    { &REG8(0x37E2u), 0u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_f8_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->lim_f8_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->cfg_tmo_8_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tout_lo, 0x80u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_hold0_ms },
    /* [9] CAN1 0x37E5[0] -> 0x5D3E:04 */
    { &REG8(0x37E5u), 0u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_f9_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->lim_f9_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->cfg_tmo_9_ms,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tout_lo, 0x04u,
      &BCM_RAM_PTR(can_mon_a_ram_t, 0x5CB7u)->tmr_hold1_ms }
};

/**
 * @brief CAN RX Supervision Group A Initialization (M66:can_rtc_speed).
 *        Original symbol: can_mon_a_init @ 0x79BFBD [E6:BFBD] (CONFIRMED).
 */
void can_mon_a_init(uint8_t mode)
{
    (void)mode;
    /* CLRW [0x761B, PC] clears *(uint16_t *)0x35DD (global 0x0FF5DD) [CONFIRMED] */
    *BCM_RAM_PTR(uint16_t, REG16(0x35DDu)) = 0u;
    bcm_ram_zero(g_mon_a, 0x0026u);
    bcm_ram_zero(&g_mon_a->lim_32_ms, 0x0066u);
    g_mon_a->cal_reload = 1u;
    can_mon_a_fn_E5_8582();
}

/**
 * @brief CAN RX Supervision Group A 10-Flag Timeout Poller (M66:can_rtc_speed).
 *        Original symbol: can_mon_a_poll_flags @ 0x794000 [E5:8000] (CONFIRMED).
 */
void can_mon_a_poll_flags(void)
{
    uint8_t i;
    bool sub0_any;
    bool sub1_any;
    bool sub2_any;

    if ((RAM_CAN_MON_ENABLE_14C3 & 0x40u) == 0u) {
        g_mon_a->state_a = (g_mon_a->state_a & ~0x30u) | 0x10u;
        RAM_CAN_MON_A_OUT_14CA &= ~0x07u;
        g_mon_a->latch       &= ~0x44u;
        g_mon_a->tout_hi     &= ~0x20u;
        return;
    }

    for (i = 0u; i < 10u; ++i) {
        const can_mon_flag_cfg_t *cfg = &g_can_mon_a_flags[i];
        can_mon_poll_single_flag(cfg->rx_flag_byte,
                                 cfg->bit_idx,
                                 cfg->tmr_ms,
                                 cfg->lim_ms,
                                 *cfg->reload_ms,
                                 cfg->out_byte,
                                 cfg->out_mask,
                                 cfg->clr_on_to_ms);
    }

    /* Sub-group 0: flags 0..6 (0x5D3E & 0x72) | (0x5D3F & 0x07) -> 0x5D3D:40 -> 0x14CA:01 */
    sub0_any = ((g_mon_a->tout_lo & 0x72u) != 0u) || ((g_mon_a->tout_hi & 0x07u) != 0u);
    /* Sub-group 1: flags 7..8 (0x5D3E & 0x81) -> 0x5D3D:04 -> 0x14CA:02 */
    sub1_any = ((g_mon_a->tout_lo & 0x81u) != 0u);
    /* Sub-group 2: flag 9 (0x5D3E & 0x04) -> 0x5D3F:20 -> 0x14CA:04 */
    sub2_any = ((g_mon_a->tout_lo & 0x04u) != 0u);

    can_mon_update_latch_hold(sub0_any, &g_mon_a->latch, 0x40u,
                              &g_mon_a->tmr_hold0_ms, &g_mon_a->lim_hold_ms, g_mon_a->cfg_hold_ms);
    can_mon_update_latch_hold(sub1_any, &g_mon_a->latch, 0x04u,
                              &g_mon_a->tmr_hold1_ms, &g_mon_a->lim_hold_ms, g_mon_a->cfg_hold_ms);
    can_mon_update_latch_hold(sub2_any, &g_mon_a->tout_hi, 0x20u,
                              &g_mon_a->tmr_hold2_ms, &g_mon_a->lim_hold_ms, g_mon_a->cfg_hold_ms);

    /* Output confirmation debounce for 0x14CA bits 0x01, 0x02, 0x04 [CONFIRMED] */
    can_mon_debounce_out_bit((g_mon_a->latch & 0x40u) != 0u,
                             &RAM_CAN_MON_A_OUT_14CA, 0x01u, NULL,
                             &g_mon_a->tmr_out0_ms, &g_mon_a->lim_out_ms, g_mon_a->cfg_out_deb_ms);
    can_mon_debounce_out_bit((g_mon_a->latch & 0x04u) != 0u,
                             &RAM_CAN_MON_A_OUT_14CA, 0x02u, NULL,
                             &g_mon_a->tmr_out1_ms, &g_mon_a->lim_out_ms, g_mon_a->cfg_out_deb_ms);
    can_mon_debounce_out_bit((g_mon_a->tout_hi & 0x20u) != 0u,
                             &RAM_CAN_MON_A_OUT_14CA, 0x04u, NULL,
                             &g_mon_a->tmr_out2_ms, &g_mon_a->lim_out_ms, g_mon_a->cfg_out_deb_ms);
}

/**
 * @brief CAN RX Group A missing-message & DID 4090 (0x160A) state machine.
 *        Original symbol: can_mon_a_sm @ 0x79463E [E5:863E] (CONFIRMED).
 */
void can_mon_a_sm(void)
{
    uint8_t poll_sm;
    uint8_t sw1_sm;
    uint8_t dtc_sm;
    uint8_t sub_a_sm;
    uint8_t sub_b_sm;
    uint8_t tx_sm;
    bool    dtc_chg;

    if ((g_mon_a->init_gate & 0x04u) == 0u) {
        g_mon_a->init_gate |= 0x04u;
        can_mon_a_fn_E6_B88C();
        return;
    }

    can_mon_a_fn_E6_B9C9();

    /* 1. Polling master gate [0x5D3B:5:4] */
    poll_sm = (g_mon_a->state_a & 0x30u) >> 4u;
    if (poll_sm == CAN_MON_STATE_IDLE) {
        if ((RAM_CAN_MON_ENABLE_14C3 & 0x40u) != 0u) {
            g_mon_a->state_a = (g_mon_a->state_a & ~0x30u) | 0x20u;
            can_mon_a_fn_E6_BA55();
        }
    } else if (poll_sm == CAN_MON_STATE_ACTIVE) {
        can_mon_a_poll_flags();
    } else {
        g_mon_a->state_a = (g_mon_a->state_a & ~0x30u) | 0x10u;
        RAM_CAN_MON_A_OUT_14CA &= ~0x07u;
        g_mon_a->latch       &= ~0x44u;
        g_mon_a->tout_hi     &= ~0x20u;
    }

    can_mon_a_fn_E6_BED8();
    can_mon_a_sm_E5_8415();

    /* 2. Switch-1 sub-SM [0x5D3C:7:6] (E5:86B2 -> 0x5D3C[1:0], 0x14CA:20, 0x5D3D:10) */
    sw1_sm = (g_mon_a->state_c & 0xC0u) >> 6u;
    if (sw1_sm == CAN_MON_STATE_IDLE) {
        if ((RAM_CAN_MON_ENABLE_14C3 & 0x40u) != 0u) {
            g_mon_a->state_c = (g_mon_a->state_c & ~0xC0u) | 0x80u;
            g_mon_a->state_c = (g_mon_a->state_c & ~0x03u) | 0x02u;
            g_mon_a->latch       &= ~0x10u;
            RAM_CAN_MON_A_OUT_14CA &= ~0x20u;
            g_mon_a->tmr_sub2_flt_ms   = 0u;
            g_mon_a->lim_sub2_ms       = g_mon_a->cfg_fast_step_ms;
        }
    } else if (sw1_sm == CAN_MON_STATE_ACTIVE) {
        if (((RAM_CAN_MON_A_OUT_14CA & 0x40u) != 0u) && ((g_mon_a->latch & 0x10u) != 0u)) {
            g_mon_a->state_c = (g_mon_a->state_c & ~0x03u) | 0xC0u;
        } else if ((RAM_CAN_MON_ENABLE_14C3 & 0x40u) == 0u) {
            RAM_CAN_MON_A_OUT_14CA &= ~0x20u;
            g_mon_a->state_c = (g_mon_a->state_c & ~0xC3u) | 0x40u;
            g_mon_a->latch  &= ~0x10u;
        } else {
            uint8_t inner = g_mon_a->state_c & 0x03u;
            if (inner == CAN_MON_STATE_IDLE) {
                if (g_mon_a->tmr_sub2_rec_ms < g_mon_a->lim_out_ms) {
                    g_mon_a->tmr_sub2_rec_ms += CAN_MON_SLOT3_STEP_MS;
                } else {
                    RAM_CAN_MON_A_OUT_14CA |= 0x20u;
                    g_mon_a->tmr_sub2_rec_ms = 0u;
                    g_mon_a->lim_out_ms      = g_mon_a->cfg_out_deb_ms;
                }
            } else if (inner == CAN_MON_STATE_ACTIVE) {
                bool fault_cond = ((RAM_CAN_SIG_120B & 0x08u) != 0u) &&
                                  ((RAM_CAN_SIG_1233 != 0u) ||
                                   ((RAM_CAN_SIG_120B & 0x04u) != 0u) ||
                                   ((RAM_CAN_SIG_120B & 0x10u) != 0u) ||
                                   (RAM_CAN_SIG_1230 != 0u));
                if (fault_cond) {
                    if (g_mon_a->tmr_sub2_flt_ms < g_mon_a->lim_sub2_ms) {
                        g_mon_a->tmr_sub2_flt_ms += CAN_MON_SLOT3_STEP_MS;
                    } else {
                        g_mon_a->state_c = (g_mon_a->state_c & ~0x03u) | 0x01u;
                        g_mon_a->latch  |= 0x10u;
                        g_mon_a->tmr_sub2_rec_ms = 0u;
                        g_mon_a->lim_out_ms      = g_mon_a->cfg_out_deb_ms;
                        /* Note: 0x5D13 reset to 0 just above, checks < 0x5D01 -> increments to 20ms */
                        if (g_mon_a->tmr_sub2_rec_ms < g_mon_a->lim_out_ms) {
                            g_mon_a->tmr_sub2_rec_ms += CAN_MON_SLOT3_STEP_MS;
                        } else {
                            RAM_CAN_MON_A_OUT_14CA |= 0x20u;
                            g_mon_a->tmr_sub2_rec_ms = 0u;
                            g_mon_a->lim_out_ms      = g_mon_a->cfg_out_deb_ms;
                        }
                    }
                } else {
                    g_mon_a->tmr_sub2_flt_ms = 0u;
                }
            } else {
                g_mon_a->state_c = (g_mon_a->state_c & ~0x03u) | 0x02u;
                g_mon_a->latch       &= ~0x10u;
                RAM_CAN_MON_A_OUT_14CA &= ~0x20u;
                g_mon_a->tmr_sub2_flt_ms   = 0u;
                g_mon_a->lim_sub2_ms       = g_mon_a->cfg_fast_step_ms;
            }
        }
    } else if (sw1_sm == CAN_MON_STATE_FAULT_LATCH) {
        if (((RAM_CAN_MON_A_OUT_14CA & 0x40u) == 0u) || ((g_mon_a->latch & 0x10u) == 0u)) {
            g_mon_a->state_c = (g_mon_a->state_c & ~0xC0u) | 0x40u;
            g_mon_a->latch  &= ~0x10u;
        }
    } else {
        g_mon_a->state_c = (g_mon_a->state_c & ~0xC0u) | 0x40u;
        g_mon_a->latch  &= ~0x10u;
    }

    /* 3. DTC 0x007D (U2107-53) change flag & runtime timer (E5:87BA..880C) */
    dtc_chg = (sys_core_helper_9c17(0u, &RAM_DTC7D_CHG_3847) != 0u);
    if (!dtc_chg && ((RAM_DTC_MIRROR_14EB & 0x02u) == 0u)) {
        can_mon_clear_nvm_on_heal(&RAM_NVM_DID4090_GRP_A);
    }

    if (RAM_PWR_MODE_1310 == 7u) {
        if (g_mon_a->run_tmr_32_ms < g_mon_a->lim_32_ms) {
            g_mon_a->run_tmr_32_ms += CAN_MON_SLOT3_STEP_MS;
            goto skip_switch2_a;
        }
        g_mon_a->tout_hi |= 0x40u;
    }
    g_mon_a->run_tmr_32_ms = 0u;

    /* 4. Switch-2 DID 4090 / 0x160A state machine [0x5D3B:3:2] (E5:881B) */
    dtc_sm = (g_mon_a->state_a & 0x0Cu) >> 2u;
    if (dtc_sm == CAN_MON_STATE_IDLE) {
        bool lat_active = (sys_core_helper_9c17(0u, &RAM_DTC7D_CHG_3847) != 0u) ||
                          ((RAM_DTC_MIRROR_14EB & 0x02u) != 0u);
        if (lat_active) {
            g_mon_a->state_a = (g_mon_a->state_a & ~0x0Cu) | 0x0Cu;
            RAM_CAN_MON_A_OUT_14CA |= 0x40u;
            RAM_OUT_FLAGS_1416     |= 0x02u;
            return;
        }
        if (RAM_PWR_MODE_1310 != 7u) {
            if ((g_mon_a->tout_hi & 0x40u) != 0u) {
                can_mon_update_nvm_counter(&RAM_NVM_DID4090_GRP_A,
                                           (g_mon_a->tout_hi & 0x10u) != 0u,
                                           0x309Bu, 0x309Cu);
                g_mon_a->tout_hi &= ~0x40u;
                if (RAM_NVM_DID4090_GRP_A == 0xFFu) {
                    g_mon_a->state_a |= 0x0Cu;
                    RAM_CAN_MON_A_OUT_14CA |= 0x40u;
                    RAM_OUT_FLAGS_1416     |= 0x02u;
                    return;
                }
            }
            /* Re-arm state 2 (0x7949FE) */
            g_mon_a->state_a = (g_mon_a->state_a & ~0x0Cu) | 0x08u;
            RAM_CAN_MON_A_OUT_14CA &= ~0x40u;
            RAM_OUT_FLAGS_1416     &= ~0x02u;
        } else {
            /* PowerMode == 7 while in state 1 (E5:88DE..8930) */
            if (((RAM_CAN_MON_ENABLE_14C3 & 0x40u) == 0u) && (RAM_PWR_MODE_1310 == 7u)) {
                g_mon_a->state_a = (g_mon_a->state_a & ~0x0Cu) | 0x08u;
                RAM_CAN_MON_A_OUT_14CA &= ~0x40u;
                RAM_OUT_FLAGS_1416     &= ~0x02u;
            } else {
                if ((RAM_CAN_TX_FLAGS_1316 & 0x40u) != 0u) {
                    if (g_mon_a->tmr_1416_ms < g_mon_a->lim_out_ms) {
                        g_mon_a->tmr_1416_ms += CAN_MON_SLOT3_STEP_MS;
                    } else {
                        RAM_OUT_FLAGS_1416 |= 0x02u;
                        g_mon_a->tmr_1416_ms   = 0u;
                        g_mon_a->lim_out_ms    = g_mon_a->cfg_out_deb_ms;
                    }
                } else {
                    g_mon_a->tmr_1416_ms = 0u;
                    RAM_OUT_FLAGS_1416 &= ~0x02u;
                }
                if (((RAM_CAN_TX_FLAGS_1316 & 0x40u) != 0u) || ((RAM_CAN_SIG_120B & 0x08u) != 0u)) {
                    if (g_mon_a->tmr_flt_ms < g_mon_a->lim_flt_ms) {
                        g_mon_a->tmr_flt_ms += CAN_MON_SLOT3_STEP_MS;
                        goto post_sub_deb_a;
                    }
                    g_mon_a->tout_hi |= 0x10u;
                } else {
                    g_mon_a->tmr_flt_ms    = 0u;
                    g_mon_a->tout_hi &= ~0x10u;
                }
                goto eval_sub_sms_a;
            }
        }
    } else if (dtc_sm == CAN_MON_STATE_ACTIVE) {
        bool lat_active = (sys_core_helper_9c17(0u, &RAM_DTC7D_CHG_3847) != 0u) ||
                          ((RAM_DTC_MIRROR_14EB & 0x02u) != 0u);
        if (lat_active) {
            g_mon_a->state_a     |= 0x0Cu;
            RAM_CAN_MON_A_OUT_14CA |= 0x40u;
            RAM_OUT_FLAGS_1416     |= 0x02u;
            return;
        }
        if ((RAM_CAN_MON_ENABLE_14C3 & 0x40u) != 0u) {
            g_mon_a->state_a = (g_mon_a->state_a & ~0x0Cu) | 0x04u;
            g_mon_a->tout_hi &= ~0x10u;
            g_mon_a->tmr_flt_ms    = 0u;
            g_mon_a->lim_flt_ms    = g_mon_a->cfg_flt_deb_ms;
            g_mon_a->tmr_1416_ms   = 0u;
            g_mon_a->lim_out_ms    = g_mon_a->cfg_out_deb_ms;
            RAM_OUT_FLAGS_1416 &= ~0x02u;
            if ((RAM_CAN_TX_FLAGS_1316 & 0x40u) != 0u) {
                if (g_mon_a->tmr_1416_ms < g_mon_a->lim_out_ms) {
                    g_mon_a->tmr_1416_ms += CAN_MON_SLOT3_STEP_MS;
                } else {
                    RAM_OUT_FLAGS_1416 |= 0x02u;
                    g_mon_a->tmr_1416_ms   = 0u;
                    g_mon_a->lim_out_ms    = g_mon_a->cfg_out_deb_ms;
                }
            } else {
                g_mon_a->tmr_1416_ms   = 0u;
                RAM_OUT_FLAGS_1416 &= ~0x02u;
            }
            if (((RAM_CAN_TX_FLAGS_1316 & 0x40u) != 0u) || ((RAM_CAN_SIG_120B & 0x08u) != 0u)) {
                if (g_mon_a->tmr_flt_ms < g_mon_a->lim_flt_ms) {
                    g_mon_a->tmr_flt_ms += CAN_MON_SLOT3_STEP_MS;
                } else {
                    g_mon_a->tout_hi |= 0x10u;
                }
            } else {
                g_mon_a->tmr_flt_ms    = 0u;
                g_mon_a->tout_hi &= ~0x10u;
            }
        }
    } else if (dtc_sm == CAN_MON_STATE_FAULT_LATCH) {
        bool lat_active = (sys_core_helper_9c17(0u, &RAM_DTC7D_CHG_3847) != 0u) ||
                          ((RAM_DTC_MIRROR_14EB & 0x02u) != 0u);
        if (lat_active) {
            return;
        }
        can_mon_clear_nvm_on_heal(&RAM_NVM_DID4090_GRP_A);
        g_mon_a->state_a = (g_mon_a->state_a & ~0x0Cu) | 0x08u;
        RAM_CAN_MON_A_OUT_14CA &= ~0x40u;
        RAM_OUT_FLAGS_1416     &= ~0x02u;
    } else {
        can_mon_clear_nvm_on_heal(&RAM_NVM_DID4090_GRP_A);
        g_mon_a->state_a = (g_mon_a->state_a & ~0x0Cu) | 0x08u;
        RAM_CAN_MON_A_OUT_14CA &= ~0x40u;
        RAM_OUT_FLAGS_1416     &= ~0x02u;
    }

skip_switch2_a:
eval_sub_sms_a:
    /* 5. Sub-SM A [0x5D3A:5:4] -> [0x5D3C:5:4] & 0x5D3F:08 (E5:8A11..8AA6) */
    sub_a_sm = (g_mon_a->state_b & 0x30u) >> 4u;
    if (sub_a_sm == CAN_MON_STATE_IDLE) {
        if ((RAM_CAN_MON_ENABLE_14C3 & 0x40u) != 0u) {
            g_mon_a->state_b = (g_mon_a->state_b & ~0x30u) | 0x20u;
            g_mon_a->state_c = (g_mon_a->state_c & ~0x30u) | 0x20u;
            g_mon_a->tout_hi &= ~0x08u;
        }
    } else if (sub_a_sm == CAN_MON_STATE_ACTIVE) {
        if ((RAM_CAN_MON_ENABLE_14C3 & 0x40u) == 0u) {
            g_mon_a->state_c &= ~0x30u;
            g_mon_a->state_b  = (g_mon_a->state_b & ~0x30u) | 0x10u;
            g_mon_a->tout_hi &= ~0x08u;
        } else {
            uint8_t c_sub = (g_mon_a->state_c & 0x30u) >> 4u;
            if (c_sub == CAN_MON_STATE_IDLE) {
                if ((RAM_CAN_IGN_LOCK_1319 & 0x10u) == 0u) {
                    g_mon_a->state_c  = (g_mon_a->state_c & ~0x30u) | 0x20u;
                    g_mon_a->tout_hi &= ~0x08u;
                }
            } else if (c_sub == CAN_MON_STATE_ACTIVE) {
                if ((RAM_CAN_IGN_LOCK_1319 & 0x10u) != 0u) {
                    g_mon_a->state_c  = (g_mon_a->state_c & ~0x30u) | 0x10u;
                    g_mon_a->tout_hi |= 0x08u;
                }
            } else {
                g_mon_a->state_c  = (g_mon_a->state_c & ~0x30u) | 0x20u;
                g_mon_a->tout_hi &= ~0x08u;
            }
        }
    } else {
        g_mon_a->state_b  = (g_mon_a->state_b & ~0x30u) | 0x10u;
        g_mon_a->tout_hi &= ~0x08u;
    }

post_sub_deb_a:
    /* 6. Sub-SM B [0x5D3A:1:0] -> 0x5D3D:08 (E5:8AA6..8AFA) */
    sub_b_sm = g_mon_a->state_b & 0x03u;
    if (sub_b_sm == CAN_MON_STATE_IDLE) {
        if (((RAM_CAN_MON_ENABLE_14C3 & 0x40u) == 0u) || ((RAM_CAN_MON_GATE_14C4 & 0x02u) == 0u)) {
            g_mon_a->state_b = (g_mon_a->state_b & ~0x03u) | 0x02u;
            g_mon_a->latch  &= ~0x08u;
        }
    } else if (sub_b_sm == CAN_MON_STATE_ACTIVE) {
        if (((RAM_CAN_MON_ENABLE_14C3 & 0x40u) != 0u) && ((RAM_CAN_MON_GATE_14C4 & 0x02u) != 0u)) {
            g_mon_a->state_b = (g_mon_a->state_b & ~0x03u) | 0x01u;
            g_mon_a->latch  |= 0x08u;
        }
    } else {
        g_mon_a->state_b = (g_mon_a->state_b & ~0x03u) | 0x02u;
        g_mon_a->latch  &= ~0x08u;
    }

    /* 7. Final TX output state [0x5D3B:1:0] -> CAN1 0x1316:40 & 0x3799 (E5:8AFA..8B8A) */
    tx_sm = g_mon_a->state_a & 0x03u;
    if (tx_sm == CAN_MON_STATE_IDLE) {
        bool any_flt = ((g_mon_a->tout_hi & 0x28u) != 0u) ||
                       ((g_mon_a->latch & 0xFCu) != 0u) ||
                       ((RAM_CAN_MON_A_OUT_14CA & 0x40u) != 0u);
        if (any_flt) {
            g_mon_a->state_a    = (g_mon_a->state_a & ~0x03u) | 0x02u;
            RAM_CAN_TX_FLAGS_1316 |= 0x40u;
            RAM_MON_A_EVT_3799     = 0xFFu;
        }
    } else if (tx_sm == CAN_MON_STATE_ACTIVE) {
        bool any_flt = ((g_mon_a->tout_hi & 0x28u) != 0u) ||
                       ((g_mon_a->latch & 0xFCu) != 0u) ||
                       ((RAM_CAN_MON_A_OUT_14CA & 0x40u) != 0u);
        if (!any_flt) {
            g_mon_a->state_a    = (g_mon_a->state_a & ~0x03u) | 0x01u;
            RAM_CAN_TX_FLAGS_1316 &= ~0x40u;
            RAM_MON_A_EVT_3799     = 0xFFu;
        }
    } else {
        g_mon_a->state_a    = (g_mon_a->state_a & ~0x03u) | 0x01u;
        RAM_CAN_TX_FLAGS_1316 &= ~0x40u;
        RAM_MON_A_EVT_3799     = 0xFFu;
    }
}

/**
 * @brief CAN RX Supervision Group A 20ms Periodic Tick (Slot 3, M66:can_rtc_speed).
 *        Original symbol: can_mon_a_tick @ 0x794B8B [E5:8B8B] (CONFIRMED).
 */
void can_mon_a_tick(void)
{
    if (g_mon_a->cal_reload != 0u) {
        g_mon_a->cfg_tmo_0_ms     = cal_14c095_read_u8(0x30A7u) * 100u; /* 0x5CBB */
        g_mon_a->cfg_tmo_8_ms     = cal_14c095_read_u8(0x30A8u) * 100u; /* 0x5CBD */
        g_mon_a->cfg_tmo_1_ms     = cal_14c095_read_u8(0x30AAu) * 100u; /* 0x5CBF */
        g_mon_a->cfg_tmo_2_ms     = cal_14c095_read_u8(0x30ABu) * 100u; /* 0x5CC1 */
        g_mon_a->cfg_tmo_3_ms     = cal_14c095_read_u8(0x30ADu) * 100u; /* 0x5CC3 */
        g_mon_a->cfg_tmo_4_ms     = cal_14c095_read_u8(0x30AEu) * 100u; /* 0x5CC5 */
        g_mon_a->cfg_tmo_9_ms     = cal_14c095_read_u8(0x30AFu) * 100u; /* 0x5CC7 */
        g_mon_a->cfg_tmo_6_ms     = cal_14c095_read_u8(0x30B0u) * 100u; /* 0x5CC9 */
        g_mon_a->cfg_tmo_5_ms     = cal_14c095_read_u8(0x30A6u) * 100u; /* 0x5CCB */
        g_mon_a->cfg_tmo_7_ms     = cal_14c095_read_u8(0x309Fu) * 100u; /* 0x5CCD */
        g_mon_a->cfg_hold_ms      = cal_14c095_scale_round_ms(0x309Du, 0.1f);
        g_mon_a->cfg_flt_deb_ms   = cal_14c095_scale_round_ms(0x3097u, 0.2f);
        g_mon_a->cfg_3099_ms      = cal_14c095_scale_round_ms(0x3099u, 0.1f);
        g_mon_a->cfg_3094_ms      = cal_14c095_scale_round_ms(0x3094u, 0.1f);
        g_mon_a->cal_timeout_32_ms = cal_14c095_read_u8(0x302Du) * 10000uL;
        g_mon_a->cfg_3095_ms      = cal_14c095_read_u8(0x3095u) * 100u;
        g_mon_a->cfg_fast_step_ms = cal_14c095_read_u8(0x309Au) * 20u;
        g_mon_a->cfg_out_deb_ms   = cal_14c095_read_u8(0x30B7u) * 100u;
    }
    can_mon_a_sm();
    g_mon_a->cal_reload = 0u;
}

/* ========================================================================== */
/* Section 2: CAN RX Supervision Group B (M69:can_rtc_speed, PPAGE 0xE6)      */
/* ========================================================================== */

/* Group B RAM state block: 0x5C33..0x5CB4 (g_mon_b, can_mon_b_ram_t) */
static const can_mon_flag_cfg_t g_can_mon_b_flags[7] = {
    /* [0] CAN1 0x37E6[0] -> 0x5CB0:08 */
    { &REG8(0x37E6u), 0u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_f0_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->lim_f0_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->cfg_tmo_0_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tout_lo, 0x08u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_hold0_ms },
    /* [1] CAN1 0x3716[0] -> 0x5CB1:20 */
    { &REG8(0x3716u), 0u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_f1_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->lim_f1_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->cfg_tmo_1_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tout_hi, 0x20u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_hold0_ms },
    /* [2] CAN1 0x3737[0] -> 0x5CB0:80 */
    { &REG8(0x3737u), 0u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_f2_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->lim_f2_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->cfg_tmo_2_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tout_lo, 0x80u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_hold0_ms },
    /* [3] CAN1 0x37E1[0] -> 0x5CB0:20 */
    { &REG8(0x37E1u), 0u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_f3_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->lim_f3_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->cfg_tmo_3_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tout_lo, 0x20u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_hold0_ms },
    /* [4] CAN1 0x3729[0] -> 0x5CB0:04 */
    { &REG8(0x3729u), 0u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_f4_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->lim_f4_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->cfg_tmo_4_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tout_lo, 0x04u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_hold0_ms },
    /* [5] CAN1 0x373C[0] -> 0x5CB1:10 */
    { &REG8(0x373Cu), 0u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_f5_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->lim_f5_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->cfg_tmo_5_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tout_hi, 0x10u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_hold0_ms },
    /* [6] CAN1 0x3714[0] -> 0x5CB0:10 */
    { &REG8(0x3714u), 0u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_f6_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->lim_f6_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->cfg_tmo_6_ms,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tout_lo, 0x10u,
      &BCM_RAM_PTR(can_mon_b_ram_t, 0x5C33u)->tmr_hold2_ms }
};

/**
 * @brief CAN RX Supervision Group B Initialization (M69:can_rtc_speed).
 *        Original symbol: can_mon_b_init @ 0x79B85F [E6:B85F] (CONFIRMED).
 */
void can_mon_b_init(uint8_t mode)
{
    (void)mode;
    /* CLRW [0x7D77, PC] clears *(uint16_t *)0x35DB (global 0x0FF5DB) [CONFIRMED] */
    *BCM_RAM_PTR(uint16_t, REG16(0x35DBu)) = 0u;
    bcm_ram_zero(g_mon_b, 0x0026u);
    bcm_ram_zero(&g_mon_b->lim_32_ms, 0x005Cu);
    g_mon_b->cal_reload = 1u;
    can_mon_b_fn_E6_B0BC();
}

/**
 * @brief CAN RX Supervision Group B 7-Flag Timeout Poller (M69:can_rtc_speed).
 *        Original symbol: can_mon_b_poll_flags @ 0x79AA00 [E6:AA00] (CONFIRMED).
 */
void can_mon_b_poll_flags(void)
{
    uint8_t i;
    bool sub0_any;
    bool sub1_any;
    bool sub2_any;

    g_mon_b->tout_hi &= ~0x30u;
    g_mon_b->tout_lo &= ~0xBCu;

    /* Reset all 7 timers & reload limits on entry to monitoring [CONFIRMED E6:AA08..AA6E] */
    g_mon_b->tmr_f0_ms = 0u; g_mon_b->lim_f0_ms = g_mon_b->cfg_tmo_0_ms;
    g_mon_b->tmr_f3_ms = 0u; g_mon_b->lim_f3_ms = g_mon_b->cfg_tmo_3_ms;
    g_mon_b->tmr_f2_ms = 0u; g_mon_b->lim_f2_ms = g_mon_b->cfg_tmo_2_ms;
    g_mon_b->tmr_f1_ms = 0u; g_mon_b->lim_f1_ms = g_mon_b->cfg_tmo_1_ms;
    g_mon_b->tmr_f4_ms = 0u; g_mon_b->lim_f4_ms = g_mon_b->cfg_tmo_4_ms;
    g_mon_b->tmr_f5_ms = 0u; g_mon_b->lim_f5_ms = g_mon_b->cfg_tmo_5_ms;
    g_mon_b->tmr_f6_ms = 0u; g_mon_b->lim_f6_ms = g_mon_b->cfg_tmo_6_ms;
    g_mon_b->tmr_hold1_ms = 0u;
    g_mon_b->tmr_hold2_ms = 0u;
    g_mon_b->tmr_hold0_ms = 0u;
    g_mon_b->lim_hold_ms  = g_mon_b->cfg_hold_ms;
    g_mon_b->tmr_out0_ms  = 0u;
    g_mon_b->tmr_out1_ms  = 0u;
    g_mon_b->tmr_out2_ms  = 0u;
    g_mon_b->lim_out_ms   = g_mon_b->cfg_out_deb_ms;

    for (i = 0u; i < 7u; ++i) {
        const can_mon_flag_cfg_t *cfg = &g_can_mon_b_flags[i];
        can_mon_poll_single_flag(cfg->rx_flag_byte,
                                 cfg->bit_idx,
                                 cfg->tmr_ms,
                                 cfg->lim_ms,
                                 *cfg->reload_ms,
                                 cfg->out_byte,
                                 cfg->out_mask,
                                 cfg->clr_on_to_ms);
    }

    sub0_any = ((g_mon_b->tout_hi & 0x10u) != 0u) || ((g_mon_b->tout_lo & 0x90u) != 0u);
    sub1_any = ((g_mon_b->tout_lo & 0x24u) != 0u);
    sub2_any = ((g_mon_b->tout_hi & 0x20u) != 0u) || ((g_mon_b->tout_lo & 0x08u) != 0u);

    can_mon_update_latch_hold(sub0_any, &g_mon_b->tout_hi, 0x04u,
                              &g_mon_b->tmr_hold0_ms, &g_mon_b->lim_hold_ms, g_mon_b->cfg_hold_ms);
    can_mon_update_latch_hold(sub1_any, &g_mon_b->tout_hi, 0x01u,
                              &g_mon_b->tmr_hold1_ms, &g_mon_b->lim_hold_ms, g_mon_b->cfg_hold_ms);
    can_mon_update_latch_hold(sub2_any, &g_mon_b->tout_hi, 0x08u,
                              &g_mon_b->tmr_hold2_ms, &g_mon_b->lim_hold_ms, g_mon_b->cfg_hold_ms);

    can_mon_debounce_out_bit((g_mon_b->tout_hi & 0x04u) != 0u,
                             &RAM_CAN_MON_B_OUT_14CB, 0x01u, NULL,
                             &g_mon_b->tmr_out0_ms, &g_mon_b->lim_out_ms, g_mon_b->cfg_out_deb_ms);
    can_mon_debounce_out_bit((g_mon_b->tout_hi & 0x01u) != 0u,
                             &RAM_CAN_MON_B_OUT_14CB, 0x02u, NULL,
                             &g_mon_b->tmr_out1_ms, &g_mon_b->lim_out_ms, g_mon_b->cfg_out_deb_ms);
    can_mon_debounce_out_bit((g_mon_b->tout_hi & 0x08u) != 0u,
                             &RAM_CAN_MON_B_OUT_14CB, 0x04u, NULL,
                             &g_mon_b->tmr_out2_ms, &g_mon_b->lim_out_ms, g_mon_b->cfg_out_deb_ms);
}

/**
 * @brief CAN RX Group B missing-message & DID 408B (0x1609) state machine.
 *        Original symbol: can_mon_b_sm @ 0x79B16A [E6:B16A] (CONFIRMED).
 */
void can_mon_b_sm(void)
{
    uint8_t enable_sm;
    uint8_t poll2_sm;
    uint8_t sw1_sm;
    uint8_t sub_a_sm;
    uint8_t sub_b_sm;
    uint8_t tx_sm;
    uint8_t run_flt_sm = 0u;
    bool    ccc_ok;
    bool    dtc7f_active;

    if ((g_mon_b->init_gate & 0x04u) == 0u) {
        g_mon_b->init_gate |= 0x04u;
        can_mon_b_fn_E6_A679();
        return;
    }

    /* 1. CCC 0xED18 + Power/Vehicle mode activation gate [0x5CAD:5:4] -> 0x14C3:20 */
    enable_sm = (g_mon_b->state_a & 0x30u) >> 4u;
    ccc_ok = (RAM_CCC_ED18_GRP_B == 3u) || (RAM_CCC_ED18_GRP_B == 4u) ||
             (RAM_CCC_ED18_GRP_B == 6u) || (RAM_CCC_ED18_GRP_B == 7u);
    if (enable_sm == CAN_MON_STATE_IDLE) {
        if (ccc_ok && (RAM_PWR_MODE_1310 == 7u) &&
            (RAM_PWR_SUBMODE_1311 == 3u) && (RAM_VEH_MODE_130F == 0u)) {
            if (g_mon_b->tmr_act_ms < g_mon_b->lim_act_ms) {
                g_mon_b->tmr_act_ms += CAN_MON_SLOT3_STEP_MS;
            } else {
                g_mon_b->state_a = (g_mon_b->state_a & ~0x30u) | 0x20u;
                RAM_CAN_MON_ENABLE_14C3 |= 0x20u;
            }
        } else {
            g_mon_b->state_a       = (g_mon_b->state_a & ~0x30u) | 0x10u;
            RAM_CAN_MON_ENABLE_14C3 &= ~0x20u;
            g_mon_b->tmr_act_ms         = 0u;
            g_mon_b->lim_act_ms         = g_mon_b->cfg_act_ms;
        }
    } else if (enable_sm == CAN_MON_STATE_ACTIVE) {
        if ((RAM_PWR_MODE_1310 != 7u) || (RAM_PWR_SUBMODE_1311 != 3u) || (RAM_VEH_MODE_130F != 0u)) {
            g_mon_b->state_a       = (g_mon_b->state_a & ~0x30u) | 0x10u;
            RAM_CAN_MON_ENABLE_14C3 &= ~0x20u;
            g_mon_b->tmr_act_ms         = 0u;
            g_mon_b->lim_act_ms         = g_mon_b->cfg_act_ms;
        }
    } else {
        g_mon_b->state_a       = (g_mon_b->state_a & ~0x30u) | 0x10u;
        RAM_CAN_MON_ENABLE_14C3 &= ~0x20u;
        g_mon_b->tmr_act_ms         = 0u;
        g_mon_b->lim_act_ms         = g_mon_b->cfg_act_ms;
    }

    /* 2. Polling master state [0x5CAE:7:6] */
    poll2_sm = (g_mon_b->state_b & 0xC0u) >> 6u;
    if (poll2_sm == CAN_MON_STATE_IDLE) {
        if ((RAM_CAN_MON_ENABLE_14C3 & 0x20u) != 0u) {
            g_mon_b->state_b = (g_mon_b->state_b & ~0xC0u) | 0x80u;
            can_mon_b_poll_flags();
        }
    } else if (poll2_sm == CAN_MON_STATE_ACTIVE) {
        can_mon_b_fn_E6_AD88();
    } else {
        g_mon_b->state_b = (g_mon_b->state_b & ~0xC0u) | 0x40u;
        RAM_CAN_MON_B_OUT_14CB &= ~0x07u;
        g_mon_b->tout_hi     &= ~0x0Du;
    }

    can_mon_b_sm_E6_A79B();
    can_mon_b_fn_E6_A8E4();

    /* 3. DTC 0x007F (U2108-53) change flag & runtime timer */
    dtc7f_active = (sys_core_helper_9c17(0u, &RAM_DTC7F_CHG_3846) != 0u) ||
                   ((RAM_DTC_MIRROR_14EB & 0x01u) != 0u);
    if (!dtc7f_active) {
        can_mon_clear_nvm_on_heal(&RAM_NVM_DID408B_GRP_B);
    }

    if (RAM_PWR_MODE_1310 == 7u) {
        if (g_mon_b->run_tmr_32_ms >= g_mon_b->lim_32_ms) {
            g_mon_b->tout_hi |= 0x80u;
            g_mon_b->run_tmr_32_ms = 0u;
        } else {
            g_mon_b->run_tmr_32_ms += CAN_MON_SLOT3_STEP_MS;
        }
    } else {
        g_mon_b->run_tmr_32_ms = 0u;
    }

    /* 4. Switch-1 DID 408B / 0x1609 state machine [0x5CAE:5:4] (E6:B2AD) */
    sw1_sm = (g_mon_b->state_b & 0x30u) >> 4u;
    if (sw1_sm == CAN_MON_STATE_IDLE) {
        bool lat = (sys_core_helper_9c17(0u, &RAM_DTC7F_CHG_3846) != 0u) ||
                   ((RAM_DTC_MIRROR_14EB & 0x01u) != 0u);
        if (lat) {
            g_mon_b->state_b     |= 0x30u;
            RAM_CAN_MON_B_OUT_14CB |= 0x40u;
            RAM_OUT_FLAGS_1416     |= 0x01u;
            goto after_sw1_b;
        }
        if ((RAM_CAN_MON_ENABLE_14C3 & 0x20u) != 0u) {
            g_mon_b->state_b  = (g_mon_b->state_b & ~0x30u) | 0x20u;
            g_mon_b->state_c  = (g_mon_b->state_c & ~0x03u) | 0x02u;
            g_mon_b->tout_hi &= ~0x40u;
            g_mon_b->tmr_flt_ms    = 0u;
            g_mon_b->lim_flt_ms    = g_mon_b->cfg_flt_ms;
        }
        goto after_sw1_b;
    } else if (sw1_sm == CAN_MON_STATE_ACTIVE) {
        bool lat = (sys_core_helper_9c17(0u, &RAM_DTC7F_CHG_3846) != 0u) ||
                   ((RAM_DTC_MIRROR_14EB & 0x01u) != 0u);
        if (lat) {
            g_mon_b->state_c     &= ~0x03u;
            g_mon_b->state_b     |= 0x30u;
            RAM_CAN_MON_B_OUT_14CB |= 0x40u;
            RAM_OUT_FLAGS_1416     |= 0x01u;
            goto after_sw1_b;
        }
        if (RAM_PWR_MODE_1310 == 7u) {
            if ((RAM_CAN_MON_ENABLE_14C3 & 0x20u) != 0u) {
                run_flt_sm = 1u;
                goto after_sw1_b;
            }
            g_mon_b->state_c &= ~0x03u;
        } else if ((g_mon_b->tout_hi & 0x80u) != 0u) {
            can_mon_update_nvm_counter(&RAM_NVM_DID408B_GRP_B,
                                       (g_mon_b->tout_hi & 0x40u) != 0u,
                                       0x308Du, 0x308Eu);
            g_mon_b->tout_hi &= ~0x80u;
            if (RAM_NVM_DID408B_GRP_B == 0xFFu) {
                g_mon_b->state_c     &= ~0x03u;
                g_mon_b->state_b     |= 0x30u;
                RAM_CAN_MON_B_OUT_14CB |= 0x40u;
                RAM_OUT_FLAGS_1416     |= 0x01u;
                goto after_sw1_b;
            }
            g_mon_b->state_c     &= ~0x03u;
            g_mon_b->state_b      = (g_mon_b->state_b & ~0x30u) | 0x10u;
            RAM_CAN_MON_B_OUT_14CB &= ~0x40u;
            RAM_OUT_FLAGS_1416     &= ~0x01u;
            goto after_sw1_b;
        } else {
            run_flt_sm = 1u;
            goto after_sw1_b;
        }
    } else if (sw1_sm == CAN_MON_STATE_FAULT_LATCH) {
        bool lat = (sys_core_helper_9c17(0u, &RAM_DTC7F_CHG_3846) != 0u) ||
                   ((RAM_DTC_MIRROR_14EB & 0x01u) != 0u);
        if (lat) {
            goto after_sw1_b;
        }
        can_mon_clear_nvm_on_heal(&RAM_NVM_DID408B_GRP_B);
    } else {
        can_mon_clear_nvm_on_heal(&RAM_NVM_DID408B_GRP_B);
    }

    /* Default reset path (0x79B422) */
    g_mon_b->state_b      = (g_mon_b->state_b & ~0x30u) | 0x10u;
    RAM_CAN_MON_B_OUT_14CB &= ~0x40u;
    RAM_OUT_FLAGS_1416     &= ~0x01u;

after_sw1_b:
    if (run_flt_sm != 0u) {
        uint8_t c_sm = g_mon_b->state_c & 0x03u;
        if (c_sm == CAN_MON_STATE_IDLE) {
            /* Keep fault latch */
        } else if (c_sm == CAN_MON_STATE_ACTIVE) {
            bool flt = ((RAM_CAN_TX_FLAGS_1316 & 0x20u) != 0u) ||
                       (RAM_SIG_140C == 1u) || (RAM_SIG_140C == 2u);
            if (flt) {
                if (g_mon_b->tmr_flt_ms < g_mon_b->lim_flt_ms) {
                    g_mon_b->tmr_flt_ms += CAN_MON_SLOT3_STEP_MS;
                } else {
                    g_mon_b->state_c  = (g_mon_b->state_c & ~0x03u) | 0x01u;
                    g_mon_b->tout_hi |= 0x40u;
                }
            } else {
                g_mon_b->tmr_flt_ms = 0u;
            }
        } else {
            g_mon_b->state_c  = (g_mon_b->state_c & ~0x03u) | 0x02u;
            g_mon_b->tout_hi &= ~0x40u;
            g_mon_b->tmr_flt_ms    = 0u;
            g_mon_b->lim_flt_ms    = g_mon_b->cfg_flt_ms;
        }
    }

    /* 5. Sub-SM A [0x5CAD:7:6] -> [0x5CAF:7:6] & 0x5CB1:02 / 0x14CB:10 (E6:B494..B5A3) */
    sub_a_sm = (g_mon_b->state_a & 0xC0u) >> 6u;
    if (sub_a_sm == CAN_MON_STATE_IDLE) {
        if ((RAM_CAN_MON_ENABLE_14C3 & 0x20u) != 0u) {
            g_mon_b->state_a      = (g_mon_b->state_a & ~0xC0u) | 0x80u;
            g_mon_b->state_c      = (g_mon_b->state_c & ~0xC0u) | 0x80u;
            g_mon_b->tout_hi     &= ~0x02u;
            RAM_CAN_MON_B_OUT_14CB &= ~0x10u;
            g_mon_b->tmr_suba_ms       = CAN_MON_SLOT3_STEP_MS;
            g_mon_b->lim_suba_ms       = g_mon_b->cfg_suba_ms;
        }
    } else if (sub_a_sm == CAN_MON_STATE_ACTIVE) {
        if ((RAM_CAN_MON_ENABLE_14C3 & 0x20u) == 0u) {
            g_mon_b->state_c     &= ~0xC0u;
            g_mon_b->state_a      = (g_mon_b->state_a & ~0xC0u) | 0x40u;
            g_mon_b->tout_hi     &= ~0x02u;
            RAM_CAN_MON_B_OUT_14CB &= ~0x10u;
        } else {
            uint8_t a2 = (g_mon_b->state_c & 0xC0u) >> 6u;
            if (a2 == CAN_MON_STATE_IDLE) {
                if (g_mon_b->tmr_suba_out_ms < g_mon_b->lim_out_ms) {
                    g_mon_b->tmr_suba_out_ms += CAN_MON_SLOT3_STEP_MS;
                } else {
                    RAM_CAN_MON_B_OUT_14CB |= 0x10u;
                    g_mon_b->tmr_suba_out_ms   = 0u;
                    g_mon_b->lim_out_ms        = g_mon_b->cfg_out_deb_ms;
                }
            } else if (a2 == CAN_MON_STATE_ACTIVE) {
                bool cond = (RAM_SIG_140C < 4u) &&
                            ((RAM_CAN_SIG_122B != 0u) || ((RAM_CAN_SIG_120A & 0x40u) != 0u));
                if (cond) {
                    if (g_mon_b->tmr_suba_ms < g_mon_b->lim_suba_ms) {
                        g_mon_b->tmr_suba_ms += CAN_MON_SLOT3_STEP_MS;
                    } else {
                        g_mon_b->state_c  = (g_mon_b->state_c & ~0xC0u) | 0x40u;
                        g_mon_b->tout_hi |= 0x02u;
                        g_mon_b->tmr_suba_out_ms = 0u;
                        g_mon_b->lim_out_ms      = g_mon_b->cfg_out_deb_ms;
                        if (g_mon_b->tmr_suba_out_ms < g_mon_b->lim_out_ms) {
                            g_mon_b->tmr_suba_out_ms += CAN_MON_SLOT3_STEP_MS;
                        } else {
                            RAM_CAN_MON_B_OUT_14CB |= 0x10u;
                            g_mon_b->tmr_suba_out_ms   = 0u;
                            g_mon_b->lim_out_ms        = g_mon_b->cfg_out_deb_ms;
                        }
                    }
                } else {
                    g_mon_b->tmr_suba_ms = CAN_MON_SLOT3_STEP_MS;
                }
            } else {
                g_mon_b->state_c      = (g_mon_b->state_c & ~0xC0u) | 0x80u;
                g_mon_b->tout_hi     &= ~0x02u;
                RAM_CAN_MON_B_OUT_14CB &= ~0x10u;
                g_mon_b->tmr_suba_ms       = CAN_MON_SLOT3_STEP_MS;
                g_mon_b->lim_suba_ms       = g_mon_b->cfg_suba_ms;
            }
        }
    } else {
        g_mon_b->state_a      = (g_mon_b->state_a & ~0xC0u) | 0x40u;
        g_mon_b->tout_hi     &= ~0x02u;
        RAM_CAN_MON_B_OUT_14CB &= ~0x10u;
    }

    /* 6. Sub-SM B [0x5CAE:1:0] -> [0x5CAF:3:2] & 0x5CB1:02 / 0x14CB:10 (E6:B5A3..B69E) */
    sub_b_sm = g_mon_b->state_b & 0x03u;
    if (sub_b_sm == CAN_MON_STATE_IDLE) {
        if ((RAM_CAN_MON_ENABLE_14C3 & 0x20u) != 0u) {
            g_mon_b->state_b      = (g_mon_b->state_b & ~0x03u) | 0x02u;
            g_mon_b->state_c      = (g_mon_b->state_c & ~0x0Cu) | 0x08u;
            g_mon_b->tout_hi     &= ~0x02u;
            RAM_CAN_MON_B_OUT_14CB &= ~0x10u;
            g_mon_b->tmr_subb_ms       = 0u;
            g_mon_b->lim_subb_ms       = g_mon_b->cfg_subb_ms;
        }
    } else if (sub_b_sm == CAN_MON_STATE_ACTIVE) {
        if ((RAM_CAN_MON_ENABLE_14C3 & 0x20u) == 0u) {
            g_mon_b->state_c     &= ~0x0Cu;
            g_mon_b->state_b      = (g_mon_b->state_b & ~0x03u) | 0x01u;
            g_mon_b->tout_hi     &= ~0x02u;
            RAM_CAN_MON_B_OUT_14CB &= ~0x10u;
        } else {
            uint8_t b2 = (g_mon_b->state_c & 0x0Cu) >> 2u;
            if (b2 == CAN_MON_STATE_IDLE) {
                if (g_mon_b->tmr_subb_out_ms < g_mon_b->lim_out_ms) {
                    g_mon_b->tmr_subb_out_ms += CAN_MON_SLOT3_STEP_MS;
                } else {
                    RAM_CAN_MON_B_OUT_14CB |= 0x10u;
                    g_mon_b->tmr_subb_out_ms   = 0u;
                    g_mon_b->lim_out_ms        = g_mon_b->cfg_out_deb_ms;
                }
            } else if (b2 == CAN_MON_STATE_ACTIVE) {
                if (((RAM_CAN_SIG_120B & 0x02u) != 0u) && ((RAM_CAN_SIG_120A & 0x40u) != 0u)) {
                    if (g_mon_b->tmr_subb_ms < g_mon_b->lim_subb_ms) {
                        g_mon_b->tmr_subb_ms += CAN_MON_SLOT3_STEP_MS;
                    } else {
                        g_mon_b->state_c  = (g_mon_b->state_c & ~0x0Cu) | 0x04u;
                        g_mon_b->tout_hi |= 0x02u;
                        g_mon_b->tmr_subb_out_ms = 0u;
                        g_mon_b->lim_out_ms      = g_mon_b->cfg_out_deb_ms;
                        if (g_mon_b->tmr_subb_out_ms < g_mon_b->lim_out_ms) {
                            g_mon_b->tmr_subb_out_ms += CAN_MON_SLOT3_STEP_MS;
                        } else {
                            RAM_CAN_MON_B_OUT_14CB |= 0x10u;
                            g_mon_b->tmr_subb_out_ms   = 0u;
                            g_mon_b->lim_out_ms        = g_mon_b->cfg_out_deb_ms;
                        }
                    }
                } else {
                    g_mon_b->tmr_subb_ms = 0u;
                }
            } else {
                g_mon_b->state_c      = (g_mon_b->state_c & ~0x0Cu) | 0x08u;
                g_mon_b->tout_hi     &= ~0x02u;
                RAM_CAN_MON_B_OUT_14CB &= ~0x10u;
                g_mon_b->tmr_subb_ms       = 0u;
                g_mon_b->lim_subb_ms       = g_mon_b->cfg_subb_ms;
            }
        }
    } else {
        g_mon_b->state_b      = (g_mon_b->state_b & ~0x03u) | 0x01u;
        g_mon_b->tout_hi     &= ~0x02u;
        RAM_CAN_MON_B_OUT_14CB &= ~0x10u;
    }

    /* 7. Final TX output state [0x5CAE:3:2] -> CAN1 0x1316:20 & 0x3798 (E6:B69E..B721) */
    tx_sm = (g_mon_b->state_b & 0x0Cu) >> 2u;
    if (tx_sm == CAN_MON_STATE_IDLE) {
        bool any_flt = ((RAM_CAN_MON_ENABLE_14C3 & 0x20u) != 0u) &&
                       (((g_mon_b->tout_hi & 0x0Fu) != 0u) ||
                        ((RAM_CAN_MON_GATE_14C4 & 0x02u) != 0u) ||
                        ((g_mon_b->tout_lo & 0x40u) != 0u) ||
                        ((RAM_CAN_MON_B_OUT_14CB & 0x40u) != 0u));
        if (any_flt) {
            g_mon_b->state_b     = (g_mon_b->state_b & ~0x0Cu) | 0x08u;
            RAM_CAN_TX_FLAGS_1316 |= 0x20u;
            RAM_MON_B_EVT_3798     = 0xFFu;
        }
    } else if (tx_sm == CAN_MON_STATE_ACTIVE) {
        bool any_flt = ((g_mon_b->tout_hi & 0x0Fu) != 0u) ||
                       ((RAM_CAN_MON_GATE_14C4 & 0x02u) != 0u) ||
                       ((g_mon_b->tout_lo & 0x40u) != 0u) ||
                       ((RAM_CAN_MON_B_OUT_14CB & 0x40u) != 0u);
        if (!any_flt) {
            g_mon_b->state_b     = (g_mon_b->state_b & ~0x0Cu) | 0x04u;
            RAM_CAN_TX_FLAGS_1316 &= ~0x20u;
            RAM_MON_B_EVT_3798     = 0xFFu;
        }
    } else {
        g_mon_b->state_b     = (g_mon_b->state_b & ~0x0Cu) | 0x04u;
        RAM_CAN_TX_FLAGS_1316 &= ~0x20u;
        RAM_MON_B_EVT_3798     = 0xFFu;
    }
}

/**
 * @brief CAN RX Supervision Group B 20ms Periodic Tick (Slot 3, M69:can_rtc_speed).
 *        Original symbol: can_mon_b_tick @ 0x79B722 [E6:B722] (CONFIRMED).
 */
void can_mon_b_tick(void)
{
    if (g_mon_b->cal_reload != 0u) {
        g_mon_b->cfg_tmo_0_ms     = cal_14c095_read_u8(0x309Eu) * 100u;
        g_mon_b->cfg_tmo_3_ms     = cal_14c095_read_u8(0x30A0u) * 100u;
        g_mon_b->cfg_tmo_2_ms     = cal_14c095_read_u8(0x30A3u) * 100u;
        g_mon_b->cfg_tmo_1_ms     = cal_14c095_read_u8(0x30A5u) * 100u;
        g_mon_b->cfg_tmo_4_ms     = cal_14c095_read_u8(0x309Fu) * 100u;
        g_mon_b->cfg_tmo_6_ms     = cal_14c095_read_u8(0x30A2u) * 100u;
        g_mon_b->cfg_hold_ms      = cal_14c095_read_u8(0x3089u) * 100u;
        g_mon_b->cfg_308f_ms      = cal_14c095_read_u8(0x308Fu) * 20u;
        g_mon_b->cfg_3090_ms      = cal_14c095_read_u8(0x3090u) * 20u;
        g_mon_b->cfg_3091_ms      = cal_14c095_read_u8(0x3091u) * 20u;
        g_mon_b->cfg_suba_ms      = cal_14c095_read_u8(0x3092u) * 100u;
        g_mon_b->cfg_subb_ms      = cal_14c095_read_u8(0x3093u) * 100u;
        g_mon_b->cfg_flt_ms       = cal_14c095_scale_round_ms(0x308Cu, 0.2f);
        g_mon_b->cfg_act_ms       = cal_14c095_scale_round_ms(0x3088u, 0.1f);
        g_mon_b->cal_timeout_32_ms = cal_14c095_read_u8(0x302Du) * 10000uL;
        g_mon_b->cfg_308a_ms      = cal_14c095_read_u8(0x308Au) * 100u;
        g_mon_b->cfg_tmo_5_ms     = cal_14c095_read_u8(0x30A6u) * 100u;
        g_mon_b->cfg_out_deb_ms   = cal_14c095_read_u8(0x30B7u) * 100u;
    }
    can_mon_b_sm();
    g_mon_b->cal_reload = 0u;
}

/* ========================================================================== */
/* Section 3: CAN RX Supervision Group C (M68:can_rtc_speed, PPAGE 0xE6)      */
/* ========================================================================== */

/* Group C RAM state block: 0x5B99..0x5C30 (g_mon_c, can_mon_c_ram_t) */
static const can_mon_flag_cfg_t g_can_mon_c_flags[10] = {
    /* [0] CAN1 0x375D[0] -> 0x5C2C:01 */
    { &REG8(0x375Du), 0u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_f0_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->lim_f0_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->cfg_tmo_0_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tout_hi, 0x01u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_hold0_ms },
    /* [1] CAN1 0x375F[0] -> 0x5C2B:80 */
    { &REG8(0x375Fu), 0u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_f2_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->lim_f2_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->cfg_tmo_1_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tout_lo, 0x80u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_hold0_ms },
    /* [2] CAN1 0x3722[0] -> 0x5C2B:40 */
    { &REG8(0x3722u), 0u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_f3_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->lim_f3_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->cfg_tmo_2_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tout_lo, 0x40u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_hold0_ms },
    /* [3] CAN1 0x3761[0] -> 0x5C2C:08 */
    { &REG8(0x3761u), 0u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_f4_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->lim_f4_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->cfg_tmo_3_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tout_hi, 0x08u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_hold0_ms },
    /* [4] CAN1 0x3723[0] -> 0x5C2C:10 */
    { &REG8(0x3723u), 0u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_f5_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->lim_f5_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->cfg_tmo_5_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tout_hi, 0x10u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_hold0_ms },
    /* [5] CAN1 0x3760[0] -> 0x5C2C:80 */
    { &REG8(0x3760u), 0u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_f10_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->lim_f10_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->cfg_tmo_4_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tout_hi, 0x80u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_hold0_ms },
    /* [6] CAN1 0x3721[0] -> 0x5C2C:04 */
    { &REG8(0x3721u), 0u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_f6_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->lim_f6_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->cfg_tmo_6_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tout_hi, 0x04u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_hold0_ms },
    /* [7] CAN1 0x3729[3] -> 0x5C2B:10 */
    { &REG8(0x3729u), 3u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_f7_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->lim_f7_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->cfg_tmo_7_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tout_lo, 0x10u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_hold0_ms },
    /* [8] CAN1 0x375E[0] -> 0x5C2C:02 */
    { &REG8(0x375Eu), 0u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_f8_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->lim_f8_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->cfg_tmo_8_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tout_hi, 0x02u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_hold0_ms },
    /* [9] CAN1 0x3762[0] -> 0x5C2C:20 */
    { &REG8(0x3762u), 0u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_f9_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->lim_f9_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->cfg_tmo_9_ms,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tout_hi, 0x20u,
      &BCM_RAM_PTR(can_mon_c_ram_t, 0x5B99u)->tmr_out0_ms }
};

/**
 * @brief CAN RX Supervision Group C Initialization (M68:can_rtc_speed).
 *        Original symbol: can_mon_c_init @ 0x79A64C [E6:A64C] (CONFIRMED).
 */
void can_mon_c_init(uint8_t mode)
{
    (void)mode;
    /* CLRW [-0x7078, PC] clears *(uint16_t *)0x35D9 (global 0x0FF5D9) [CONFIRMED] */
    *BCM_RAM_PTR(uint16_t, REG16(0x35D9u)) = 0u;
    bcm_ram_zero(g_mon_c, 0x002Cu);
    bcm_ram_zero(&g_mon_c->lim_32_ms, 0x006Cu);
    g_mon_c->cal_reload = 1u;
    can_mon_c_fn_E6_9E2A();
}

/**
 * @brief CAN RX Supervision Group C 10-Flag Timeout Poller (M68:can_rtc_speed).
 *        Original symbol: can_mon_c_poll_flags @ 0x79954E [E6:954E] (CONFIRMED).
 */
void can_mon_c_poll_flags(void)
{
    uint8_t i;
    bool sub0_any;
    bool sub1_any;
    bool sub2_any;

    g_mon_c->tout_lo &= ~0xD0u;
    g_mon_c->tout_hi &= ~0xBFu;

    /* Reset timers & reload limits on transition into monitoring [CONFIRMED E6:9556..95DA] */
    g_mon_c->tmr_f0_ms  = 0u; g_mon_c->lim_f0_ms  = g_mon_c->cfg_tmo_0_ms;
    g_mon_c->tmr_f8_ms  = 0u; g_mon_c->lim_f8_ms  = g_mon_c->cfg_tmo_8_ms;
    g_mon_c->tmr_f2_ms  = 0u; g_mon_c->lim_f2_ms  = g_mon_c->cfg_tmo_1_ms;
    g_mon_c->tmr_f3_ms  = 0u; g_mon_c->lim_f3_ms  = g_mon_c->cfg_tmo_2_ms;
    g_mon_c->tmr_f4_ms  = 0u; g_mon_c->lim_f4_ms  = g_mon_c->cfg_tmo_3_ms;
    g_mon_c->tmr_f6_ms  = 0u; g_mon_c->lim_f6_ms  = g_mon_c->cfg_tmo_6_ms;
    g_mon_c->tmr_f7_ms  = 0u; g_mon_c->lim_f7_ms  = g_mon_c->cfg_tmo_7_ms;
    g_mon_c->tmr_f10_ms = 0u; g_mon_c->lim_f10_ms = g_mon_c->cfg_tmo_4_ms;
    g_mon_c->tmr_f5_ms  = 0u; g_mon_c->lim_f5_ms  = g_mon_c->cfg_tmo_5_ms;
    g_mon_c->tmr_f9_ms  = 0u; g_mon_c->lim_f9_ms  = g_mon_c->cfg_tmo_9_ms;
    g_mon_c->tmr_hold0_ms = 0u;
    g_mon_c->tmr_hold1_ms = 0u;
    g_mon_c->tmr_hold2_ms = 0u;
    g_mon_c->lim_hold_ms  = g_mon_c->cfg_hold_ms;
    g_mon_c->tmr_out0_ms  = 0u;
    g_mon_c->tmr_out1_ms  = 0u;
    g_mon_c->tmr_out2_ms  = 0u;
    g_mon_c->lim_out_ms   = g_mon_c->cfg_out_deb_ms;

    for (i = 0u; i < 10u; ++i) {
        const can_mon_flag_cfg_t *cfg = &g_can_mon_c_flags[i];
        can_mon_poll_single_flag(cfg->rx_flag_byte,
                                 cfg->bit_idx,
                                 cfg->tmr_ms,
                                 cfg->lim_ms,
                                 *cfg->reload_ms,
                                 cfg->out_byte,
                                 cfg->out_mask,
                                 cfg->clr_on_to_ms);
    }

    sub0_any = ((g_mon_c->tout_hi & 0x9Du) != 0u) || ((g_mon_c->tout_lo & 0xC0u) != 0u);
    sub1_any = ((g_mon_c->tout_lo & 0x10u) != 0u) || ((g_mon_c->tout_hi & 0x02u) != 0u);
    sub2_any = ((g_mon_c->tout_hi & 0x20u) != 0u);

    can_mon_update_latch_hold(sub0_any, &g_mon_c->latch, 0x02u,
                              &g_mon_c->tmr_hold0_ms, &g_mon_c->lim_hold_ms, g_mon_c->cfg_hold_ms);
    can_mon_update_latch_hold(sub1_any, &g_mon_c->tout_lo, 0x08u,
                              &g_mon_c->tmr_hold1_ms, &g_mon_c->lim_hold_ms, g_mon_c->cfg_hold_ms);
    can_mon_update_latch_hold(sub2_any, &g_mon_c->latch, 0x01u,
                              &g_mon_c->tmr_hold2_ms, &g_mon_c->lim_hold_ms, g_mon_c->cfg_hold_ms);

    can_mon_debounce_out_bit((g_mon_c->latch & 0x02u) != 0u,
                             &RAM_CAN_MON_C_OUT1_14CD, 0x10u, &RAM_MON_C_EVT0_3828,
                             &g_mon_c->tmr_out0_ms, &g_mon_c->lim_out_ms, g_mon_c->cfg_out_deb_ms);
    can_mon_debounce_out_bit((g_mon_c->tout_lo & 0x08u) != 0u,
                             &RAM_CAN_MON_C_OUT1_14CD, 0x20u, &RAM_MON_C_EVT1_3829,
                             &g_mon_c->tmr_out1_ms, &g_mon_c->lim_out_ms, g_mon_c->cfg_out_deb_ms);
    can_mon_debounce_out_bit((g_mon_c->latch & 0x01u) != 0u,
                             &RAM_CAN_MON_C_OUT1_14CD, 0x40u, &RAM_MON_C_EVT2_382A,
                             &g_mon_c->tmr_out2_ms, &g_mon_c->lim_out_ms, g_mon_c->cfg_out_deb_ms);
}

/**
 * @brief CAN RX Group C missing-message & DID 40A7 (0x160B) state machine.
 *        Original symbol: can_mon_c_sm @ 0x799EF9 [E6:9EF9] (CONFIRMED).
 */
void can_mon_c_sm(void)
{
    uint8_t poll_sm;
    uint8_t sub2_sm;
    uint8_t sw1_sm;
    uint8_t sw2_sm;
    uint8_t tx_sm;
    bool    dtc_c_lat;

    if ((g_mon_c->init_gate & 0x02u) == 0u) {
        g_mon_c->init_gate |= 0x02u;
        can_mon_c_fn_E6_9154();
        return;
    }

    can_mon_c_fn_E6_9295();

    /* 1. Polling master state [0x5C2A:3:2] */
    poll_sm = (g_mon_c->state_c & 0x0Cu) >> 2u;
    if (poll_sm == CAN_MON_STATE_IDLE) {
        if ((g_mon_c->tout_hi & 0x40u) != 0u) {
            g_mon_c->state_c = (g_mon_c->state_c & ~0x0Cu) | 0x08u;
            can_mon_c_poll_flags();
        }
    } else if (poll_sm == CAN_MON_STATE_ACTIVE) {
        can_mon_c_fn_E6_99EE();
    } else {
        g_mon_c->state_c       = (g_mon_c->state_c & ~0x0Cu) | 0x04u;
        RAM_CAN_MON_C_OUT1_14CD &= ~0x70u;
        RAM_MON_C_EVT0_3828      = 0xFFu;
        RAM_MON_C_EVT1_3829      = 0xFFu;
        RAM_MON_C_EVT2_382A      = 0xFFu;
        g_mon_c->latch        &= ~0x03u;
        g_mon_c->tout_lo      &= ~0x08u;
    }

    can_mon_c_fn_E6_9316();
    can_mon_c_fn_E6_93F9();

    /* 2. Sub-SM [0x5C2A:7:6] -> [0x5C28:5:4] -> 0x14CE:02 / 0x382D (E6:9F62..A0A6) */
    sub2_sm = (g_mon_c->state_c & 0xC0u) >> 6u;
    if (sub2_sm == CAN_MON_STATE_IDLE) {
        if ((g_mon_c->tout_hi & 0x40u) != 0u) {
            g_mon_c->state_c       = (g_mon_c->state_c & ~0xC0u) | 0x80u;
            g_mon_c->state_a       = (g_mon_c->state_a & ~0x30u) | 0x20u;
            g_mon_c->latch        &= ~0x08u;
            RAM_CAN_MON_C_OUT2_14CE &= ~0x02u;
            RAM_MON_C_EVT4_382D      = 0xFFu;
            g_mon_c->tmr_sub1_ms        = 0u;
            g_mon_c->lim_sub1_ms        = g_mon_c->cfg_sub1_ms;
        }
    } else if (sub2_sm == CAN_MON_STATE_ACTIVE) {
        if ((g_mon_c->tout_hi & 0x40u) == 0u) {
            RAM_CAN_MON_C_OUT2_14CE &= ~0x02u;
            RAM_MON_C_EVT4_382D      = 0xFFu;
            g_mon_c->state_a      &= ~0x30u;
            g_mon_c->state_c       = (g_mon_c->state_c & ~0xC0u) | 0x40u;
            g_mon_c->latch        &= ~0x08u;
        } else {
            uint8_t inner = (g_mon_c->state_a & 0x30u) >> 4u;
            if (inner == CAN_MON_STATE_IDLE) {
                if ((RAM_CAN_MON_C_OUT2_14CE & 0x02u) == 0u) {
                    if (g_mon_c->tmr_14ce02_ms < g_mon_c->lim_out_ms) {
                        g_mon_c->tmr_14ce02_ms += CAN_MON_SLOT3_STEP_MS;
                    } else {
                        RAM_CAN_MON_C_OUT2_14CE |= 0x02u;
                        RAM_MON_C_EVT4_382D      = 0xFFu;
                        g_mon_c->tmr_14ce02_ms      = 0u;
                        g_mon_c->lim_out_ms         = g_mon_c->cfg_out_deb_ms;
                    }
                }
            } else if (inner == CAN_MON_STATE_ACTIVE) {
                bool cond = ((RAM_CAN_SIG_120E & 0x20u) != 0u) &&
                            ((RAM_CAN_SIG_1297 != 0u) ||
                             ((RAM_CAN_SIG_120E & 0x40u) != 0u) ||
                             ((RAM_CAN_SIG_120E & 0x80u) != 0u) ||
                             (RAM_CAN_SIG_129B != 0u));
                if (cond) {
                    if (g_mon_c->tmr_sub1_ms < g_mon_c->lim_sub1_ms) {
                        g_mon_c->tmr_sub1_ms += CAN_MON_SLOT3_STEP_MS;
                    } else {
                        g_mon_c->state_a = (g_mon_c->state_a & ~0x30u) | 0x10u;
                        g_mon_c->latch  |= 0x08u;
                        g_mon_c->tmr_14ce02_ms = 0u;
                        g_mon_c->lim_out_ms    = g_mon_c->cfg_out_deb_ms;
                        if ((RAM_CAN_MON_C_OUT2_14CE & 0x02u) == 0u) {
                            if (g_mon_c->tmr_14ce02_ms < g_mon_c->lim_out_ms) {
                                g_mon_c->tmr_14ce02_ms += CAN_MON_SLOT3_STEP_MS;
                            } else {
                                RAM_CAN_MON_C_OUT2_14CE |= 0x02u;
                                RAM_MON_C_EVT4_382D      = 0xFFu;
                                g_mon_c->tmr_14ce02_ms      = 0u;
                                g_mon_c->lim_out_ms         = g_mon_c->cfg_out_deb_ms;
                            }
                        }
                    }
                } else {
                    g_mon_c->tmr_sub1_ms = 0u;
                }
            } else {
                g_mon_c->state_a       = (g_mon_c->state_a & ~0x30u) | 0x20u;
                g_mon_c->latch        &= ~0x08u;
                RAM_CAN_MON_C_OUT2_14CE &= ~0x02u;
                RAM_MON_C_EVT4_382D      = 0xFFu;
                g_mon_c->tmr_sub1_ms        = 0u;
                g_mon_c->lim_sub1_ms        = g_mon_c->cfg_sub1_ms;
            }
        }
    } else {
        g_mon_c->state_c = (g_mon_c->state_c & ~0xC0u) | 0x40u;
        g_mon_c->latch  &= ~0x08u;
    }

    /* 3. Switch-1 [0x5C29:3:2] -> [0x5C2A:5:4] & 0x14CE:01 / 0x382C (E6:A0B5) */
    sw1_sm = (g_mon_c->state_b & 0x0Cu) >> 2u;
    if (sw1_sm == CAN_MON_STATE_IDLE) {
        if ((g_mon_c->tout_hi & 0x40u) != 0u) {
            g_mon_c->state_b |= 0x0Cu;
            g_mon_c->tout_lo &= ~0x04u;
            g_mon_c->state_c  = (g_mon_c->state_c & ~0x30u) | 0x10u;
            g_mon_c->tmr_sw1_ms    = 0u;
            g_mon_c->lim_sw1_ms    = g_mon_c->cfg_3276_ms;
        } else {
            goto sw1_default_c;
        }
    } else if (sw1_sm == CAN_MON_STATE_ACTIVE) {
        if ((g_mon_c->tout_hi & 0x40u) != 0u) {
            if ((RAM_CAN_MON_C_OUT2_14CE & 0x01u) == 0u) {
                if (g_mon_c->tmr_14ce01_ms < g_mon_c->lim_out_ms) {
                    g_mon_c->tmr_14ce01_ms += CAN_MON_SLOT3_STEP_MS;
                } else {
                    RAM_CAN_MON_C_OUT2_14CE |= 0x01u;
                    RAM_MON_C_EVT3_382C      = 0xFFu;
                    g_mon_c->tmr_14ce01_ms      = 0u;
                    g_mon_c->lim_out_ms         = g_mon_c->cfg_out_deb_ms;
                }
            }
        } else {
            goto sw1_default_c;
        }
    } else if (sw1_sm == CAN_MON_STATE_FAULT_LATCH) {
        if ((g_mon_c->tout_hi & 0x40u) == 0u) {
            g_mon_c->state_c &= ~0x30u;
            goto sw1_default_c;
        }
        if (g_mon_c->tmr_sw1_ms < g_mon_c->lim_sw1_ms) {
            uint8_t in_sub = (g_mon_c->state_c & 0x30u) >> 4u;
            g_mon_c->tmr_sw1_ms += CAN_MON_SLOT3_STEP_MS;
            if (in_sub == CAN_MON_STATE_IDLE) {
                if (RAM_CAN_SIG_129A == 0xAAu) {
                    g_mon_c->state_c = (g_mon_c->state_c & ~0x30u) | 0x20u;
                    g_mon_c->tmr_sw1_ms   = 0u;
                    g_mon_c->lim_sw1_ms   = g_mon_c->cfg_3277_ms;
                }
            } else if (in_sub == CAN_MON_STATE_ACTIVE) {
                if (RAM_CAN_SIG_129A == 0x55u) {
                    g_mon_c->state_c = (g_mon_c->state_c & ~0x30u) | 0x10u;
                    g_mon_c->tmr_sw1_ms   = 0u;
                    g_mon_c->lim_sw1_ms   = g_mon_c->cfg_3276_ms;
                }
            } else {
                g_mon_c->state_c = (g_mon_c->state_c & ~0x30u) | 0x10u;
                g_mon_c->tmr_sw1_ms   = 0u;
                g_mon_c->lim_sw1_ms   = g_mon_c->cfg_3276_ms;
            }
        } else {
            g_mon_c->state_c &= ~0x30u;
            g_mon_c->state_b  = (g_mon_c->state_b & ~0x0Cu) | 0x08u;
            g_mon_c->tout_lo |= 0x04u;
            g_mon_c->tmr_14ce01_ms = 0u;
            g_mon_c->lim_out_ms    = g_mon_c->cfg_out_deb_ms;
            if ((RAM_CAN_MON_C_OUT2_14CE & 0x01u) == 0u) {
                if (g_mon_c->tmr_14ce01_ms < g_mon_c->lim_out_ms) {
                    g_mon_c->tmr_14ce01_ms += CAN_MON_SLOT3_STEP_MS;
                } else {
                    RAM_CAN_MON_C_OUT2_14CE |= 0x01u;
                    RAM_MON_C_EVT3_382C      = 0xFFu;
                    g_mon_c->tmr_14ce01_ms      = 0u;
                    g_mon_c->lim_out_ms         = g_mon_c->cfg_out_deb_ms;
                }
            }
        }
    } else {
sw1_default_c:
        g_mon_c->state_b       = (g_mon_c->state_b & ~0x0Cu) | 0x04u;
        RAM_CAN_MON_C_OUT2_14CE &= ~0x01u;
        RAM_MON_C_EVT3_382C      = 0xFFu;
        g_mon_c->tout_lo      &= ~0x04u;
    }

    /* 4. Group C DTC mirror & runtime timer (E6:A1A7..A1FE) */
    dtc_c_lat = (sys_core_helper_9c17(0u, &RAM_DTC_CHG_C_384B) != 0u) ||
                ((RAM_DTC_MIRROR_14EB & 0x80u) != 0u);
    if (!dtc_c_lat) {
        can_mon_clear_nvm_on_heal(&RAM_NVM_DID40A7_GRP_C);
    }

    if ((g_mon_c->latch & 0x40u) == 0u) {
        if (RAM_PWR_MODE_1310 == 7u) {
            if (g_mon_c->run_tmr_32_ms >= g_mon_c->lim_32_ms) {
                g_mon_c->latch |= 0x40u;
                g_mon_c->run_tmr_32_ms = 0u;
            } else {
                g_mon_c->run_tmr_32_ms += CAN_MON_SLOT3_STEP_MS;
            }
        } else {
            g_mon_c->run_tmr_32_ms = 0u;
        }
    }

    /* 5. Switch-2 DID 40A7 / 0x160B state machine [0x5C2A:1:0] (E6:A20B) */
    sw2_sm = g_mon_c->state_c & 0x03u;
    if (sw2_sm == CAN_MON_STATE_IDLE) {
        bool lat = (sys_core_helper_9c17(0u, &RAM_DTC_CHG_C_384B) != 0u) ||
                   ((RAM_DTC_MIRROR_14EB & 0x80u) != 0u);
        if (lat) {
            goto sw2_latch_fault_c;
        }
        if ((g_mon_c->tout_hi & 0x40u) != 0u) {
            g_mon_c->state_c  = (g_mon_c->state_c & ~0x03u) | 0x02u;
            g_mon_c->state_b  = (g_mon_c->state_b & ~0x03u) | 0x02u;
            g_mon_c->latch   &= ~0x04u;
            g_mon_c->tmr_sw2_ms    = 0u;
            g_mon_c->lim_sw2_ms    = g_mon_c->cfg_327b_ms;
        }
        goto after_sw2_c;
    } else if (sw2_sm == CAN_MON_STATE_ACTIVE) {
        bool lat = (sys_core_helper_9c17(0u, &RAM_DTC_CHG_C_384B) != 0u) ||
                   ((RAM_DTC_MIRROR_14EB & 0x80u) != 0u);
        if (lat) {
            g_mon_c->state_b      &= ~0x03u;
sw2_latch_fault_c:
            g_mon_c->state_c      |= 0x03u;
            RAM_CAN_MON_C_OUT2_14CE |= 0x04u;
            RAM_MON_C_EVT5_382E      = 0xFFu;
            goto after_sw2_c;
        }
        if ((RAM_PWR_MODE_1310 != 7u) && ((g_mon_c->latch & 0x40u) != 0u)) {
            can_mon_update_nvm_counter(&RAM_NVM_DID40A7_GRP_C,
                                       (g_mon_c->latch & 0x04u) != 0u,
                                       0x3275u, 0x327Au);
            g_mon_c->latch &= ~0x40u;
            if (RAM_NVM_DID40A7_GRP_C == 0xFFu) {
                g_mon_c->state_b      &= ~0x03u;
                g_mon_c->state_c      |= 0x03u;
                RAM_CAN_MON_C_OUT2_14CE |= 0x04u;
                RAM_MON_C_EVT5_382E      = 0xFFu;
                goto after_sw2_c;
            }
        }
        if ((RAM_PWR_MODE_1310 == 7u) && (RAM_PWR_SUBMODE_1311 == 3u)) {
            uint8_t sw2_in = g_mon_c->state_b & 0x03u;
            if (sw2_in == CAN_MON_STATE_IDLE) {
                goto after_sw2_c;
            } else if (sw2_in == CAN_MON_STATE_ACTIVE) {
                if (((RAM_CAN_TX_FLAGS_131B & 0x08u) != 0u) ||
                    ((RAM_CAN_SIG_120E & 0x20u) != 0u)) {
                    if (g_mon_c->tmr_sw2_ms < g_mon_c->lim_sw2_ms) {
                        g_mon_c->tmr_sw2_ms += CAN_MON_SLOT3_STEP_MS;
                    } else {
                        g_mon_c->state_b = (g_mon_c->state_b & ~0x03u) | 0x01u;
                        g_mon_c->latch  |= 0x04u;
                    }
                } else {
                    g_mon_c->tmr_sw2_ms = 0u;
                }
                goto after_sw2_c;
            } else {
                g_mon_c->state_b  = (g_mon_c->state_b & ~0x03u) | 0x02u;
                g_mon_c->latch   &= ~0x04u;
                g_mon_c->tmr_sw2_ms    = 0u;
                g_mon_c->lim_sw2_ms    = g_mon_c->cfg_327b_ms;
                goto after_sw2_c;
            }
        } else {
            g_mon_c->state_b &= ~0x03u;
            goto sw2_rearm_idle_c;
        }
    } else if (sw2_sm == CAN_MON_STATE_FAULT_LATCH) {
        bool lat = (sys_core_helper_9c17(0u, &RAM_DTC_CHG_C_384B) != 0u) ||
                   ((RAM_DTC_MIRROR_14EB & 0x80u) != 0u);
        if (lat) {
            goto after_sw2_c;
        }
    }

    if (RAM_NVM_DID40A7_GRP_C != 0u) {
        RAM_NVM_DIRTY_46C4 |= 0x02u;
    }
    RAM_NVM_DID40A7_GRP_C = 0u;
sw2_rearm_idle_c:
    RAM_CAN_MON_C_OUT2_14CE &= ~0x04u;
    RAM_MON_C_EVT5_382E      = 0xFFu;
    g_mon_c->state_c       = (g_mon_c->state_c & ~0x03u) | 0x01u;

after_sw2_c:
    /* 6. Final TX output state [0x5C28:1:0] -> CAN1 0x131B:0C (E6:A3A6..A47B) */
    tx_sm = g_mon_c->state_a & 0x03u;
    if (tx_sm == CAN_MON_STATE_IDLE) {
        bool any_flt = ((g_mon_c->latch & 0x3Bu) != 0u) ||
                       ((g_mon_c->tout_lo & 0x0Cu) != 0u) ||
                       ((RAM_CAN_MON_C_OUT2_14CE & 0x04u) != 0u);
        if (any_flt) {
            g_mon_c->state_a    = (g_mon_c->state_a & ~0x03u) | 0x02u;
            RAM_CAN_TX_FLAGS_131B |= 0x08u;
            g_mon_c->tmr_131b04_ms   = 0u;
            g_mon_c->lim_out_ms      = g_mon_c->cfg_out_deb_ms;
            if ((RAM_PWR_MODE_1310 == 7u) && (RAM_PWR_SUBMODE_1311 == 3u)) {
                if (g_mon_c->tmr_131b04_ms < g_mon_c->lim_out_ms) {
                    g_mon_c->tmr_131b04_ms += CAN_MON_SLOT3_STEP_MS;
                } else {
                    RAM_CAN_TX_FLAGS_131B |= 0x04u;
                    g_mon_c->tmr_131b04_ms    = 0u;
                    g_mon_c->lim_out_ms       = g_mon_c->cfg_out_deb_ms;
                }
            }
        }
    } else if (tx_sm == CAN_MON_STATE_ACTIVE) {
        bool any_flt = ((g_mon_c->latch & 0x3Bu) != 0u) ||
                       ((g_mon_c->tout_lo & 0x0Cu) != 0u) ||
                       ((RAM_CAN_MON_C_OUT2_14CE & 0x04u) != 0u);
        if (!any_flt) {
            g_mon_c->state_a     = (g_mon_c->state_a & ~0x03u) | 0x01u;
            RAM_CAN_TX_FLAGS_131B &= ~0x0Cu;
        } else if ((RAM_PWR_MODE_1310 == 7u) && (RAM_PWR_SUBMODE_1311 == 3u)) {
            if (g_mon_c->tmr_131b04_ms < g_mon_c->lim_out_ms) {
                g_mon_c->tmr_131b04_ms += CAN_MON_SLOT3_STEP_MS;
            } else {
                RAM_CAN_TX_FLAGS_131B |= 0x04u;
                g_mon_c->tmr_131b04_ms    = 0u;
                g_mon_c->lim_out_ms       = g_mon_c->cfg_out_deb_ms;
            }
        }
    } else {
        g_mon_c->state_a     = (g_mon_c->state_a & ~0x03u) | 0x01u;
        RAM_CAN_TX_FLAGS_131B &= ~0x0Cu;
    }
}

/**
 * @brief CAN RX Supervision Group C 20ms Periodic Tick (Slot 3, M68:can_rtc_speed).
 *        Original symbol: can_mon_c_tick @ 0x79A47C [E6:A47C] (CONFIRMED).
 */
void can_mon_c_tick(void)
{
    if (g_mon_c->cal_reload != 0u) {
        uint8_t c3276 = cal_14c095_read_u8(0x3276u);
        uint8_t c3277 = cal_14c095_read_u8(0x3277u);
        uint8_t min32 = (c3276 <= c3277) ? c3276 : c3277;

        g_mon_c->cfg_tmo_0_ms      = cal_14c095_read_u8(0x3268u) * 100u;
        g_mon_c->cfg_tmo_8_ms      = cal_14c095_read_u8(0x3269u) * 100u;
        g_mon_c->cfg_tmo_1_ms      = cal_14c095_read_u8(0x326Au) * 100u;
        g_mon_c->cfg_tmo_2_ms      = cal_14c095_read_u8(0x326Bu) * 100u;
        g_mon_c->cfg_tmo_3_ms      = cal_14c095_read_u8(0x326Cu) * 100u;
        g_mon_c->cfg_tmo_5_ms      = cal_14c095_read_u8(0x326Du) * 100u;
        g_mon_c->cfg_tmo_9_ms      = cal_14c095_read_u8(0x326Eu) * 100u;
        g_mon_c->cfg_tmo_6_ms      = cal_14c095_read_u8(0x326Fu) * 100u;
        g_mon_c->cfg_tmo_4_ms      = cal_14c095_read_u8(0x3270u) * 100u;
        g_mon_c->cfg_tmo_7_ms      = cal_14c095_read_u8(0x309Fu) * 100u;
        g_mon_c->cfg_3271_ms       = cal_14c095_scale_round_ms(0x3271u, 0.1f);
        g_mon_c->cfg_hold_ms       = cal_14c095_scale_round_ms(0x3274u, 0.2f);
        g_mon_c->cfg_3273_ms       = cal_14c095_scale_round_ms(0x3273u, 0.1f);
        g_mon_c->cfg_327b_ms       = cal_14c095_scale_round_ms(0x327Bu, 0.1f);
        g_mon_c->cal_timeout_32_ms = cal_14c095_read_u8(0x302Du) * 10000uL;
        g_mon_c->cfg_3279_ms       = cal_14c095_read_u8(0x3279u) * 100u;
        g_mon_c->cfg_sub1_ms       = cal_14c095_read_u8(0x3272u) * 20u;
        g_mon_c->cfg_min_3276_77_ms = min32 * 100u;
        g_mon_c->cfg_3276_ms       = c3276 * 100u;
        g_mon_c->cfg_3277_ms       = c3277 * 100u;
        g_mon_c->cfg_out_deb_ms    = cal_14c095_read_u8(0x3262u) * 100u;
    }
    can_mon_c_sm();
    g_mon_c->cal_reload = 0u;
}

/* ========================================================================== */
/* Section 4: Dual Redundant CAN Counter/Checksum Monitor (M30, PPAGE D7/D8/DB)*/
/* ========================================================================== */

/* Redundant monitor RAM state block: 0x6C0E..0x6C3F (g_rmon, g_rmon_ch_a, g_rmon_ch_b, g_rmon_cnt) */

/**
 * @brief Helper for M30 +2 (max 10, set fault bit >= 5) / -1 (min 0, clear bit == 0). [CONFIRMED]
 */
static void rmon_update_fault_counter(bool ok,
                                      volatile uint8_t *cnt,
                                      volatile uint8_t *flag_byte,
                                      uint8_t fault_mask)
{
    uint8_t cur = *cnt;
    if (ok) {
        cur = (cur >= 1u) ? cur - 1u : 0u;
        *cnt = cur;
        if (cur == 0u) {
            *flag_byte &= ~fault_mask;
        }
    } else {
        cur = ((10u - cur) <= 2u) ? 10u : cur + 2u;
        *cnt = cur;
        if (cur >= 5u) {
            *flag_byte |= fault_mask;
        }
    }
}

/**
 * @brief Verify Ford 0xFF frame checksum for one redundant channel tuple. [CONFIRMED D8:BC3A/BCBD]
 */
static bool rmon_verify_checksum(uint8_t roll_cnt,
                                 uint8_t sampled_byte,
                                 uint8_t byte1,
                                 uint8_t byte0,
                                 uint8_t chksum_byte)
{
    uint8_t  t   = (roll_cnt << 2u) + sampled_byte;
    uint8_t  sum = (t << 2u) + byte1 + byte0;
    return (0u + sum + chksum_byte) == 0x00FFu;
}

/**
 * @brief Verify 4-bit rolling counter step is 1..3 (modulo 16). [CONFIRMED D8:BD3E/BDB8]
 */
static bool rmon_verify_roll_cnt(uint8_t prev, uint8_t cur)
{
    uint8_t delta;
    if (prev > cur) {
        delta = (cur + 0x10u) - prev;
    } else {
        delta = cur - prev;
    }
    return (delta >= 1u) && (delta <= 3u);
}

/**
 * @brief Evaluate channel A/B checksum + rolling-counter checks (shared by eval_channels and run).
 *        [CONFIRMED D8:BC35..BE22 and D7:82D2..849C]
 */
static void rmon_eval_chk_a(void)
{
    if ((g_rmon->flags_6c3d & 0x04u) != 0u) {
        bool chk_ok = rmon_verify_checksum(g_rmon_ch_a->rolling_cnt, g_rmon->samp_121a,
                                           g_rmon_ch_a->speed_b1, g_rmon_ch_a->speed_b0,
                                           g_rmon_ch_a->checksum);
        if (chk_ok) {
            RAM_RMON_DTC_FLAGS_14D3 |= 0x80u;
        } else {
            RAM_RMON_DTC_FLAGS_14D3 &= ~0x80u;
        }
        rmon_update_fault_counter(chk_ok, &g_rmon_cnt->chk_a_cnt, &g_rmon->state_b, 0x20u);
    }
    if ((g_rmon->state_b & 0x20u) == 0u) {
        g_rmon->flags_6c3d |= 0x40u;
    }
}

static void rmon_eval_chk_b(void)
{
    if ((g_rmon->flags_6c3d & 0x08u) != 0u) {
        bool chk_ok = rmon_verify_checksum(g_rmon_ch_b->rolling_cnt, g_rmon->samp_1221,
                                           g_rmon_ch_b->speed_b1, g_rmon_ch_b->speed_b0,
                                           g_rmon_ch_b->checksum);
        if (chk_ok) {
            RAM_RMON_DTC_FLAGS_14D3 |= 0x40u;
        } else {
            RAM_RMON_DTC_FLAGS_14D3 &= ~0x40u;
        }
        rmon_update_fault_counter(chk_ok, &g_rmon_cnt->chk_b_cnt, &g_rmon->state_b, 0x80u);
    }
    if ((g_rmon->state_b & 0x80u) == 0u) {
        g_rmon->flags_6c3d |= 0x20u;
    }
}

static void rmon_eval_roll_a(void)
{
    if ((g_rmon->flags_6c3d & 0x04u) != 0u) {
        bool roll_ok = rmon_verify_roll_cnt(g_rmon->prev_cnt_a, g_rmon_ch_a->rolling_cnt);
        rmon_update_fault_counter(roll_ok, &g_rmon_cnt->roll_a_cnt, &g_rmon->state_b, 0x10u);
        g_rmon->prev_cnt_a = g_rmon_ch_a->rolling_cnt;
    }
    if ((g_rmon->state_b & 0x10u) == 0u) {
        g_rmon->flags_6c3e |= 0x02u;
    }
}

static void rmon_eval_roll_b(void)
{
    if ((g_rmon->flags_6c3d & 0x08u) != 0u) {
        bool roll_ok = rmon_verify_roll_cnt(g_rmon->prev_cnt_b, g_rmon_ch_b->rolling_cnt);
        rmon_update_fault_counter(roll_ok, &g_rmon_cnt->roll_b_cnt, &g_rmon->state_b, 0x40u);
        g_rmon->prev_cnt_b = g_rmon_ch_b->rolling_cnt;
    }
    if ((g_rmon->state_b & 0x40u) == 0u) {
        g_rmon->flags_6c3e |= 0x01u;
    }
}

/**
 * @brief Shift 4-sample RX presence history bits in 0x6C3C/0x6C3D and update 0x14C2:04 ESCL gate.
 *        [CONFIRMED D8:BE36..BEEE and D7:8514..85CC]
 */
static void rmon_update_escl_gate_and_history(bool mode_ok)
{
    bool gate_ok = mode_ok &&
                   ((g_rmon->flags_6c3d & 0x80u) != 0u) &&
                   (g_rmon->flag_c_ok != 0u) &&
                   ((g_rmon->flags_6c3d & 0x40u) != 0u) &&
                   ((g_rmon->flags_6c3d & 0x20u) != 0u) &&
                   ((g_rmon->flags_6c3e & 0x02u) != 0u) &&
                   ((g_rmon->flags_6c3e & 0x01u) != 0u) &&
                   ((g_rmon->flags_6c3d & 0x10u) != 0u);
    if (gate_ok) {
        RAM_ESCL_GATE_14C2 |= 0x04u;
    } else {
        RAM_ESCL_GATE_14C2 &= ~0x04u;
    }

    /* Shift Channel A 4-bit RX history: 6C3D:04 -> 6C3D:01 -> 6C3C:40 -> 6C3C:10 */
    g_rmon->hist_flags  = (g_rmon->hist_flags & 0x40u) ? (g_rmon->hist_flags | 0x10u) : g_rmon->hist_flags & ~0x10u;
    g_rmon->hist_flags  = (g_rmon->flags_6c3d & 0x01u) ? (g_rmon->hist_flags | 0x40u) : g_rmon->hist_flags & ~0x40u;
    g_rmon->flags_6c3d = (g_rmon->flags_6c3d & 0x04u) ? (g_rmon->flags_6c3d | 0x01u) : g_rmon->flags_6c3d & ~0x01u;

    /* Shift Channel B 4-bit RX history: 6C3D:08 -> 6C3D:02 -> 6C3C:80 -> 6C3C:20 */
    g_rmon->hist_flags  = (g_rmon->hist_flags & 0x80u) ? (g_rmon->hist_flags | 0x20u) : g_rmon->hist_flags & ~0x20u;
    g_rmon->hist_flags  = (g_rmon->flags_6c3d & 0x02u) ? (g_rmon->hist_flags | 0x80u) : g_rmon->hist_flags & ~0x80u;
    g_rmon->flags_6c3d = (g_rmon->flags_6c3d & 0x08u) ? (g_rmon->flags_6c3d | 0x02u) : g_rmon->flags_6c3d & ~0x02u;

    /* Shift Channel C 4-bit RX history: 6C3C:01 -> 6C3C:02 -> 6C3C:04 -> 6C3C:08 */
    g_rmon->hist_flags  = (g_rmon->hist_flags & 0x04u) ? (g_rmon->hist_flags | 0x08u) : g_rmon->hist_flags & ~0x08u;
    g_rmon->hist_flags  = (g_rmon->hist_flags & 0x02u) ? (g_rmon->hist_flags | 0x04u) : g_rmon->hist_flags & ~0x04u;
    g_rmon->hist_flags  = (g_rmon->hist_flags & 0x01u) ? (g_rmon->hist_flags | 0x02u) : g_rmon->hist_flags & ~0x02u;
}

/**
 * @brief Redundant CAN Monitor State Reset (M30:can_rtc_speed).
 *        Original symbol: can_redundant_mon_reset @ 0x763F74 [D8:BF74] (CONFIRMED).
 */
void can_redundant_mon_reset(void)
{
    bcm_ram_zero(g_rmon, 0x0032u);
    RAM_ESCL_GATE_14C2     &= ~0x04u;
    g_rmon_cnt->chk_a_cnt     = 1u;
    g_rmon_cnt->roll_a_cnt    = 0u;
    RAM_RMON_DTC_FLAGS_14D3 &= ~0xC0u;
    g_rmon_cnt->chk_b_cnt     = 1u;
    g_rmon_cnt->roll_b_cnt    = 0u;
    RAM_RMON_FAULT_14A9    &= ~0x30u;
}

/**
 * @brief Redundant CAN Monitor Initialization (M30:can_rtc_speed).
 *        Original symbol: can_redundant_mon_init @ 0x763FDC [D8:BFDC] (CONFIRMED).
 */
void can_redundant_mon_init(uint8_t mode)
{
    (void)mode;
    /* CLRW [0x76B4, PC] clears *(uint16_t *)0x3695 (global 0x0FF695) [CONFIRMED] */
    *BCM_RAM_PTR(uint16_t, REG16(0x3695u)) = 0u;
    bcm_ram_zero(g_rmon, 0x0032u);
    can_redundant_mon_reset();
}

/**
 * @brief Dual CAN Tuple 0x121A..0x1223 & RX Flag Input Sampler (M30:can_rtc_speed).
 *        Original symbol: can_redundant_mon_sample_inputs @ 0x763EF1 [D8:BEF1] (CONFIRMED).
 */
void can_redundant_mon_sample_inputs(void)
{
    if ((sys_core_helper_9c17(7u, &REG8(0x3730u)) & 0x01u) != 0u) {
        g_rmon->flags_6c3d |= 0x04u;
    } else {
        g_rmon->flags_6c3d &= ~0x04u;
    }

    if ((sys_core_helper_9c17(2u, &REG8(0x3732u)) & 0x01u) != 0u) {
        g_rmon->flags_6c3d |= 0x08u;
    } else {
        g_rmon->flags_6c3d &= ~0x08u;
    }

    g_rmon->samp_121a = g_rmon_ch_a->sig_status;
    g_rmon->samp_1221 = g_rmon_ch_b->sig_status;
    g_rmon->samp_1240 = RAM_SIG_1240;

    if ((sys_core_helper_9c17(3u, &REG8(0x37E9u)) & 0x01u) != 0u) {
        g_rmon->hist_flags |= 0x01u;
    } else {
        g_rmon->hist_flags &= ~0x01u;
    }

    g_rmon->sig_1411_x2   = RAM_SIG_1411 << 1u;
    RAM_RMON_FAULT_14A9    &= ~0x30u;
    RAM_ESCL_GATE_14C2     &= ~0x04u;
    g_rmon->flags_6c3d        &= ~0xF0u;
    g_rmon->flag_c_ok     = 0u;
    g_rmon->flags_6c3e        &= ~0x03u;
}

/**
 * @brief Dual CAN Rolling-Counter & 0xFF Checksum Evaluator (First-Tick Pass, M30).
 *        Original symbol: can_redundant_mon_eval_channels @ 0x763BD3 [D8:BBD3] (CONFIRMED).
 */
void can_redundant_mon_eval_channels(void)
{
    bool mode_ok;

    g_rmon->flags_6c3f |= 0x40u;
    can_redundant_mon_sample_inputs();

    g_rmon->flags_6c3e |= 0x74u;
    g_rmon->state_a |= 0xFCu;
    mode_ok = (RAM_CAN_SIG_1218 == 2u) || (RAM_CAN_SIG_1218 == 3u);

    g_rmon->state_b  = (g_rmon->state_b & ~0x0Fu) | 0x0Au;
    g_rmon->flags_6c3d   &= ~0x80u;
    g_rmon->flags_6c3e   |= 0x80u;
    g_rmon->flag_c_ok = 0u;
    g_rmon->flags_6c3f   |= 0x03u;

    g_rmon_cnt->chk_a_cnt = 1u;
    g_rmon->state_b  |= 0x20u;
    rmon_eval_chk_a();

    g_rmon->flags_6c3f   |= 0x08u;
    g_rmon_cnt->chk_b_cnt = 1u;
    g_rmon->state_b  |= 0x80u;
    rmon_eval_chk_b();

    g_rmon->flags_6c3f    |= 0x04u;
    g_rmon_cnt->roll_a_cnt = 0u;
    g_rmon->state_b   &= ~0x10u;
    rmon_eval_roll_a();

    g_rmon->flags_6c3f    |= 0x10u;
    g_rmon_cnt->roll_b_cnt = 0u;
    g_rmon->state_b   &= ~0x40u;
    rmon_eval_roll_b();

    g_rmon->flags_6c3e   |= 0x08u;
    g_rmon->state_a  = (g_rmon->state_a & ~0x03u) | 0x02u;
    g_rmon->flags_6c3d   &= ~0x10u;
    g_rmon->flags_6c3f   |= 0x20u;

    rmon_update_escl_gate_and_history(mode_ok);
}

/**
 * @brief Redundant CAN Rolling-Counter / Checksum Periodic State Machine (M30).
 *        Original symbol: can_redundant_mon_run @ 0x75C000 [D7:8000] (CONFIRMED).
 */
void can_redundant_mon_run(void)
{
    uint8_t ch_a_sm;
    uint8_t ch_b_sm;
    uint8_t ch_c_sm;
    uint8_t act_a_sm;
    uint8_t act_b_sm;
    uint8_t gate_sm;
    bool    mode_ok;

    if ((g_rmon->flags_6c3f & 0x80u) == 0u) {
        g_rmon->flags_6c3f |= 0x80u;
        can_redundant_mon_eval_channels();
        return;
    }

    can_redundant_mon_sample_inputs();

    /* 1. Channel A RX supervision SM [0x6C3A:5:4] (D7:8025) */
    ch_a_sm = (g_rmon->state_a & 0x30u) >> 4u;
    if (ch_a_sm == CAN_MON_STATE_IDLE) {
        if ((g_rmon->flags_6c3d & 0x04u) != 0u) {
            g_rmon->state_a |= 0x30u;
        } else if (g_rmon->tmr_a_to_ms >= g_rmon->lim_a_to_ms) {
            g_rmon->state_a = (g_rmon->state_a & ~0x30u) | 0x20u;
            g_rmon->tmr_a_mon_ms = 0u;
            g_rmon->lim_a_mon_ms = 1000u;
        } else {
            g_rmon->tmr_a_to_ms += CAN_RMON_STEP_MS;
        }
    } else if (ch_a_sm == CAN_MON_STATE_ACTIVE) {
        if (g_rmon->tmr_a_mon_ms >= g_rmon->lim_a_mon_ms) {
            g_rmon->state_a |= 0x30u;
        } else {
            g_rmon->samp_121a  = 0u;
            RAM_RMON_FAULT_14A9 |= 0x10u;
            if (((g_rmon->flags_6c3d & 0x05u) != 0u) || ((g_rmon->hist_flags & 0x50u) != 0u)) {
                g_rmon->tmr_a_mon_ms += CAN_RMON_STEP_MS;
            } else {
                g_rmon->tmr_a_mon_ms = 0u;
            }
        }
    } else if (ch_a_sm == CAN_MON_STATE_FAULT_LATCH) {
        if ((g_rmon->flags_6c3d & 0x04u) == 0u) {
            g_rmon->state_a   = (g_rmon->state_a & ~0x30u) | 0x10u;
            g_rmon->tmr_a_to_ms  = 0u;
            g_rmon->lim_a_to_ms  = 2000u;
        }
    } else {
        g_rmon->state_a |= 0x30u;
    }

    /* 2. Channel B RX supervision SM [0x6C3A:7:6] (D7:80B6) */
    ch_b_sm = (g_rmon->state_a & 0xC0u) >> 6u;
    if (ch_b_sm == CAN_MON_STATE_IDLE) {
        if ((g_rmon->flags_6c3d & 0x08u) != 0u) {
            g_rmon->state_a |= 0xC0u;
        } else if (g_rmon->tmr_b_to_ms >= g_rmon->lim_b_to_ms) {
            g_rmon->state_a = (g_rmon->state_a & ~0xC0u) | 0x80u;
            g_rmon->tmr_b_mon_ms = 0u;
            g_rmon->lim_b_mon_ms = 1000u;
        } else {
            g_rmon->tmr_b_to_ms += CAN_RMON_STEP_MS;
        }
    } else if (ch_b_sm == CAN_MON_STATE_ACTIVE) {
        if (g_rmon->tmr_b_mon_ms >= g_rmon->lim_b_mon_ms) {
            g_rmon->state_a |= 0xC0u;
        } else {
            g_rmon->samp_1221  = 0u;
            RAM_RMON_FAULT_14A9 |= 0x10u;
            if (((g_rmon->flags_6c3d & 0x0Au) != 0u) || ((g_rmon->hist_flags & 0xA0u) != 0u)) {
                g_rmon->tmr_b_mon_ms += CAN_RMON_STEP_MS;
            } else {
                g_rmon->tmr_b_mon_ms = 0u;
            }
        }
    } else if (ch_b_sm == CAN_MON_STATE_FAULT_LATCH) {
        if ((g_rmon->flags_6c3d & 0x08u) == 0u) {
            g_rmon->state_a   = (g_rmon->state_a & ~0xC0u) | 0x40u;
            g_rmon->tmr_b_to_ms  = 0u;
            g_rmon->lim_b_to_ms  = 2000u;
        }
    } else {
        g_rmon->state_a |= 0xC0u;
    }

    /* 3. Channel C RX supervision SM [0x6C3A:3:2] (D7:8145) */
    ch_c_sm = (g_rmon->state_a & 0x0Cu) >> 2u;
    if (ch_c_sm == CAN_MON_STATE_IDLE) {
        if (((g_rmon->hist_flags & 0x01u) != 0u) || (RAM_PWR_MODE_1310 < 6u)) {
            g_rmon->state_a |= 0x0Cu;
        } else if (g_rmon->tmr_c_to_ms >= g_rmon->lim_c_to_ms) {
            g_rmon->state_a = (g_rmon->state_a & ~0x0Cu) | 0x08u;
            g_rmon->tmr_c_act_ms = 0u;
            g_rmon->lim_c_act_ms = 100u;
        } else {
            g_rmon->tmr_c_to_ms += CAN_RMON_STEP_MS;
        }
    } else if (ch_c_sm == CAN_MON_STATE_ACTIVE) {
        if (g_rmon->tmr_c_act_ms >= g_rmon->lim_c_act_ms) {
            g_rmon->state_a |= 0x0Cu;
        } else {
            g_rmon->samp_1240  = 0u;
            RAM_RMON_FAULT_14A9 |= 0x20u;
            if ((g_rmon->hist_flags & 0x0Fu) != 0u) {
                g_rmon->tmr_c_act_ms += CAN_RMON_STEP_MS;
            } else {
                g_rmon->tmr_c_act_ms = 0u;
            }
        }
    } else if (ch_c_sm == CAN_MON_STATE_FAULT_LATCH) {
        if (((g_rmon->hist_flags & 0x01u) == 0u) && (RAM_PWR_MODE_1310 >= 6u)) {
            g_rmon->state_a  = (g_rmon->state_a & ~0x0Cu) | 0x04u;
            g_rmon->tmr_c_to_ms = 0u;
            g_rmon->lim_c_to_ms = 2000u;
        }
    } else {
        g_rmon->state_a |= 0x0Cu;
    }

    mode_ok = (RAM_CAN_SIG_1218 == 2u) || (RAM_CAN_SIG_1218 == 3u);

    /* 4. Channel A active speed & tuple stability timer [0x6C3B:1:0] */
    act_a_sm = g_rmon->state_b & 0x03u;
    if (act_a_sm == CAN_MON_STATE_IDLE) {
        if ((RAM_CAN_VEH_SPD_RAW <= 0x0046u) && (g_rmon->samp_121a >= 2u)) {
            if (g_rmon->tmr_a_act_ms >= g_rmon->lim_a_act_ms) {
                g_rmon->flags_6c3d |= 0x80u;
            } else {
                g_rmon->tmr_a_act_ms += CAN_RMON_STEP_MS;
            }
        } else {
            g_rmon->state_b = (g_rmon->state_b & ~0x03u) | 0x02u;
            g_rmon->flags_6c3d  &= ~0x80u;
        }
    } else if (act_a_sm == CAN_MON_STATE_ACTIVE) {
        if ((RAM_CAN_VEH_SPD_RAW <= 0x0046u) && (g_rmon->samp_121a >= 2u)) {
            g_rmon->state_b   = (g_rmon->state_b & ~0x03u) | 0x01u;
            g_rmon->tmr_a_act_ms = 0u;
            g_rmon->lim_a_act_ms = 1000u;
        }
    } else {
        g_rmon->state_b = (g_rmon->state_b & ~0x03u) | 0x02u;
        g_rmon->flags_6c3d  &= ~0x80u;
    }

    /* 5. Channel B active speed & tuple stability timer [0x6C3B:3:2] */
    act_b_sm = (g_rmon->state_b & 0x0Cu) >> 2u;
    if (act_b_sm == CAN_MON_STATE_IDLE) {
        if ((g_rmon_ch_b->speed_b0 <= 0x46u) && (g_rmon->samp_1221 >= 2u)) {
            if (g_rmon->tmr_b_act_ms >= g_rmon->lim_b_act_ms) {
                g_rmon->flag_c_ok = 1u;
            } else {
                g_rmon->tmr_b_act_ms += CAN_RMON_STEP_MS;
            }
        } else {
            g_rmon->state_b   = (g_rmon->state_b & ~0x0Cu) | 0x08u;
            g_rmon->flag_c_ok = 0u;
        }
    } else if (act_b_sm == CAN_MON_STATE_ACTIVE) {
        if ((g_rmon_ch_b->speed_b0 <= 0x46u) && (g_rmon->samp_1221 >= 2u)) {
            g_rmon->state_b   = (g_rmon->state_b & ~0x0Cu) | 0x04u;
            g_rmon->tmr_b_act_ms = 0u;
            g_rmon->lim_b_act_ms = 1000u;
        }
    } else {
        g_rmon->state_b   = (g_rmon->state_b & ~0x0Cu) | 0x08u;
        g_rmon->flag_c_ok = 0u;
    }

    /* 6. Per-channel checksum and rolling-counter verification (D7:82D2..849C) */
    rmon_eval_chk_a();
    rmon_eval_chk_b();
    rmon_eval_roll_a();
    rmon_eval_roll_b();

    /* 7. Low-speed/auxiliary signal gate [0x6C3A:1:0] (D7:849C..8514) */
    gate_sm = g_rmon->state_a & 0x03u;
    if (gate_sm == CAN_MON_STATE_IDLE) {
        if ((g_rmon->sig_1411_x2 < 0x000Au) && (g_rmon->samp_1240 >= 1u)) {
            if (g_rmon->tmr_c_low_ms >= g_rmon->lim_c_low_ms) {
                g_rmon->flags_6c3d |= 0x10u;
            } else {
                g_rmon->tmr_c_low_ms += CAN_RMON_STEP_MS;
                g_rmon->flags_6c3d     &= ~0x10u;
            }
        } else {
            g_rmon->state_a = (g_rmon->state_a & ~0x03u) | 0x02u;
            g_rmon->flags_6c3d  &= ~0x10u;
        }
    } else if (gate_sm == CAN_MON_STATE_ACTIVE) {
        if ((g_rmon->sig_1411_x2 < 0x000Au) && (g_rmon->samp_1240 != 0u)) {
            g_rmon->state_a   = (g_rmon->state_a & ~0x03u) | 0x01u;
            g_rmon->tmr_c_low_ms = 0u;
            g_rmon->lim_c_low_ms = 100u;
        }
        g_rmon->flags_6c3d &= ~0x10u;
    } else {
        g_rmon->state_a = (g_rmon->state_a & ~0x03u) | 0x02u;
        g_rmon->flags_6c3d  &= ~0x10u;
    }

    rmon_update_escl_gate_and_history(mode_ok);
}

/**
 * @brief Redundant CAN Rolling-Counter / Checksum Periodic Tick (Slot 1, M30).
 *        Original symbol: can_redundant_mon_tick @ 0x76FFF7 [DB:BFF7] (CONFIRMED).
 */
void can_redundant_mon_tick(void)
{
    can_redundant_mon_run();
}
