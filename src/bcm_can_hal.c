/**
 * @file bcm_can_hal.c
 * @brief Reverse-engineered MSCAN0/1/2 & XGATE Cat-1 ISR Bodies and Volcano
 *        CAN HAL / Signal Packing Routines for Ford Focus MK3 (MY2012) BCMii
 *        (BV6N-14C094-AS.VBF, SIGCFG BV6N-14C403-BA.vbf).
 *
 * Covers all 24 functions in disasm/decompiled_comms/group_c1_can_hal.c,
 * cross-checked directly against disasm/pages/page_EB.asm, page_E9.asm,
 * page_E8.asm, page_EA.asm, page_ED.asm, and binary tables in PPAGE 0xF4
 * (GPAGE=0x7D) and SIGCFG (GPAGE=0x7C):
 *
 *   - Section 1: Cat-1 CAN0/1/2 & XGATE SWT3..6 ISR Bodies (PPAGE 0xEB, 10 fns):
 *       1.  isrb_xgate_swt6_can_mbox @ 0x7AE2B1 [EB:A2B1] (CONFIRMED)
 *       2.  isrb_xgate_swt5_can2_evt @ 0x7AE3DE [EB:A3DE] (CONFIRMED)
 *       3.  isrb_xgate_swt4_can1_evt @ 0x7AE3E8 [EB:A3E8] (CONFIRMED)
 *       4.  isrb_xgate_swt3_can0_evt @ 0x7AE3F2 [EB:A3F2] (CONFIRMED)
 *       5.  isrb_can0_error          @ 0x7AE4E5 [EB:A4E5] (CONFIRMED)
 *       6.  isrb_can0_wakeup         @ 0x7AE4EF [EB:A4EF] (CONFIRMED)
 *       7.  isrb_can1_error          @ 0x7AE4C8 [EB:A4C8] (CONFIRMED)
 *       8.  isrb_can1_wakeup         @ 0x7AE4D2 [EB:A4D2] (CONFIRMED)
 *       9.  isrb_can2_error          @ 0x7AE4AB [EB:A4AB] (CONFIRMED)
 *      10.  isrb_can2_wakeup         @ 0x7AE4B5 [EB:A4B5] (CONFIRMED)
 *
 *   - Section 2: Volcano TX Signal Packing & RX Config Polling (PPAGE 0xE9, 4 fns):
 *      11.  com_e9_fn_E9_8000        @ 0x7A4000 [E9:8000] (CONFIRMED — 282 ops)
 *      12.  com_e9_fn_E9_93FC        @ 0x7A53FC [E9:93FC] (CONFIRMED — 19 cfg flags)
 *      13.  com_e9_fn_E9_9590        @ 0x7A5590 [E9:9590] (CONFIRMED — 7-way mux)
 *      14.  com_e9_fn_E9_96D3        @ 0x7A56D3 [E9:96D3] (CONFIRMED — 31 RX entries)
 *
 *   - Section 3: Volcano Network, Mode, & Signal Control HAL (PPAGE 0xE9, 10 fns):
 *      15.  com_e9_fn_E9_9B79        @ 0x7A5B79 [E9:9B79] (CONFIRMED)
 *      16.  com_e9_tbl_E9_9B8D       @ 0x7A5B8D [E9:9B8D] (CONFIRMED)
 *      17.  com_e9_fn_E9_9CF3        @ 0x7A5CF3 [E9:9CF3] (CONFIRMED)
 *      18.  com_e9_fn_E9_9D20        @ 0x7A5D20 [E9:9D20] (CONFIRMED)
 *      19.  com_e9_tbl_E9_9E89       @ 0x7A5E89 [E9:9E89] (CONFIRMED)
 *      20.  com_e9_tbl_E9_A06F       @ 0x7A606F [E9:A06F] (CONFIRMED)
 *      21.  com_e9_fn_E9_A160        @ 0x7A6160 [E9:A160] (CONFIRMED — switch @ 0x7A6447 decoded)
 *      22.  com_e9_fn_E9_A5DF        @ 0x7A65DF [E9:A5DF] (CONFIRMED)
 *      23.  com_e9_fn_E9_AA10        @ 0x7A6A10 [E9:AA10] (CONFIRMED)
 *      24.  com_e9_tbl_E9_ADED       @ 0x7A6DED [E9:ADED] (CONFIRMED)
 *
 * MSCAN0 / MSCAN1 / MSCAN2 Hardware Configuration & Bus Mapping:
 *   - MSCAN register programming is performed in E8:897F..E8:89A8 (disasm/pages/page_E8.asm)
 *     from SIGCFG bus_cfg structs (0x7C:4D40 CAN1, 0x7C:4DE8 CAN0, 0x7C:4E2C CAN2):
 *       * CANCTL1 (base+0x01) = 0x80 (CANE=1, CLKSRC=0 -> OSCCLK clock source) [CONFIRMED]
 *       * CANBTR0 (base+0x02) = bus_cfg[+0x1E]; CANBTR1 (base+0x03) = bus_cfg[+0x1F] [CONFIRMED]
 *       * CANIDAC (base+0x0B) = bus_cfg[+0x38] (0x10 = four 16-bit filters) [CONFIRMED]
 *     CRG mode 0 @ FF:C652 sets SYNR=0xD8 (VCOFRQ=11: 80..120 MHz, SYNDIV=24),
 *     REFDV=0x02 (REFFRQ=00: 1..2 MHz, REFDIV=2), POSTDIV=0x00, consistent with
 *     OSCCLK = 6 MHz (REF=2 MHz, VCO=100 MHz, BUSCLK=50 MHz) [CONFIRMED ratios].
 *
 *   1. MSCAN1 (0x0180, net[0] @ 0x7D:0000, bus_cfg @ 0x7C:4D40) <-> HSCAN [CONFIRMED]:
 *        - CANBTR0=0x80 (BRP=1, SJW=2), CANBTR1=0x27 (TSEG1=8, TSEG2=3 -> 12 Tq)
 *          -> 6 MHz / (1 * 12) = 500 kbps (4x faster than MSCAN0 & MSCAN2).
 *        - 49 RX IDs @ 0x7C:D4B6 (0x010..0x455 + UDS 0x726, OBD 0x7DF);
 *          VBF header declares ecu_address = 0x726 on CAN_HS.
 *
 *   2. MSCAN0 (0x0140, net[6] @ 0x7D:019E, bus_cfg @ 0x7C:4DE8) <-> MSCAN [INFERRED]:
 *        - CANBTR0=0x85 (BRP=6, SJW=2), CANBTR1=0x23 (TSEG1=4, TSEG2=3 -> 8 Tq)
 *          -> 6 MHz / (6 * 8) = 125 kbps [CONFIRMED baud].
 *        - Carries primary body/HVAC/lighting/PATS/UDS traffic: 41 TX frames in
 *          Mode 0x2B (0x7C:AE82..B2F6, incl. 0x040 PATS, 0x080, 0x360, 0x400 CCC,
 *          0x501/0x581 NM, 0x72E UDS TX, 0x7CC/0x7CE) and 31 RX IDs (hash 0x7C:D57A).
 *        - MSCAN vs ICAN label is INFERRED (no ASCII "MSCAN"/"ICAN" strings in binary;
 *          MSCAN0/MSCAN2 share identical 125 kbps timing).
 *
 *   3. MSCAN2 (0x01C0, net[7] @ 0x7D:01E3, bus_cfg @ 0x7C:4E2C) <-> ICAN  [INFERRED]:
 *        - CANBTR0=0x85 (BRP=6, SJW=2), CANBTR1=0x23 (TSEG1=4, TSEG2=3 -> 8 Tq)
 *          -> 6 MHz / (6 * 8) = 125 kbps [CONFIRMED baud].
 *        - Minimal secondary 125 kbps bus: 10 TX frames in Mode 0x2E (0x7C:D012..,
 *          incl. 0x120, 0x370, 0x400, 0x405, 0x501, 0x581, 0x7C4, 0x7C6, 0x7DF)
 *          and 4 RX IDs (0x090, 0x200, 0x7CC, 0x7CE via hash 0x7C:D762).
 *        - Note mirrored diagnostic pair (0x7C4/0x7C6 TX on MSCAN2 <-> RX on MSCAN0;
 *          0x7CC/0x7CE TX on MSCAN0 <-> RX on MSCAN2) and ED:9A90 diag bus select
 *          (bus 0 -> 0x7D:019E MSCAN0, bus 1 -> 0x7D:01E3 MSCAN2).
 *
 * Evidence Rubric:
 *   - CONFIRMED : Directly verified in disasm/pages/page_*.asm, FLASH_PF4_8000, or SIGCFG.
 *   - INFERRED  : Semantic names/roles and MSCAN vs ICAN bus-name split without ASCII tags.
 *   - UNKNOWN   : Uninspected external callback targets or unmapped RAM flags.
 */

#include "bcm_fixed_upper.h"

/* ========================================================================== */
/* Section 0: Memory-Mapped & Volcano Descriptor Types                        */
/* ========================================================================== */

/** Local helper: volatile CPU-space byte/word & MSCAN controller access */
static inline volatile uint8_t *hal_ram_u8_ptr(uint16_t addr)
{
    return BCM_RAM_PTR(uint8_t, addr);
}

static inline volatile uint16_t *hal_ram_u16_ptr(uint16_t addr)
{
    return BCM_RAM_PTR(uint16_t, addr);
}

static inline void *hal_ram_void_ptr(uint16_t addr)
{
    return (void *)(uintptr_t)addr;
}

#define HAL_RAM8(addr)   (*hal_ram_u8_ptr(addr))
#define HAL_RAM16(addr)  (*hal_ram_u16_ptr(addr))
#define HAL_MSCAN0       BCM_RAM_PTR(mscan_regs_t, MSCAN0_BASE)
#define HAL_MSCAN1       BCM_RAM_PTR(mscan_regs_t, MSCAN1_BASE)
#define HAL_MSCAN2       BCM_RAM_PTR(mscan_regs_t, MSCAN2_BASE)

/** GPAGE-banked far pointer arithmetic helpers (24-bit global = page:addr) */
static inline volatile uint8_t *volcano_gptr8(uint8_t gpage, uint16_t addr)
{
    REG_GPAGE = gpage;
    return hal_ram_u8_ptr(addr);
}

static inline uint8_t volcano_gread8(cw_far_ptr_t p)
{
    return *volcano_gptr8(p.page, p.addr);
}

static inline uint8_t volcano_gread8_at(cw_far_ptr_t base, uint16_t off)
{
    return *volcano_gptr8(base.page, base.addr + off);
}

static inline uint16_t volcano_gread16(cw_far_ptr_t p)
{
    REG_GPAGE = p.page;
    return *hal_ram_u16_ptr(p.addr);
}

static inline uint16_t volcano_gread16_at(cw_far_ptr_t base, uint16_t off)
{
    REG_GPAGE = base.page;
    return *hal_ram_u16_ptr(base.addr + off);
}

static inline cw_far_ptr_t volcano_gread_far_ptr(uint8_t page, uint16_t addr)
{
    cw_far_ptr_t out;
    REG_GPAGE = page;
    out.page = *hal_ram_u8_ptr(addr);
    out.addr = *hal_ram_u16_ptr(addr + 1u);
    return out;
}

static inline cw_far_ptr_t volcano_gread_far_ptr_at(cw_far_ptr_t base, uint16_t off)
{
    return volcano_gread_far_ptr(base.page, base.addr + off);
}

static inline cw_far_fn_t volcano_gread_far_fn(uint8_t page, uint16_t addr)
{
    cw_far_fn_t out;
    REG_GPAGE = page;
    out.ppage  = *hal_ram_u8_ptr(addr);
    out.addr16 = *hal_ram_u16_ptr(addr + 1u);
    return out;
}

static inline cw_far_fn_t volcano_gread_far_fn_at(cw_far_ptr_t base, uint16_t off)
{
    return volcano_gread_far_fn(base.page, base.addr + off);
}

static inline bool volcano_far_ptr_is_null(cw_far_ptr_t p)
{
    cw_far_ptr_t z = { 0u, 0x0000u };
    return (cw_far_ptr_cmp(p, z) == 0);
}

static inline volatile volcano_net_ram_t *volcano_net_at(cw_far_ptr_t net_desc)
{
    return BCM_RAM_PTR(volcano_net_ram_t, volcano_gread16_at(net_desc, 0x03u));
}

static inline volatile volcano_sub_ram_t *volcano_sub_at(cw_far_ptr_t net_desc)
{
    return BCM_RAM_PTR(volcano_sub_ram_t, volcano_gread16_at(net_desc, 0x41u));
}

static inline bool volcano_mask32_disjoint(uint16_t a_hi, uint16_t a_lo,
                                           uint16_t b_hi, uint16_t b_lo)
{
    uint32_t combined = ((uint32_t)(a_hi & b_hi) << 16) | (a_lo & b_lo);
    return (cw_lcmp((int32_t)combined, 0) == 0);
}

/**
 * @brief 69-byte (0x45) Volcano network descriptor in PPAGE 0xF4 (0x7D:0000..0x7D:026E).
 * CONFIRMED from blk_33_0x00F48000, E9:9B8D, E9:9E89, E9:A06F, E9:A160, E9:A5DF, E9:ADED.
 * Note: Callbacks at +0x08..+0x3E follow cw_far_fn_t on-flash layout [ppage, addr16].
 */
#define VOLCANO_NET_DESC_STRIDE     0x45u
#define VOLCANO_NET_TABLE_ADDR      0x0000u  /* 0x7D:0000 (CAN1=0, sub=1..5, CAN0=6, CAN2=7) */
#define VOLCANO_NET_CAN1_ADDR       0x0000u  /* MSCAN1 (0x0180, HSCAN) */
#define VOLCANO_NET_CAN0_ADDR       0x019Eu  /* MSCAN0 (0x0140, MSCAN) */
#define VOLCANO_NET_CAN2_ADDR       0x01E3u  /* MSCAN2 (0x01C0, ICAN)  */

#define VOLCANO_SIGCFG_MODE_TBL_PTR 0x1248u  /* 0x7D:1248 -> 0x7C:2F40 (0xA0-byte modes) */
#define VOLCANO_MBOX_NET_TBL_PTR    0x124Bu  /* 0x7D:124B -> 0x7C:2EC2 (stride 6)       */
#define VOLCANO_EVT_POLL_TBL_ADDR   0x121Cu  /* 0x7D:121C -> TX evt list (stride 0x15)    */

#define VOLCANO_MODE_DESC_STRIDE    0xA0u
#define VOLCANO_EVT_DESC_STRIDE_15  0x15u
#define VOLCANO_EVT_DESC_STRIDE_17  0x17u

static inline cw_far_ptr_t volcano_net_desc_by_idx(uint8_t net_idx)
{
    cw_far_ptr_t net_desc = { 0x7Du, VOLCANO_NET_TABLE_ADDR + net_idx * VOLCANO_NET_DESC_STRIDE };
    return net_desc;
}

static inline cw_far_fn_t volcano_net_slot_cb(cw_far_ptr_t net_desc, uint8_t slot_idx)
{
    cw_far_ptr_t cb_tbl = volcano_gread_far_ptr_at(net_desc, 0x36u);
    return volcano_gread_far_fn(cb_tbl.page, cb_tbl.addr + slot_idx * 3u);
}

/** Shared XGATE <-> S12X CAN mailbox RAM (0x7C00..0x7C03 via MMCCTL1=0x0F RAMHM) */
#define XG_SHARED_MBOX              BCM_RAM_PTR(xg_shared_mbox_ram_t, 0x7C00u)
#define CAN_RX_PAYLOAD_BANK         BCM_RAM_PTR(can_rx_payload_bank_t, 0x4348u)
#define XG_CAN_RX_STAGE_BUF         hal_ram_void_ptr(0x428Cu)

static inline void *hal_can_rx_bank_slot(uint16_t dst_buf_addr)
{
    uint8_t slot = (dst_buf_addr - 0x4348u) >> 3u;
    return (void *)(uintptr_t)CAN_RX_PAYLOAD_BANK->frame[slot];
}

/* ========================================================================== */
/* External Dependencies (Implemented Outside group_c1_can_hal.c)             */
/* ========================================================================== */

/** Indirect call helpers backed by cw_call_ind @ 0x7FDE3E (carrying B/stack args) */
extern uint8_t hal_cw_call_ind_u8(cw_far_fn_t fn);
extern uint8_t hal_cw_call_ind_ptr2_u8(cw_far_fn_t fn, cw_far_ptr_t a, cw_far_ptr_t b);
extern void    hal_cw_call_ind_ptr1(cw_far_fn_t fn, cw_far_ptr_t a);
extern void    hal_cw_call_ind_ptr2(cw_far_fn_t fn, cw_far_ptr_t a, cw_far_ptr_t b);
extern void    hal_cw_call_ind_mbox(cw_far_fn_t fn, cw_far_ptr_t a, cw_far_ptr_t b, uint8_t mode_flag);

/** Signal pack/unpack helpers (already defined in bcm_task2_safety.c / bcm_com_signals.c) */
extern void    fast_fn_E9_ACAB(uint8_t value, uint8_t sigcfg_gpage, uint16_t sigcfg_off); /* 0x7A6CAB */
extern void    fast_sm_E9_AD66(uint8_t byte_offset, uint8_t len, const uint8_t *src,
                               uint8_t sigcfg_gpage, uint16_t sigcfg_off);                 /* 0x7A6D66 */
extern void    com_e9_fn_E9_AC52(uint16_t value, uint8_t sigcfg_gpage, uint16_t sigcfg_off); /* 0x7A6C52 */
extern uint8_t sys_core_helper_9c17(uint8_t bit_idx, volatile uint8_t *flag_byte);        /* 0x759C17 */

/** Cat-1 ISR and EA configuration helpers */
extern void    isrb_tbl_E9_9F85(cw_far_ptr_t mbox_entry);                                  /* 0x7A5F85 */
extern void    isrb_sm_E9_AA34(uint8_t byte_off, uint8_t dlc, void *dst_buf,
                               uint8_t sigcfg_gpage, uint16_t sigcfg_off);                 /* 0x7A6A34 */
extern void    isrb_fn_E8_B648(uint8_t mbox_slot, void *rx_buf);                           /* 0x7A3648 */
extern void    isrb_fn_FB_A4C7(void *rx_buf);                                              /* 0x7EE4C7 */
extern void    isrb_fn_E9_A5BE(cw_far_ptr_t net_desc);                                     /* 0x7A65BE */
extern void    isrb_fn_E9_AC39(cw_far_ptr_t net_desc);                                     /* 0x7A6C39 */
extern void    power_wakeup_source_set(uint8_t source_id);                                 /* 0x75FFEB */
extern void    isrb_fn_EB_B1A9(uint8_t wake_mask);                                         /* 0x7AF1A9 */
extern uint8_t hal_ea_fn_EA_A0E1(uint8_t gpage, uint16_t sig_ctrl_off);                    /* 0x7AA0E1 */

/* Forward declarations for all 24 functions in this module */
void    isrb_xgate_swt6_can_mbox(void);
void    isrb_xgate_swt5_can2_evt(void);
void    isrb_xgate_swt4_can1_evt(void);
void    isrb_xgate_swt3_can0_evt(void);
void    isrb_can0_error(void);
void    isrb_can0_wakeup(void);
void    isrb_can1_error(void);
void    isrb_can1_wakeup(void);
void    isrb_can2_error(void);
void    isrb_can2_wakeup(void);

void    com_e9_fn_E9_8000(void);
void    com_e9_fn_E9_93FC(void);
void    com_e9_fn_E9_9590(void);
void    com_e9_fn_E9_96D3(void);

void    com_e9_fn_E9_9B79(uint8_t sig_page, uint16_t sig_addr);
uint8_t com_e9_tbl_E9_9B8D(uint8_t sig_page, uint16_t sig_addr);
uint8_t com_e9_fn_E9_9CF3(uint8_t net_page, uint16_t net_addr);
uint8_t com_e9_fn_E9_9D20(uint8_t mode_page, uint16_t mode_addr, uint8_t net_page, uint16_t net_addr);
uint8_t com_e9_tbl_E9_9E89(uint8_t evt_page, uint16_t evt_addr);
void    com_e9_tbl_E9_A06F(uint8_t evt_page, uint16_t evt_addr);
void    com_e9_fn_E9_A160(void);
void    com_e9_fn_E9_A5DF(void);
uint8_t com_e9_fn_E9_AA10(uint8_t sig_page, uint16_t sig_addr);
uint8_t com_e9_tbl_E9_ADED(uint8_t net_page, uint16_t net_addr);

/* ========================================================================== */
/* Section 1: Cat-1 CAN0/1/2 & XGATE SWT3..6 ISR Bodies (PPAGE 0xEB, 10 fns)  */
/* ========================================================================== */

/** Internal helper: resolve volcano_mode_desc_t far pointer from active_mode_idx [CONFIRMED] */
static cw_far_ptr_t volcano_resolve_mode_ptr(uint8_t active_mode_idx)
{
    cw_far_ptr_t null_ptr = { 0u, 0x0000u };
    cw_far_ptr_t tbl_base;
    if (active_mode_idx == 0u) {
        return null_ptr;
    }
    tbl_base = volcano_gread_far_ptr(0x7Du, VOLCANO_SIGCFG_MODE_TBL_PTR);
    tbl_base.addr += active_mode_idx * VOLCANO_MODE_DESC_STRIDE;
    return tbl_base;
}

/** Internal helper: lookup mailbox far entry from 0x7D:124B[idx] [CONFIRMED] */
static cw_far_ptr_t volcano_lookup_mbox_entry(uint8_t mbox_idx)
{
    cw_far_ptr_t entry = volcano_gread_far_ptr(0x7Du, VOLCANO_MBOX_NET_TBL_PTR);
    entry.addr += mbox_idx * 6u;
    return entry;
}

/**
 * @brief Cat-1 XGATE Software Trigger 6 ISR body: unpack CAN RX mailboxes.
 *
 * Original symbol: isrb_xgate_swt6_can_mbox @ 0x7AE2B1 [EB:A2B1] [CONFIRMED]
 * Disassembly:     disasm/pages/page_EB.asm (lines 5351-5495)
 *
 * Checks XGATE-to-S12X shared mailbox flags (0x7C01 / 0x7C03), matches the
 * mailbox entry against known SIGCFG frame descriptors (0x7C:2F34, +6,
 * 0x7C:2EFE, +12, +18), unpacks up to 8 bytes into 0x428C via E9:AA34,
 * dispatches E8:B648 / FB:A4C7, and clears XGSWT6 (0x4000 -> 0x0398).
 */
void isrb_xgate_swt6_can_mbox(void)
{
    static const cw_far_ptr_t mbox0_a = { 0x7Cu, 0x2F34u };
    static const cw_far_ptr_t mbox0_b = { 0x7Cu, 0x2F3Au }; /* 0x2F34 + 0x06 */
    static const cw_far_ptr_t mbox1_a = { 0x7Cu, 0x2EFEu };
    static const cw_far_ptr_t mbox1_b = { 0x7Cu, 0x2F0Au }; /* 0x2EFE + 0x0C */
    static const cw_far_ptr_t mbox1_c = { 0x7Cu, 0x2F10u }; /* 0x2F0A + 0x06 */

    if (XG_SHARED_MBOX->mbox0_flag != 0u) {
        cw_far_ptr_t entry;
        XG_SHARED_MBOX->mbox0_flag = 0u;
        entry = volcano_lookup_mbox_entry(XG_SHARED_MBOX->mbox0_idx);

        if (cw_far_ptr_cmp(entry, mbox0_a) == 0) {
            isrb_tbl_E9_9F85(entry);
            isrb_sm_E9_AA34(0u, 8u, XG_CAN_RX_STAGE_BUF, 0x7Cu, 0x2DEAu);
            isrb_fn_E8_B648(1u, XG_CAN_RX_STAGE_BUF);
        } else if (cw_far_ptr_cmp(entry, mbox0_b) == 0) {
            isrb_tbl_E9_9F85(entry);
            isrb_sm_E9_AA34(0u, 8u, XG_CAN_RX_STAGE_BUF, 0x7Cu, 0x2DF6u);
            isrb_fn_E8_B648(2u, XG_CAN_RX_STAGE_BUF);
        }
    } else if (XG_SHARED_MBOX->mbox1_flag != 0u) {
        cw_far_ptr_t entry;
        XG_SHARED_MBOX->mbox1_flag = 0u;
        entry = volcano_lookup_mbox_entry(XG_SHARED_MBOX->mbox1_idx);

        if (cw_far_ptr_cmp(entry, mbox1_a) == 0) {
            isrb_tbl_E9_9F85(entry);
            isrb_sm_E9_AA34(0u, 8u, XG_CAN_RX_STAGE_BUF, 0x7Cu, 0x24BAu);
            isrb_fn_E8_B648(3u, XG_CAN_RX_STAGE_BUF);
            isrb_fn_FB_A4C7(XG_CAN_RX_STAGE_BUF);
        } else if (cw_far_ptr_cmp(entry, mbox1_b) == 0) {
            isrb_tbl_E9_9F85(entry);
            isrb_sm_E9_AA34(0u, 8u, XG_CAN_RX_STAGE_BUF, 0x7Cu, 0x24D2u);
            isrb_fn_E8_B648(4u, XG_CAN_RX_STAGE_BUF);
        } else if (cw_far_ptr_cmp(entry, mbox1_c) == 0) {
            isrb_tbl_E9_9F85(entry);
            isrb_sm_E9_AA34(0u, 8u, XG_CAN_RX_STAGE_BUF, 0x7Cu, 0x24DEu);
            isrb_fn_E8_B648(5u, XG_CAN_RX_STAGE_BUF);
        }
    }

    REG_XGSWT = 0x4000u; /* Clear XGSWT6 flag (write 1 to upper mask, 0 to bit 6) */
}

/**
 * @brief Cat-1 XGATE Software Trigger 5 ISR body: MSCAN2 event offload.
 * Original symbol: isrb_xgate_swt5_can2_evt @ 0x7AE3DE [EB:A3DE] [CONFIRMED]
 */
void isrb_xgate_swt5_can2_evt(void)
{
    cw_far_ptr_t net_can2 = { 0x7Du, VOLCANO_NET_CAN2_ADDR };
    isrb_fn_E9_A5BE(net_can2);
}

/**
 * @brief Cat-1 XGATE Software Trigger 4 ISR body: MSCAN1 event offload.
 * Original symbol: isrb_xgate_swt4_can1_evt @ 0x7AE3E8 [EB:A3E8] [CONFIRMED]
 */
void isrb_xgate_swt4_can1_evt(void)
{
    cw_far_ptr_t net_can1 = { 0x7Du, VOLCANO_NET_CAN1_ADDR };
    isrb_fn_E9_A5BE(net_can1);
}

/**
 * @brief Cat-1 XGATE Software Trigger 3 ISR body: MSCAN0 event offload.
 * Original symbol: isrb_xgate_swt3_can0_evt @ 0x7AE3F2 [EB:A3F2] [CONFIRMED]
 */
void isrb_xgate_swt3_can0_evt(void)
{
    cw_far_ptr_t net_can0 = { 0x7Du, VOLCANO_NET_CAN0_ADDR };
    isrb_fn_E9_A5BE(net_can0);
}

/**
 * @brief Cat-1 MSCAN0 (0x0140) Error ISR body.
 * Original symbol: isrb_can0_error @ 0x7AE4E5 [EB:A4E5] [CONFIRMED]
 */
void isrb_can0_error(void)
{
    cw_far_ptr_t net_can0 = { 0x7Du, VOLCANO_NET_CAN0_ADDR };
    isrb_fn_E9_AC39(net_can0);
}

/**
 * @brief Cat-1 MSCAN0 (0x0140) Wake-up ISR body.
 * Original symbol: isrb_can0_wakeup @ 0x7AE4EF [EB:A4EF] [CONFIRMED]
 */
void isrb_can0_wakeup(void)
{
    HAL_MSCAN0->rflg = MSCAN_RFLG_WUPIF;
    power_wakeup_source_set(0u);
    isrb_fn_EB_B1A9(0x40u);
}

/**
 * @brief Cat-1 MSCAN1 (0x0180, HSCAN) Error ISR body.
 * Original symbol: isrb_can1_error @ 0x7AE4C8 [EB:A4C8] [CONFIRMED]
 */
void isrb_can1_error(void)
{
    cw_far_ptr_t net_can1 = { 0x7Du, VOLCANO_NET_CAN1_ADDR };
    isrb_fn_E9_AC39(net_can1);
}

/**
 * @brief Cat-1 MSCAN1 (0x0180, HSCAN) Wake-up ISR body.
 * Original symbol: isrb_can1_wakeup @ 0x7AE4D2 [EB:A4D2] [CONFIRMED]
 */
void isrb_can1_wakeup(void)
{
    HAL_MSCAN1->rflg = MSCAN_RFLG_WUPIF;
    power_wakeup_source_set(1u);
    isrb_fn_EB_B1A9(0x40u);
}

/**
 * @brief Cat-1 MSCAN2 (0x01C0) Error ISR body.
 * Original symbol: isrb_can2_error @ 0x7AE4AB [EB:A4AB] [CONFIRMED]
 */
void isrb_can2_error(void)
{
    cw_far_ptr_t net_can2 = { 0x7Du, VOLCANO_NET_CAN2_ADDR };
    isrb_fn_E9_AC39(net_can2);
}

/**
 * @brief Cat-1 MSCAN2 (0x01C0) Wake-up ISR body.
 * Original symbol: isrb_can2_wakeup @ 0x7AE4B5 [EB:A4B5] [CONFIRMED]
 */
void isrb_can2_wakeup(void)
{
    HAL_MSCAN2->rflg = MSCAN_RFLG_WUPIF;
    power_wakeup_source_set(2u);
    isrb_fn_EB_B1A9(0x40u);
}

/* ========================================================================== */
/* Section 2: PPAGE 0xE9 Volcano Signal Packing & Config Polling (4 fns)      */
/* ========================================================================== */

/**
 * @brief Master periodic Volcano CAN TX signal packer (all SIGCFG TX frames).
 *
 * Original symbol: com_e9_fn_E9_8000 @ 0x7A4000 [E9:8000] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 1-2356)
 *
 * Packs ~280 signals from global RAM (0x130F..0x15C9, 0x120C) into 12-byte
 * SIGCFG descriptors in GPAGE=0x7C using fast_fn_E9_ACAB (8-bit/bitfield),
 * com_e9_fn_E9_AC52 (16-bit), fast_sm_E9_AD66 (3..8 byte arrays), and
 * com_e9_fn_E9_9590 (6-byte multiplexed warning/display block). Optional
 * signals are gated on sys_core_helper_9c17(bit, &RAM_0x37xx).
 */
void com_e9_fn_E9_8000(void)
{
    com_e9_fn_E9_AC52(HAL_RAM16(0x1417u), 0x7Cu, 0x137Au);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1318u) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x136Eu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1318u) & 0x80u) != 0u) ? 1u : 0u), 0x7Cu, 0x14CAu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1316u) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x11BEu);
    fast_fn_E9_ACAB(HAL_RAM8(0x13BAu), 0x7Cu, 0x11E2u);
    fast_fn_E9_ACAB(HAL_RAM8(0x130Fu), 0x7Cu, 0x1206u); /* VehMode_0Norm_3Transp_5Crash */
    com_e9_fn_E9_AC52(HAL_RAM16(0x132Fu), 0x7Cu, 0x1212u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1348u), 0x7Cu, 0x121Eu); /* BMS_SmartChgState */
    fast_fn_E9_ACAB(HAL_RAM8(0x1337u), 0x7Cu, 0x122Au); /* CAN_AltTargetVolt */
    fast_fn_E9_ACAB(HAL_RAM8(0x1338u), 0x7Cu, 0x1236u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1316u) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x1242u);
    fast_fn_E9_ACAB((HAL_RAM8(0x131Bu) & 0x08u) >> 3u, 0x7Cu, 0x124Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x13A8u), 0x7Cu, 0x1266u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1322u), 0x7Cu, 0x1272u); /* CAN_DoorAjar */
    fast_fn_E9_ACAB((((HAL_RAM8(0x1317u) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x127Eu); /* CAN_ACClutch04_ColdLoad08_AutoLamp40 */
    fast_fn_E9_ACAB(HAL_RAM8(0x1349u), 0x7Cu, 0x128Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x13C4u) & 0x01u, 0x7Cu, 0x1296u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x13C4u) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x12A2u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x13C4u) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x12AEu);
    fast_fn_E9_ACAB((HAL_RAM8(0x13C4u) & 0x02u) >> 1u, 0x7Cu, 0x12BAu);
    fast_fn_E9_ACAB((HAL_RAM8(0x13C4u) & 0x08u) >> 3u, 0x7Cu, 0x12C6u);
    fast_fn_E9_ACAB((HAL_RAM8(0x13C4u) & 0x04u) >> 2u, 0x7Cu, 0x12D2u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x13C4u) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x12DEu);
    fast_fn_E9_ACAB((HAL_RAM8(0x1317u) & 0x04u) >> 2u, 0x7Cu, 0x12F6u); /* CAN_ACClutch04_ColdLoad08_AutoLamp40 */
    com_e9_fn_E9_AC52(HAL_RAM16(0x13ABu), 0x7Cu, 0x1302u);
    fast_fn_E9_ACAB(HAL_RAM8(0x13B0u), 0x7Cu, 0x131Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x13BCu), 0x7Cu, 0x130Eu);
    com_e9_fn_E9_AC52(HAL_RAM16(0x1343u), 0x7Cu, 0x1332u); /* CAN_AC_EvapTemp */
    fast_fn_E9_ACAB(HAL_RAM8(0x1345u), 0x7Cu, 0x133Eu);
    com_e9_fn_E9_AC52(HAL_RAM16(0x1346u), 0x7Cu, 0x134Au);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1319u) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x1356u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1325u), 0x7Cu, 0x1386u);
    fast_fn_E9_ACAB((HAL_RAM8(0x1319u) & 0x02u) >> 1u, 0x7Cu, 0x139Eu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1317u) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x13CEu); /* CAN_ACClutch04_ColdLoad08_AutoLamp40 */
    fast_fn_E9_ACAB((((HAL_RAM8(0x1317u) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x13DAu); /* CAN_ACClutch04_ColdLoad08_AutoLamp40 */
    com_e9_fn_E9_AC52(HAL_RAM16(0x13A9u), 0x7Cu, 0x13E6u);
    fast_fn_E9_ACAB(HAL_RAM8(0x133Au), 0x7Cu, 0x140Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x1372u), 0x7Cu, 0x1416u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1377u), 0x7Cu, 0x1422u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1378u), 0x7Cu, 0x142Eu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Bu) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x148Eu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Bu) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x1452u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1310u), 0x7Cu, 0x146Au); /* PowerMode_0Off_9Crank */
    fast_fn_E9_ACAB(HAL_RAM8(0x1311u), 0x7Cu, 0x1476u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1312u), 0x7Cu, 0x14B2u); /* EngineRunState */
    fast_fn_E9_ACAB(HAL_RAM8(0x1335u), 0x7Cu, 0x14FAu); /* CAN_IntDimming_Lvl */
    fast_fn_E9_ACAB(HAL_RAM8(0x1324u), 0x7Cu, 0x1512u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Eu) & 0x80u) != 0u) ? 1u : 0u), 0x7Cu, 0x151Eu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1319u) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x152Au);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1315u) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x1536u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1339u), 0x7Cu, 0x15D2u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1336u), 0x7Cu, 0x15F6u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1379u), 0x7Cu, 0x143Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x139Bu), 0x7Cu, 0x11CAu);
    fast_fn_E9_ACAB(HAL_RAM8(0x13C0u), 0x7Cu, 0x15EAu);
    fast_fn_E9_ACAB(HAL_RAM8(0x13C1u), 0x7Cu, 0x1326u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x13C4u) & 0x80u) != 0u) ? 1u : 0u), 0x7Cu, 0x11FAu);
    fast_fn_E9_ACAB((HAL_RAM8(0x1416u) & 0x04u) >> 2u, 0x7Cu, 0x1362u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1421u), 0x7Cu, 0x2AD2u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1422u), 0x7Cu, 0x2ADEu);
    fast_fn_E9_ACAB((HAL_RAM8(0x13D1u) & 0x08u) >> 3u, 0x7Cu, 0x2AEAu);
    fast_fn_E9_ACAB((HAL_RAM8(0x13D1u) & 0x04u) >> 2u, 0x7Cu, 0x2AF6u);
    fast_fn_E9_ACAB(HAL_RAM8(0x13AFu), 0x7Cu, 0x25E6u); /* ALS_TwilightLevel */
    fast_fn_E9_ACAB(HAL_RAM8(0x1416u) & 0x01u, 0x7Cu, 0x25CEu);
    fast_fn_E9_ACAB((HAL_RAM8(0x1316u) & 0x08u) >> 3u, 0x7Cu, 0x25FEu);
    fast_fn_E9_ACAB(HAL_RAM8(0x136Eu), 0x7Cu, 0x260Au); /* CAN_ExtLightTelltale */
    fast_fn_E9_ACAB(HAL_RAM8(0x130Fu), 0x7Cu, 0x2616u); /* VehMode_0Norm_3Transp_5Crash */
    fast_fn_E9_ACAB(HAL_RAM8(0x1313u), 0x7Cu, 0x2622u);
    fast_fn_E9_ACAB((HAL_RAM8(0x1416u) & 0x02u) >> 1u, 0x7Cu, 0x265Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x15C8u), 0x7Cu, 0x262Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x15C9u), 0x7Cu, 0x263Au);
    fast_fn_E9_ACAB((HAL_RAM8(0x131Bu) & 0x04u) >> 2u, 0x7Cu, 0x266Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x131Cu) & 0x01u, 0x7Cu, 0x268Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x1393u), 0x7Cu, 0x269Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x1321u), 0x7Cu, 0x2B26u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1341u), 0x7Cu, 0x26D6u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1322u), 0x7Cu, 0x26E2u); /* CAN_DoorAjar */
    fast_fn_E9_ACAB(HAL_RAM8(0x13AEu), 0x7Cu, 0x26EEu);
    fast_fn_E9_ACAB(HAL_RAM8(0x13A6u), 0x7Cu, 0x26FAu);
    com_e9_fn_E9_AC52(HAL_RAM16(0x1343u), 0x7Cu, 0x2706u); /* CAN_AC_EvapTemp */
    fast_fn_E9_ACAB(HAL_RAM8(0x1345u), 0x7Cu, 0x2712u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1319u) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x274Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x1342u), 0x7Cu, 0x2766u);
    fast_fn_E9_ACAB(HAL_RAM8(0x131Au) & 0x01u, 0x7Cu, 0x2772u);
    com_e9_fn_E9_AC52(HAL_RAM16(0x1327u), 0x7Cu, 0x278Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x1329u), 0x7Cu, 0x2796u);
    fast_fn_E9_ACAB(HAL_RAM8(0x136Fu), 0x7Cu, 0x27A2u);
    fast_fn_E9_ACAB((HAL_RAM8(0x1318u) & 0x08u) >> 3u, 0x7Cu, 0x27F6u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1317u) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x2862u); /* CAN_ACClutch04_ColdLoad08_AutoLamp40 */
    com_e9_fn_E9_AC52(HAL_RAM16(0x13A9u), 0x7Cu, 0x286Eu);
    fast_fn_E9_ACAB((HAL_RAM8(0x1315u) & 0x08u) >> 3u, 0x7Cu, 0x287Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x1315u) & 0x01u, 0x7Cu, 0x2892u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Au) & 0x80u) != 0u) ? 1u : 0u), 0x7Cu, 0x289Eu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Du) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x28E6u);
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37D0u)) != 0u) {
        if ((HAL_RAM8(0x59B7u) & 0x01u) != 0u) {
            HAL_RAM8(0x59B7u) &= ~0x01u;
        } else {
            com_e9_fn_E9_AC52(HAL_RAM16(0x1394u), 0x7Cu, 0x28F2u);
        }
    }
    fast_fn_E9_ACAB(HAL_RAM8(0x133Bu), 0x7Cu, 0x2922u); /* IntDimming_Step32 */
    fast_fn_E9_ACAB(HAL_RAM8(0x133Cu), 0x7Cu, 0x292Eu);
    com_e9_fn_E9_AC52(HAL_RAM8(0x13E1u)
        | (((HAL_RAM8(0x13E2u) & 0x01u) != 0u) ? 0x0010u : 0u)
        | ((uint16_t)HAL_RAM8(0x13E3u) << 5)
        | ((uint16_t)HAL_RAM8(0x13E4u) << 7)
        | (((HAL_RAM8(0x13E2u) & 0x02u) != 0u) ? 0x0200u : 0u)
        | (((HAL_RAM8(0x13E2u) & 0x04u) != 0u) ? 0x0400u : 0u)
        | (((HAL_RAM8(0x13E2u) & 0x08u) != 0u) ? 0x0800u : 0u), 0x7Cu, 0x2946u);
    com_e9_fn_E9_AC52(HAL_RAM16(0x1370u), 0x7Cu, 0x2952u);
    fast_fn_E9_ACAB((HAL_RAM8(0x1315u) & 0x04u) >> 2u, 0x7Cu, 0x295Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x1372u), 0x7Cu, 0x2976u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1377u), 0x7Cu, 0x2982u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1378u), 0x7Cu, 0x298Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x1379u), 0x7Cu, 0x299Au);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Bu) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x29B2u);
    {
        const uint8_t buf[3] = { HAL_RAM8(0x1376u), HAL_RAM8(0x1375u), HAL_RAM8(0x1374u) };
        fast_sm_E9_AD66(0u, 3u, buf, 0x7Cu, 0x29D6u);
    }
    fast_fn_E9_ACAB((HAL_RAM8(0x131Cu) & 0x02u) >> 1u, 0x7Cu, 0x29EEu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1315u) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x29FAu);
    fast_fn_E9_ACAB((HAL_RAM8(0x131Au) & 0x02u) >> 1u, 0x7Cu, 0x2A06u);
    fast_fn_E9_ACAB(HAL_RAM8(0x139Au), 0x7Cu, 0x2A12u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Bu) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x2A2Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x1428u), 0x7Cu, 0x2A36u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1320u), 0x7Cu, 0x2A4Eu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1315u) & 0x80u) != 0u) ? 1u : 0u), 0x7Cu, 0x2A66u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1318u) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x2A7Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x1310u), 0x7Cu, 0x2A96u); /* PowerMode_0Off_9Crank */
    fast_fn_E9_ACAB(HAL_RAM8(0x1311u), 0x7Cu, 0x2AA2u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1312u), 0x7Cu, 0x2B0Eu); /* EngineRunState */
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Au) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x2B56u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1335u), 0x7Cu, 0x2B62u); /* CAN_IntDimming_Lvl */
    fast_fn_E9_ACAB(HAL_RAM8(0x1384u), 0x7Cu, 0x2B92u);
    {
        const uint8_t buf[5] = {
            HAL_RAM8(0x1390u), HAL_RAM8(0x138Fu), HAL_RAM8(0x138Eu), HAL_RAM8(0x138Du), HAL_RAM8(0x1391u)
        };
        fast_sm_E9_AD66(0u, 5u, buf, 0x7Cu, 0x2B9Eu);
    }
    fast_fn_E9_ACAB(HAL_RAM8(0x1396u), 0x7Cu, 0x2BB6u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1317u) & 0x01u, 0x7Cu, 0x2BF2u); /* CAN_ACClutch04_ColdLoad08_AutoLamp40 */
    fast_fn_E9_ACAB(HAL_RAM8(0x139Du), 0x7Cu, 0x2C0Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x139Cu), 0x7Cu, 0x2C22u);
    {
        const uint8_t buf[4] = { HAL_RAM8(0x139Eu), HAL_RAM8(0x139Fu), HAL_RAM8(0x13A0u), HAL_RAM8(0x13A1u) };
        fast_sm_E9_AD66(0u, 4u, buf, 0x7Cu, 0x2C16u);
    }
    {
        const uint8_t buf[4] = { HAL_RAM8(0x13A5u), HAL_RAM8(0x13A4u), HAL_RAM8(0x13A3u), HAL_RAM8(0x13A2u) };
        fast_sm_E9_AD66(0u, 4u, buf, 0x7Cu, 0x2C2Eu);
    }
    {
        const uint8_t buf[6] = {
            HAL_RAM8(0x13CAu), HAL_RAM8(0x13C9u), HAL_RAM8(0x13C8u),
            HAL_RAM8(0x13C7u), HAL_RAM8(0x13C6u), HAL_RAM8(0x13C5u)
        };
        fast_sm_E9_AD66(0u, 6u, buf, 0x7Cu, 0x2D8Au);
    }
    com_e9_fn_E9_AC52(HAL_RAM16(0x132Au), 0x7Cu, 0x2DBAu); /* VehSpeed_Filt */
    fast_fn_E9_ACAB(HAL_RAM8(0x132Cu), 0x7Cu, 0x2DC6u); /* VehMotion_Flag */
    fast_fn_E9_ACAB((((HAL_RAM8(0x1316u) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x2DD2u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1336u), 0x7Cu, 0x2DDEu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Du) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x2742u);
    fast_fn_E9_ACAB(HAL_RAM8(0x13B1u), 0x7Cu, 0x2736u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Du) & 0x80u) != 0u) ? 1u : 0u), 0x7Cu, 0x271Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x131Eu) & 0x01u, 0x7Cu, 0x272Au);
    fast_fn_E9_ACAB((HAL_RAM8(0x131Eu) & 0x02u) >> 1u, 0x7Cu, 0x2916u);
    fast_fn_E9_ACAB((HAL_RAM8(0x131Eu) & 0x04u) >> 2u, 0x7Cu, 0x290Au);
    fast_fn_E9_ACAB((HAL_RAM8(0x131Eu) & 0x08u) >> 3u, 0x7Cu, 0x28FEu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Eu) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x26BEu);
    fast_fn_E9_ACAB(HAL_RAM8(0x131Fu), 0x7Cu, 0x280Eu);
    fast_fn_E9_ACAB((HAL_RAM8(0x1315u) & 0x02u) >> 1u, 0x7Cu, 0x2A5Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x13C2u), 0x7Cu, 0x2802u);
    fast_fn_E9_ACAB(HAL_RAM8(0x13C3u), 0x7Cu, 0x2886u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Cu) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x2676u);
    fast_fn_E9_ACAB(HAL_RAM8(0x130Fu), 0x7Cu, 0x2E1Au); /* VehMode_0Norm_3Transp_5Crash */
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Bu) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x2E4Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x1310u), 0x7Cu, 0x2E56u); /* PowerMode_0Off_9Crank */
    fast_fn_E9_ACAB(HAL_RAM8(0x1312u), 0x7Cu, 0x2E62u); /* EngineRunState */
    com_e9_fn_E9_AC52(HAL_RAM16(0x132Au), 0x7Cu, 0x2EAAu); /* VehSpeed_Filt */
    fast_fn_E9_ACAB(HAL_RAM8(0x1336u), 0x7Cu, 0x2EB6u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1334u), 0x7Cu, 0x1872u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1318u) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x18A2u);
    fast_fn_E9_ACAB((HAL_RAM8(0x1318u) & 0x04u) >> 2u, 0x7Cu, 0x18AEu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1317u) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x18BAu); /* CAN_ACClutch04_ColdLoad08_AutoLamp40 */
    fast_fn_E9_ACAB(HAL_RAM8(0x133Du), 0x7Cu, 0x18C6u); /* CAN_BacklightDim */
    fast_fn_E9_ACAB((((HAL_RAM8(0x1318u) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x18DEu);
    fast_fn_E9_ACAB(HAL_RAM8(0x1310u), 0x7Cu, 0x18EAu); /* PowerMode_0Off_9Crank */
    fast_fn_E9_ACAB(HAL_RAM8(0x1311u), 0x7Cu, 0x18F6u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1318u) & 0x80u) != 0u) ? 1u : 0u), 0x7Cu, 0x190Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x13BBu), 0x7Cu, 0x1932u);
    fast_fn_E9_ACAB(HAL_RAM8(0x142Du) & 0x01u, 0x7Cu, 0x18D2u);
    fast_fn_E9_ACAB(HAL_RAM8(0x13BFu), 0x7Cu, 0x188Au);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Eu) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x1A2Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x134Bu), 0x7Cu, 0x1A3Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x1326u), 0x7Cu, 0x1E12u);
    fast_fn_E9_ACAB((HAL_RAM8(0x131Du) & 0x02u) >> 1u, 0x7Cu, 0x1E2Au);
    fast_fn_E9_ACAB((((HAL_RAM8(0x1317u) & 0x80u) != 0u) ? 1u : 0u), 0x7Cu, 0x1E36u); /* CAN_ACClutch04_ColdLoad08_AutoLamp40 */
    fast_fn_E9_ACAB((HAL_RAM8(0x13DFu) & 0x03u) | (HAL_RAM8(0x13E0u) & 0xFCu), 0x7Cu, 0x1A5Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x13B8u), 0x7Cu, 0x1A76u);
    fast_fn_E9_ACAB(HAL_RAM8(0x13B9u), 0x7Cu, 0x1A6Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x1316u) & 0x01u, 0x7Cu, 0x1E5Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x1340u), 0x7Cu, 0x1E8Au);
    com_e9_fn_E9_AC52(HAL_RAM16(0x134Fu), 0x7Cu, 0x1A82u);
    fast_fn_E9_ACAB((HAL_RAM8(0x1316u) & 0x04u) >> 2u, 0x7Cu, 0x1E96u);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Eu) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x1A8Eu);
    fast_fn_E9_ACAB((HAL_RAM8(0x1319u) & 0x08u) >> 3u, 0x7Cu, 0x1EBAu);
    fast_fn_E9_ACAB(HAL_RAM8(0x15C9u), 0x7Cu, 0x1A0Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x1322u), 0x7Cu, 0x1A22u); /* CAN_DoorAjar */
    fast_fn_E9_ACAB((((HAL_RAM8(0x1317u) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x1A46u); /* CAN_ACClutch04_ColdLoad08_AutoLamp40 */
    fast_fn_E9_ACAB(HAL_RAM8(0x1310u), 0x7Cu, 0x1A52u); /* PowerMode_0Off_9Crank */
    fast_fn_E9_ACAB((((HAL_RAM8(0x120Cu) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x1A16u);
    {
        const uint8_t buf[8] = {
            HAL_RAM8(0x138Cu), HAL_RAM8(0x138Bu), HAL_RAM8(0x138Au), HAL_RAM8(0x1389u),
            HAL_RAM8(0x1388u), HAL_RAM8(0x1387u), HAL_RAM8(0x1386u), HAL_RAM8(0x1385u)
        };
        fast_sm_E9_AD66(0u, 8u, buf, 0x7Cu, 0x1AEEu);
    }
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Cu) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x1E66u);
    fast_fn_E9_ACAB((HAL_RAM8(0x131Cu) & 0x08u) >> 3u, 0x7Cu, 0x1E72u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1365u), 0x7Cu, 0x1D9Au); /* BMS_BattType */
    fast_fn_E9_ACAB((HAL_RAM8(0x131Bu) & 0x02u) >> 1u, 0x7Cu, 0x1DA6u);
    fast_fn_E9_ACAB(HAL_RAM8(0x137Au), 0x7Cu, 0x1DB2u);
    fast_fn_E9_ACAB(HAL_RAM8(0x137Au) >> 1u, 0x7Cu, 0x1DBEu);
    fast_fn_E9_ACAB(HAL_RAM8(0x137Au) >> 2u, 0x7Cu, 0x1DCAu);
    fast_fn_E9_ACAB(HAL_RAM8(0x137Au) >> 3u, 0x7Cu, 0x1DD6u);
    fast_fn_E9_ACAB((HAL_RAM8(0x131Du) & 0x04u) >> 2u, 0x7Cu, 0x1DFAu);
    fast_fn_E9_ACAB(HAL_RAM8(0x1363u), 0x7Cu, 0x1E06u);
    fast_fn_E9_ACAB((HAL_RAM8(0x131Du) & 0x08u) >> 3u, 0x7Cu, 0x1E42u);
    fast_fn_E9_ACAB((HAL_RAM8(0x131Du) & 0x02u) >> 1u, 0x7Cu, 0x1E2Au);
    fast_fn_E9_ACAB(HAL_RAM8(0x131Bu) & 0x01u, 0x7Cu, 0x1E4Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x1364u), 0x7Cu, 0x1E7Eu);
    fast_fn_E9_ACAB(HAL_RAM8(0x13A7u), 0x7Cu, 0x1EA2u);
    fast_fn_E9_ACAB((HAL_RAM8(0x1316u) & 0x02u) >> 1u, 0x7Cu, 0x1EAEu);
    fast_fn_E9_ACAB((((HAL_RAM8(0x131Bu) & 0x80u) != 0u) ? 1u : 0u), 0x7Cu, 0x1ED2u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1419u), 0x7Cu, 0x1DE2u);
    fast_fn_E9_ACAB(HAL_RAM8(0x1425u), 0x7Cu, 0x1E1Eu);

    if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37FAu)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x1422u), 0x7Cu, 0x149Au);
    }
    if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37DBu)) != 0u) {
        fast_fn_E9_ACAB((HAL_RAM8(0x13D1u) & 0x04u) >> 2u, 0x7Cu, 0x14A6u);
    }
    if (sys_core_helper_9c17(0u, &HAL_RAM8(0x37FBu)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x1424u), 0x7Cu, 0x15DEu);
    }
    if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37F4u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x141Au), 0x7Cu, 0x11EEu);
    }
    if (sys_core_helper_9c17(0u, &HAL_RAM8(0x37F5u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x141Bu), 0x7Cu, 0x14EEu);
    }
    if (sys_core_helper_9c17(0u, &HAL_RAM8(0x37EEu)) != 0u) {
        fast_fn_E9_ACAB((HAL_RAM8(0x1416u) & 0x08u) >> 3u, 0x7Cu, 0x14E2u);
    }
    if (sys_core_helper_9c17(5u, &HAL_RAM8(0x37B7u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x132Eu), 0x7Cu, 0x25DAu);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37F8u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x141Eu), 0x7Cu, 0x11D6u);
    }
    if (sys_core_helper_9c17(3u, &HAL_RAM8(0x37ADu)) != 0u) {
        fast_fn_E9_ACAB((((HAL_RAM8(0x131Du) & 0x10u) != 0u) ? 1u : 0u), 0x7Cu, 0x2646u);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37BFu)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x133Fu), 0x7Cu, 0x2652u); /* LIN_AlarmSiren_Cmd */
    }
    if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37D1u)) != 0u) {
        com_e9_fn_E9_AC52(HAL_RAM16(0x1397u), 0x7Cu, 0x26B2u);
    }
    if (sys_core_helper_9c17(3u, &HAL_RAM8(0x37BEu)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x133Eu), 0x7Cu, 0x125Au);
        fast_fn_E9_ACAB(HAL_RAM8(0x133Eu), 0x7Cu, 0x26CAu);
        fast_fn_E9_ACAB(HAL_RAM8(0x133Eu), 0x7Cu, 0x2E26u);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37A5u)) != 0u) {
        fast_fn_E9_ACAB((HAL_RAM8(0x1319u) & 0x04u) >> 2u, 0x7Cu, 0x275Au);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37A2u)) != 0u) {
        fast_fn_E9_ACAB((((HAL_RAM8(0x1318u) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x277Eu);
    }
    if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37DCu)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x13D5u), 0x7Cu, 0x27AEu);
        fast_fn_E9_ACAB(HAL_RAM8(0x13D4u), 0x7Cu, 0x27BAu);
        fast_fn_E9_ACAB(HAL_RAM8(0x13D3u), 0x7Cu, 0x27C6u);
        fast_fn_E9_ACAB(HAL_RAM8(0x13D6u), 0x7Cu, 0x27D2u);
        fast_fn_E9_ACAB(HAL_RAM8(0x13D2u), 0x7Cu, 0x27DEu);
        fast_fn_E9_ACAB(HAL_RAM8(0x13D7u), 0x7Cu, 0x27EAu);
    }
    if (sys_core_helper_9c17(1u, &HAL_RAM8(0x379Du)) != 0u) {
        fast_fn_E9_ACAB((HAL_RAM8(0x1317u) & 0x08u) >> 3u, 0x7Cu, 0x13AAu); /* CAN_ACClutch04_ColdLoad08_AutoLamp40 */
    }
    com_e9_fn_E9_9590();
    if (sys_core_helper_9c17(3u, &HAL_RAM8(0x37C3u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x134Au), 0x7Cu, 0x283Eu);
    }
    if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37A9u)) != 0u) {
        fast_fn_E9_ACAB((((HAL_RAM8(0x131Au) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x2856u);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x3795u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x1314u), 0x7Cu, 0x28DAu);
    }
    if (sys_core_helper_9c17(5u, &HAL_RAM8(0x379Fu)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x1318u) & 0x01u, 0x7Cu, 0x13FEu);
        fast_fn_E9_ACAB(HAL_RAM8(0x1318u) & 0x01u, 0x7Cu, 0x296Au);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37B0u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x1323u), 0x7Cu, 0x29E2u);
    }
    if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37D2u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x1399u), 0x7Cu, 0x2A1Eu);
    }
    if (sys_core_helper_9c17(6u, &HAL_RAM8(0x37B6u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x132Du), 0x7Cu, 0x1482u); /* BMS_LoadShedStage */
        fast_fn_E9_ACAB(HAL_RAM8(0x132Du), 0x7Cu, 0x2ABAu); /* BMS_LoadShedStage */
    }
    if (sys_core_helper_9c17(3u, &HAL_RAM8(0x37A1u)) != 0u) {
        fast_fn_E9_ACAB((((HAL_RAM8(0x1318u) & 0x20u) != 0u) ? 1u : 0u), 0x7Cu, 0x2A72u);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37D6u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x13ADu), 0x7Cu, 0x2A8Au);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37A7u)) != 0u) {
        fast_fn_E9_ACAB((((HAL_RAM8(0x1319u) & 0x40u) != 0u) ? 1u : 0u), 0x7Cu, 0x2B02u);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37A4u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x1319u) & 0x01u, 0x7Cu, 0x2B32u);
    }
    if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37A3u)) != 0u) {
        fast_fn_E9_ACAB((((HAL_RAM8(0x1318u) & 0x80u) != 0u) ? 1u : 0u), 0x7Cu, 0x2B3Eu);
    }
    if (sys_core_helper_9c17(3u, &HAL_RAM8(0x37C4u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x134Cu), 0x7Cu, 0x2B4Au);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37CFu)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x137Bu), 0x7Cu, 0x2BAAu);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x379Bu)) != 0u) {
        fast_fn_E9_ACAB((HAL_RAM8(0x1317u) & 0x02u) >> 1u, 0x7Cu, 0x2BC2u); /* CAN_ACClutch04_ColdLoad08_AutoLamp40 */
    }
    if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37ACu)) != 0u) {
        fast_fn_E9_ACAB((HAL_RAM8(0x131Cu) & 0x04u) >> 2u, 0x7Cu, 0x2BFEu);
    }
    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37D9u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x13BEu), 0x7Cu, 0x25F2u);
    }
    if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37D8u)) != 0u) {
        fast_fn_E9_ACAB(HAL_RAM8(0x13BDu), 0x7Cu, 0x1EDEu);
    }
}

/**
 * @brief Poll 19 RX signal event descriptors (0x7D:02D8..0452) and latch flags,
 *        then dispatch to com_e9_fn_E9_96D3().
 *
 * Original symbol: com_e9_fn_E9_93FC @ 0x7A53FC [E9:93FC] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 2358-2520)
 */
void com_e9_fn_E9_93FC(void)
{
    static const rx_flag_poll_entry_t k_rx_flag_tbl[19] = {
        { 0x02D8u, 0x1572u, 0x01u, 0x38D3u },
        { 0x02EDu, 0x1572u, 0x02u, 0x38D4u },
        { 0x0302u, 0x1572u, 0x04u, 0x38D5u },
        { 0x0317u, 0x1572u, 0x08u, 0x38D6u },
        { 0x032Cu, 0x1572u, 0x10u, 0x38D7u },
        { 0x0341u, 0x1572u, 0x20u, 0x38D8u },
        { 0x0356u, 0x1572u, 0x40u, 0x38D9u },
        { 0x036Bu, 0x1572u, 0x80u, 0x38DAu },
        { 0x0380u, 0x1573u, 0x01u, 0x38DBu },
        { 0x0452u, 0x1576u, 0x20u, 0x38F3u },
        { 0x0395u, 0x1573u, 0x04u, 0x38DDu },
        { 0x03AAu, 0x1573u, 0x08u, 0x38DEu },
        { 0x03BFu, 0x1573u, 0x10u, 0x38DFu },
        { 0x03D4u, 0x1573u, 0x20u, 0x38E0u },
        { 0x03E9u, 0x1573u, 0x40u, 0x38E1u },
        { 0x03FEu, 0x1573u, 0x80u, 0x38E2u },
        { 0x0413u, 0x1574u, 0x01u, 0x38E3u },
        { 0x0428u, 0x1574u, 0x08u, 0x38E6u },
        { 0x043Du, 0x14BCu, 0x80u, 0x381Bu },
    };
    uint8_t i;

    for (i = 0u; i < 19u; i++) {
        if (hal_ea_fn_EA_A0E1(0x7Du, k_rx_flag_tbl[i].sig_ctrl_off) != 0u) {
            HAL_RAM8(k_rx_flag_tbl[i].flag_ram_addr) |= k_rx_flag_tbl[i].flag_mask;
            HAL_RAM8(k_rx_flag_tbl[i].shadow_ram_addr) = 0xFFu;
        }
    }

    com_e9_fn_E9_96D3();
}

/**
 * @brief Priority-multiplexed 6-byte TX payload packer for SIGCFG 0x7C:2826.
 *
 * Original symbol: com_e9_fn_E9_9590 @ 0x7A5590 [E9:9590] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 2526-2674)
 *
 * Evaluates 7 mutually exclusive feature/request gates (0x37C6..0x37C9,
 * 0x3823..0x3825 + 0x14C6/0x59B7) and packs a 5-byte body + 1-byte mux tag
 * (0x00, 0x20, 0x10, 0x11, 0x12, 0x7F, or 0x66) into 0x7C:2826 via E9:AD66.
 */
void com_e9_fn_E9_9590(void)
{
    uint8_t payload[6];

    if (sys_core_helper_9c17(2u, &HAL_RAM8(0x37C6u)) != 0u) {
        payload[0] = HAL_RAM8(0x1357u);
        payload[1] = HAL_RAM8(0x1358u);
        payload[2] = HAL_RAM8(0x1359u);
        payload[3] = HAL_RAM8(0x135Au);
        payload[4] = HAL_RAM8(0x135Bu);
        payload[5] = 0x00u;
    } else if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37C7u)) != 0u) {
        payload[0] = HAL_RAM8(0x135Du);
        payload[1] = HAL_RAM8(0x135Eu);
        payload[2] = HAL_RAM8(0x135Fu);
        payload[3] = HAL_RAM8(0x1360u);
        payload[4] = HAL_RAM8(0x1361u);
        payload[5] = 0x20u;
    } else if ((sys_core_helper_9c17(1u, &HAL_RAM8(0x3823u)) != 0u) &&
               ((HAL_RAM8(0x14C6u) & 0x02u) != 0u)) {
        payload[0] = 0u;
        payload[1] = 0u;
        payload[2] = 0u;
        payload[3] = 0u;
        payload[4] = 0u;
        payload[5] = 0x10u;
    } else if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37C8u)) != 0u) {
        if ((HAL_RAM8(0x59B7u) & 0x02u) != 0u) {
            return;
        }
        payload[0] = HAL_RAM8(0x1366u);
        payload[1] = HAL_RAM8(0x1367u);
        payload[2] = HAL_RAM8(0x1368u);
        payload[3] = HAL_RAM8(0x1369u);
        payload[4] = 0x00u;
        payload[5] = 0x11u;
    } else if (sys_core_helper_9c17(1u, &HAL_RAM8(0x37C9u)) != 0u) {
        if ((HAL_RAM8(0x59B7u) & 0x04u) != 0u) {
            return;
        }
        payload[0] = HAL_RAM8(0x136Au);
        payload[1] = HAL_RAM8(0x136Bu);
        payload[2] = HAL_RAM8(0x136Cu);
        payload[3] = HAL_RAM8(0x136Du);
        payload[4] = 0x00u;
        payload[5] = 0x12u;
    } else if ((sys_core_helper_9c17(1u, &HAL_RAM8(0x3824u)) != 0u) &&
               ((HAL_RAM8(0x14C6u) & 0x04u) != 0u)) {
        payload[0] = 0u;
        payload[1] = 0u;
        payload[2] = 0u;
        payload[3] = 0u;
        payload[4] = 0u;
        payload[5] = 0x7Fu;
    } else if ((sys_core_helper_9c17(1u, &HAL_RAM8(0x3825u)) != 0u) &&
               ((HAL_RAM8(0x14C6u) & 0x08u) != 0u)) {
        payload[0] = 0u;
        payload[1] = 0u;
        payload[2] = 0u;
        payload[3] = 0u;
        payload[4] = 0u;
        payload[5] = 0x66u;
    } else {
        return;
    }

    fast_sm_E9_AD66(0u, 6u, payload, 0x7Cu, 0x2826u);
}

static inline void hal_poll_rx_frame_entry(const rx_frame_poll_entry_t *e)
{
    if (hal_ea_fn_EA_A0E1(0x7Du, e->sig_ctrl_off) != 0u) {
        HAL_RAM8(e->flag_ram_addr) |= e->flag_mask;
        HAL_RAM8(e->shadow_ram_addr) = 0xFFu;
        if (e->ready_ram_addr != 0u) {
            HAL_RAM8(e->ready_ram_addr) = 0x01u; /* -0xFF -> 0x01 */
            isrb_sm_E9_AA34(0u, 8u, hal_can_rx_bank_slot(e->dst_buf_addr),
                            0x7Cu, e->sigcfg_off);
        }
    }
}

/**
 * @brief Poll 31 multi-byte RX frame descriptors (0x7D:0467..0746) and copy
 *        14 active 8-byte CAN RX payloads to RAM 0x4348..0x43B0.
 *
 * Original symbol: com_e9_fn_E9_96D3 @ 0x7A56D3 [E9:96D3] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 2675-3155)
 */
void com_e9_fn_E9_96D3(void)
{
    static const rx_frame_poll_entry_t k_rx_frame_tbl[31] = {
        { 0x0467u, 0x1575u, 0x04u, 0x38EDu, 0x0000u, 0x0000u, 0x0000u },
        { 0x047Cu, 0x1575u, 0x04u, 0x38EDu, 0x433Cu, 0x16FEu, 0x4358u },
        { 0x0491u, 0x1575u, 0x04u, 0x38EDu, 0x433Du, 0x170Au, 0x4360u },
        { 0x04A6u, 0x1575u, 0x08u, 0x38EEu, 0x0000u, 0x0000u, 0x0000u },
        { 0x04BBu, 0x1575u, 0x08u, 0x38EEu, 0x0000u, 0x0000u, 0x0000u },
        { 0x04D0u, 0x1575u, 0x08u, 0x38EEu, 0x433Au, 0x17FAu, 0x4348u },
        { 0x04E5u, 0x1575u, 0x08u, 0x38EEu, 0x433Bu, 0x1806u, 0x4350u },
        { 0x04FAu, 0x1575u, 0x10u, 0x38EFu, 0x0000u, 0x0000u, 0x0000u },
        { 0x050Fu, 0x1575u, 0x10u, 0x38EFu, 0x433Eu, 0x194Au, 0x4368u },
        { 0x0524u, 0x1575u, 0x10u, 0x38EFu, 0x4346u, 0x1956u, 0x43A8u },
        { 0x0539u, 0x1574u, 0x80u, 0x38EAu, 0x0000u, 0x0000u, 0x0000u },
        { 0x054Eu, 0x1574u, 0x80u, 0x38EAu, 0x433Fu, 0x197Au, 0x4370u },
        { 0x0563u, 0x1576u, 0x01u, 0x38F2u, 0x4340u, 0x193Eu, 0x4378u },
        { 0x0578u, 0x1576u, 0x01u, 0x38F2u, 0x0000u, 0x0000u, 0x0000u },
        { 0x058Du, 0x1576u, 0x01u, 0x38F2u, 0x0000u, 0x0000u, 0x0000u },
        { 0x05A2u, 0x1574u, 0x40u, 0x38E9u, 0x0000u, 0x0000u, 0x0000u },
        { 0x05B7u, 0x1574u, 0x40u, 0x38E9u, 0x0000u, 0x0000u, 0x0000u },
        { 0x05CCu, 0x1574u, 0x40u, 0x38E9u, 0x4342u, 0x1AA6u, 0x4388u },
        { 0x05E1u, 0x1574u, 0x40u, 0x38E9u, 0x4347u, 0x1AB2u, 0x43B0u },
        { 0x05F6u, 0x1575u, 0x01u, 0x38EBu, 0x0000u, 0x0000u, 0x0000u },
        { 0x060Bu, 0x1575u, 0x01u, 0x38EBu, 0x0000u, 0x0000u, 0x0000u },
        { 0x0620u, 0x1575u, 0x01u, 0x38EBu, 0x4341u, 0x1CDAu, 0x4380u },
        { 0x0635u, 0x1575u, 0x02u, 0x38ECu, 0x0000u, 0x0000u, 0x0000u },
        { 0x064Au, 0x1575u, 0x02u, 0x38ECu, 0x0000u, 0x0000u, 0x0000u },
        { 0x065Fu, 0x1575u, 0x02u, 0x38ECu, 0x0000u, 0x0000u, 0x0000u },
        { 0x0674u, 0x1575u, 0x02u, 0x38ECu, 0x0000u, 0x0000u, 0x0000u },
        { 0x0689u, 0x1575u, 0x02u, 0x38ECu, 0x0000u, 0x0000u, 0x0000u },
        { 0x069Eu, 0x1575u, 0x02u, 0x38ECu, 0x0000u, 0x0000u, 0x0000u },
        { 0x06B3u, 0x1575u, 0x02u, 0x38ECu, 0x0000u, 0x0000u, 0x0000u },
        { 0x06C8u, 0x1575u, 0x02u, 0x38ECu, 0x4343u, 0x1D3Au, 0x4390u },
        { 0x06DDu, 0x1575u, 0x40u, 0x38F0u, 0x0000u, 0x0000u, 0x0000u },
    };
    static const rx_frame_poll_entry_t k_rx_tail_tbl[5] = {
        { 0x06F2u, 0x1575u, 0x40u, 0x38F0u, 0x0000u, 0x0000u, 0x0000u },
        { 0x0707u, 0x1575u, 0x40u, 0x38F0u, 0x4345u, 0x1CF2u, 0x43A0u },
        { 0x071Cu, 0x1575u, 0x80u, 0x38F1u, 0x0000u, 0x0000u, 0x0000u },
        { 0x0731u, 0x1575u, 0x80u, 0x38F1u, 0x4344u, 0x1D46u, 0x4398u },
        { 0x0746u, 0x1575u, 0x80u, 0x38F1u, 0x0000u, 0x0000u, 0x0000u },
    };
    uint8_t i;

    for (i = 0u; i < 31u; i++) {
        hal_poll_rx_frame_entry(&k_rx_frame_tbl[i]);
    }

    for (i = 0u; i < 5u; i++) {
        hal_poll_rx_frame_entry(&k_rx_tail_tbl[i]);
    }
}

/* ========================================================================== */
/* Section 3: PPAGE 0xE9 Volcano Network, Mode, & Signal HAL (10 fns)         */
/* ========================================================================== */

/**
 * @brief Clear a signal event flag bit in RAM via its far event descriptor.
 *
 * Original symbol: com_e9_fn_E9_9B79 @ 0x7A5B79 [E9:9B79] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 3156-3180)
 *
 * @param sig_page GPAGE of 0x15-byte event descriptor (e.g., 0x7D).
 * @param sig_addr Offset of event descriptor (+0x0C = RAM ptr, +0x14 = bitmask).
 */
void com_e9_fn_E9_9B79(uint8_t sig_page, uint16_t sig_addr)
{
    cw_far_ptr_t desc = { sig_page, sig_addr };
    uint16_t ram_addr = volcano_gread16_at(desc, 0x0Cu);
    uint8_t  bitmask  = volcano_gread8_at(desc, 0x14u);
    volatile uint8_t *flag_ptr = hal_ram_u8_ptr(ram_addr);

    *flag_ptr &= ~bitmask;
}

/**
 * @brief Test and optionally propagate a signal RX/TX event through the Volcano
 *        network/mode event linked list and dispatch callback.
 *
 * Original symbol: com_e9_tbl_E9_9B8D @ 0x7A5B8D [E9:9B8D] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 3182-3430)
 *
 * @param sig_page GPAGE of 0x15-byte event descriptor.
 * @param sig_addr Offset of event descriptor.
 * @return 1 if event is currently latched or triggered callback latch; 0 otherwise.
 */
uint8_t com_e9_tbl_E9_9B8D(uint8_t sig_page, uint16_t sig_addr)
{
    cw_far_ptr_t desc = { sig_page, sig_addr };
    cw_far_ptr_t evt_bmp_ptr = volcano_gread_far_ptr_at(desc, 0x11u);
    uint8_t net_idx;
    cw_far_ptr_t net_desc;
    volatile volcano_net_ram_t *ram_state;
    cw_far_ptr_t mode_ptr;
    uint16_t sig_mask_hi;
    uint16_t sig_mask_lo;
    uint16_t mode_mask_hi;
    uint16_t mode_mask_lo;

    if (volcano_far_ptr_is_null(evt_bmp_ptr)) {
        uint16_t flag_addr = volcano_gread16_at(desc, 0x0Cu);
        uint8_t  mask      = volcano_gread8_at(desc, 0x14u);
        return ((*hal_ram_u8_ptr(flag_addr) & mask) != 0u) ? 1u : 0u;
    }

    net_idx  = volcano_gread8_at(desc, 0x05u);
    net_desc = volcano_net_desc_by_idx(net_idx);

    ram_state = volcano_net_at(net_desc);
    mode_ptr  = volcano_resolve_mode_ptr(ram_state->active_mode_idx);

    if (volcano_far_ptr_is_null(mode_ptr)) {
        return 0u;
    }

    sig_mask_hi  = volcano_gread16(evt_bmp_ptr);
    sig_mask_lo  = volcano_gread16_at(evt_bmp_ptr, 2u);
    mode_mask_hi = volcano_gread16_at(mode_ptr, 0x12u);
    mode_mask_lo = volcano_gread16_at(mode_ptr, 0x14u);

    if (volcano_mask32_disjoint(sig_mask_hi, sig_mask_lo, mode_mask_hi, mode_mask_lo)) {
        return 0u;
    }

    /* Call network handler cb at net_desc + 0x32 (indexed by evt_bmp[+0x04] * 3) */
    {
        uint8_t slot_idx = volcano_gread8_at(evt_bmp_ptr, 4u);
        cw_far_fn_t cb_fn = volcano_net_slot_cb(net_desc, slot_idx);
        uint8_t cb_active = hal_cw_call_ind_ptr2_u8(cb_fn, evt_bmp_ptr, desc);

        uint16_t flag_addr = volcano_gread16_at(desc, 0x0Cu);
        uint8_t  mask      = volcano_gread8_at(desc, 0x14u);

        if ((*hal_ram_u8_ptr(flag_addr) & mask) != 0u) {
            return 1u;
        }
        if (cb_active == 0u) {
            return 0u;
        }

        /* Propagate event bit down circular/self-linked descriptor chain (+0x0E..+0x10) */
        cw_far_ptr_t cur = desc;
        do {
            uint16_t cur_flag_addr = volcano_gread16_at(cur, 0x0Cu);
            uint8_t  cur_mask      = volcano_gread8_at(cur, 0x14u);
            *hal_ram_u8_ptr(cur_flag_addr) |= cur_mask;
            cur = volcano_gread_far_ptr_at(cur, 0x0Eu);
        } while (cw_far_ptr_cmp(cur, desc) != 0);

        return 1u;
    }
}

/**
 * @brief Query whether a Volcano network currently has a mode-change pending.
 *
 * Original symbol: com_e9_fn_E9_9CF3 @ 0x7A5CF3 [E9:9CF3] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 3432-3455)
 *
 * @return ram_net[+0x42] (non-zero when mode switch is queued).
 */
uint8_t com_e9_fn_E9_9CF3(uint8_t net_page, uint16_t net_addr)
{
    cw_far_ptr_t net_desc = { net_page, net_addr };
    volatile volcano_net_ram_t *ram_net = volcano_net_at(net_desc);
    return ram_net->mode_change_req;
}

/**
 * @brief Queue a new Volcano communication mode for a network descriptor.
 *
 * Original symbol: com_e9_fn_E9_9D20 @ 0x7A5D20 [E9:9D20] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 3457-3500)
 *
 * Sets ram_net->mode_change_req = 1 and ram_net->pending_mode_idx = mode_desc[+0x9E].
 * @return mode_page (raw B register value returned in assembly).
 */
uint8_t com_e9_fn_E9_9D20(uint8_t mode_page, uint16_t mode_addr, uint8_t net_page, uint16_t net_addr)
{
    cw_far_ptr_t net_desc  = { net_page, net_addr };
    cw_far_ptr_t mode_desc = { mode_page, mode_addr };
    volatile volcano_net_ram_t *ram_net = volcano_net_at(net_desc);
    uint8_t mode_id = volcano_gread8_at(mode_desc, 0x9Eu);

    ram_net->mode_change_req  = 1u;
    ram_net->pending_mode_idx = mode_id;
    return mode_page;
}

/**
 * @brief Invoke per-frame Volcano TX/status callback if bitmask matches active mode.
 *
 * Original symbol: com_e9_tbl_E9_9E89 @ 0x7A5E89 [E9:9E89] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 3502-3842)
 *
 * @return 2 if descriptor mask is zero, 3 if network mode is null, else callback status.
 */
uint8_t com_e9_tbl_E9_9E89(uint8_t evt_page, uint16_t evt_addr)
{
    cw_far_ptr_t evt_desc = { evt_page, evt_addr };
    uint8_t net_idx = volcano_gread8_at(evt_desc, 0x05u);
    cw_far_ptr_t net_desc = volcano_net_desc_by_idx(net_idx);
    volatile volcano_net_ram_t *ram_net = volcano_net_at(net_desc);
    cw_far_ptr_t mode_ptr = volcano_resolve_mode_ptr(ram_net->active_mode_idx);

    uint16_t evt_hi = volcano_gread16(evt_desc);
    uint16_t evt_lo = volcano_gread16_at(evt_desc, 2u);
    uint16_t mode_hi;
    uint16_t mode_lo;

    if ((evt_hi == 0u) && (evt_lo == 0u)) {
        return 2u;
    }
    if (volcano_far_ptr_is_null(mode_ptr)) {
        return 3u;
    }

    mode_hi = volcano_gread16_at(mode_ptr, 0x12u);
    mode_lo = volcano_gread16_at(mode_ptr, 0x14u);
    if (volcano_mask32_disjoint(evt_hi, evt_lo, mode_hi, mode_lo)) {
        return 2u;
    }

    {
        uint8_t slot_idx = volcano_gread8_at(evt_desc, 0x04u);
        cw_far_fn_t cb_fn = volcano_net_slot_cb(net_desc, slot_idx);
        return hal_cw_call_ind_ptr2_u8(cb_fn, mode_ptr, evt_desc);
    }
}

/**
 * @brief Trigger asynchronous RX/TX action callback for a descriptor when not in
 *        a pending mode-transition state.
 *
 * Original symbol: com_e9_tbl_E9_A06F @ 0x7A606F [E9:A06F] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 3970-4097)
 */
void com_e9_tbl_E9_A06F(uint8_t evt_page, uint16_t evt_addr)
{
    cw_far_ptr_t evt_desc = { evt_page, evt_addr };
    uint8_t net_idx = volcano_gread8_at(evt_desc, 0x05u);
    cw_far_ptr_t net_desc = volcano_net_desc_by_idx(net_idx);
    volatile volcano_net_ram_t *ram_net = volcano_net_at(net_desc);
    cw_far_ptr_t mode_ptr = volcano_resolve_mode_ptr(ram_net->active_mode_idx);

    uint16_t evt_hi = volcano_gread16(evt_desc);
    uint16_t evt_lo = volcano_gread16_at(evt_desc, 2u);
    uint16_t mode_hi;
    uint16_t mode_lo;

    if ((evt_hi == 0u) && (evt_lo == 0u)) {
        return;
    }
    if (volcano_far_ptr_is_null(mode_ptr)) {
        return;
    }
    if (ram_net->mode_change_req != 0u) {
        return;
    }

    mode_hi = volcano_gread16_at(mode_ptr, 0x12u);
    mode_lo = volcano_gread16_at(mode_ptr, 0x14u);
    if (volcano_mask32_disjoint(evt_hi, evt_lo, mode_hi, mode_lo)) {
        return;
    }

    {
        uint8_t slot_idx = volcano_gread8_at(evt_desc, 0x04u);
        cw_far_fn_t cb_fn = volcano_net_slot_cb(net_desc, slot_idx);
        hal_cw_call_ind_ptr2(cb_fn, mode_ptr, evt_desc);
    }
}

/**
 * @brief Periodic Volcano network housekeeping & event action dispatcher.
 *
 * Original symbol: com_e9_fn_E9_A160 @ 0x7A6160 [E9:A160] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 4098-4785, switch @ 0x7A6447 decoded)
 *
 * Phase 1: Walks 0x7D:0000[] (stride 0x45); masks 32-byte notification bitmaps
 *          against active mode masks and invokes cb_14/mode-change notification
 *          when matched flags change.
 * Phase 2: Walks mode_desc->evt_list (stride 0x17) and executes 15-way opcode
 *          switch (cases 0..14): payload byte copy (+0x40..+0x47 -> dst[0..7])
 *          and RAM status bit set/clear.
 */
void com_e9_fn_E9_A160(void)
{
    cw_far_ptr_t net_desc = { 0x7Du, VOLCANO_NET_TABLE_ADDR };

    while (1) {
        cw_far_ptr_t sigcfg_ptr = volcano_gread_far_ptr(net_desc.page, net_desc.addr);
        volatile volcano_net_ram_t *ram_net;
        cw_far_ptr_t mode_ptr;
        uint8_t i;

        if (volcano_far_ptr_is_null(sigcfg_ptr)) {
            break;
        }

        ram_net = volcano_net_at(net_desc);
        mode_ptr = volcano_resolve_mode_ptr(ram_net->active_mode_idx);

        if ((ram_net->active_mode_idx != 0u) && !volcano_far_ptr_is_null(mode_ptr)) {
            /* Mask 16 bitmap words at ram_net[0x00..0x1E] */
            for (i = 0u; i < 16u; i++) {
                uint16_t m = volcano_gread16_at(mode_ptr, i * 2u);
                ram_net->rx_evt_bitmap[i] &= m;
            }
        }
        net_desc.addr += VOLCANO_NET_DESC_STRIDE;
    }

    /* Phase 2: Process stride-0x17 notification/payload copy actions */
    {
        cw_far_ptr_t evt = volcano_gread_far_ptr(0x7Du, VOLCANO_EVT_POLL_TBL_ADDR);
        while (!volcano_far_ptr_is_null(evt)) {
            uint8_t opcode = volcano_gread8_at(evt, 0x12u);
            if (opcode == 0u) {
                break;
            }

            if (opcode <= 0x0Eu) {
                cw_far_ptr_t sub_ptr = volcano_gread_far_ptr(evt.page, evt.addr);
                uint16_t dst_addr    = volcano_gread16_at(evt, 0x0Cu);
                uint8_t  bit_idx     = volcano_gread8_at(evt, 0x0Fu);
                volatile uint8_t *dst_ptr = hal_ram_u8_ptr(dst_addr);

                switch (opcode) {
                case 1u:
                    *dst_ptr &= ~(1u << bit_idx);
                    break;
                case 4u:
                case 5u:
                    if (bit_idx != 0u) {
                        *dst_ptr |= (1u << bit_idx);
                    } else {
                        *dst_ptr &= ~0x01u;
                    }
                    break;
                case 7u:
                case 8u:
                case 9u:
                case 10u:
                case 11u:
                case 12u:
                case 13u:
                case 14u: {
                    /* Copy payload byte [0x40..0x47] from sub-network frame into dst_ptr[0..7] */
                    uint8_t b_idx = opcode - 7u;
                    cw_far_ptr_t sub_frame = volcano_gread_far_ptr_at(evt, 0x0Fu);
                    dst_ptr[b_idx] = volcano_gread8_at(sub_frame, 0x40u + b_idx);
                    break;
                }
                default:
                    (void)sub_ptr;
                    break;
                }
            }
            evt.addr += VOLCANO_EVT_DESC_STRIDE_17;
        }
    }
}

/**
 * @brief Commit queued Volcano communication mode transitions and signal TX flags.
 *
 * Original symbol: com_e9_fn_E9_A5DF @ 0x7A65DF [E9:A5DF] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 4818-5253)
 */
void com_e9_fn_E9_A5DF(void)
{
    cw_far_ptr_t net_desc = { 0x7Du, VOLCANO_NET_TABLE_ADDR };

    /* Pass 1: Commit mode transitions on networks with mode_change_req != 0 */
    while (1) {
        cw_far_ptr_t sigcfg_ptr = volcano_gread_far_ptr(net_desc.page, net_desc.addr);
        volatile volcano_net_ram_t *ram_net;
        cw_far_ptr_t cur_mode;

        if (volcano_far_ptr_is_null(sigcfg_ptr)) {
            break;
        }

        ram_net = volcano_net_at(net_desc);
        cur_mode = volcano_resolve_mode_ptr(ram_net->active_mode_idx);

        if ((ram_net->mode_change_req != 0u) && !volcano_far_ptr_is_null(cur_mode)) {
            cw_far_fn_t pre_cb = volcano_gread_far_fn_at(net_desc, 0x14u);
            if (hal_cw_call_ind_u8(pre_cb) == 0u) {
                cw_far_ptr_t new_mode = volcano_resolve_mode_ptr(ram_net->pending_mode_idx);
                cw_far_fn_t tx_init_cb = volcano_gread_far_fn_at(cur_mode, 0x78u);
                cw_far_fn_t post_cb    = volcano_gread_far_fn_at(net_desc, 0x0Bu);
                uint8_t i;

                hal_cw_call_ind_ptr2(tx_init_cb, new_mode, net_desc);
                ram_net->mode_change_req = 0u;

                for (i = 0u; i < 16u; i++) {
                    uint16_t mask = volcano_gread16_at(cur_mode, 0x5Eu + i * 2u);
                    ram_net->notif_bitmap[i] &= mask;
                }

                ram_net->active_mode_page = new_mode.page;
                ram_net->active_mode_addr = new_mode.addr;
                cw_call_ind(post_cb);
            }
        }

        net_desc.addr += VOLCANO_NET_DESC_STRIDE;
    }

    /* Pass 2: Flush pending TX confirmation flags in 0x7D:121C (stride 0x15) */
    {
        cw_far_ptr_t evt = { 0x7Du, VOLCANO_EVT_POLL_TBL_ADDR };
        while (1) {
            cw_far_ptr_t frame_ptr = volcano_gread_far_ptr(evt.page, evt.addr);
            uint8_t  slot_shift;
            uint16_t tx_buf_base;
            volatile uint8_t *flag_ptr;

            if (volcano_far_ptr_is_null(frame_ptr)) {
                break;
            }

            slot_shift = ((volcano_gread8_at(frame_ptr, 0x06u) & 0xE0u) >> 5u) + 1u;
            tx_buf_base = volcano_gread16(frame_ptr);
            flag_ptr = hal_ram_u8_ptr(tx_buf_base - slot_shift);

            if (*flag_ptr != 0u) {
                uint16_t dst_addr = volcano_gread16_at(evt, 0x0Cu);
                uint8_t  or_mask  = volcano_gread8_at(evt, 0x14u);
                *flag_ptr = 0u;
                *hal_ram_u8_ptr(dst_addr) |= or_mask;
            }

            evt.addr += VOLCANO_EVT_DESC_STRIDE_15;
        }
    }
}

/**
 * @brief Read and shift-right an 8-bit/bitfield signal via SIGCFG descriptor.
 *
 * Original symbol: com_e9_fn_E9_AA10 @ 0x7A6A10 [E9:AA10] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 5278-5296)
 */
uint8_t com_e9_fn_E9_AA10(uint8_t sig_page, uint16_t sig_addr)
{
    cw_far_ptr_t sig_desc = { sig_page, sig_addr };
    uint16_t src_addr = volcano_gread16(sig_desc);
    uint8_t  mask     = volcano_gread8_at(sig_desc, 0x06u);
    uint8_t  shift    = volcano_gread8_at(sig_desc, 0x07u);
    uint8_t  val      = *hal_ram_u8_ptr(src_addr) & mask;

    while (shift != 0u) {
        val >>= 1u;
        shift--;
    }
    return val;
}

/**
 * @brief Advance logical sub-network RX/TX state machine, copy active RX frames
 *        under critical section, and fire notifications.
 *
 * Original symbol: com_e9_tbl_E9_ADED @ 0x7A6DED [E9:ADED] [CONFIRMED]
 * Disassembly:     disasm/pages/page_E9.asm (lines 5897-6411)
 *
 * @return 1 if an RX frame matched active mode and updated evt_counter_59, else 0.
 */
uint8_t com_e9_tbl_E9_ADED(uint8_t net_page, uint16_t net_addr)
{
    cw_far_ptr_t net_desc = { net_page, net_addr };
    volatile volcano_net_ram_t *ram_net;
    volatile volcano_sub_ram_t *sub_ram;
    cw_far_ptr_t mode_ptr;
    uint8_t  ctrl;
    uint8_t  state_nibble;
    uint8_t  evt_code;
    bool     mode_matched = false;
    uint8_t  i;
    bool     any_pending = false;

    /* Physical controllers (flags bit 0 = 1) exit immediately */
    if ((volcano_gread8_at(net_desc, 0x43u) & 0x01u) != 0u) {
        return 0u;
    }

    ram_net = volcano_net_at(net_desc);
    sub_ram = volcano_sub_at(net_desc);
    mode_ptr = volcano_resolve_mode_ptr(ram_net->active_mode_idx);

    ctrl = sub_ram->ctrl_state_56;
    state_nibble = ctrl & 0x0Fu;
    evt_code     = ctrl & 0x70u;

    /* Unpack 8-byte active RX frame if state_nibble == 8 */
    if (state_nibble == 8u) {
        cw_far_ptr_t rx_ptr = { sub_ram->active_rx_page, sub_ram->active_rx_addr };
        uint16_t dst_addr  = volcano_gread16_at(rx_ptr, 0x08u);
        uint8_t  byte_mask = volcano_gread8_at(rx_ptr, 0x0Fu);
        uint16_t flg_addr  = volcano_gread16(rx_ptr);
        uint8_t  flg_mask  = volcano_gread8_at(rx_ptr, 0x0Au);
        volatile uint8_t *dst_p = hal_ram_u8_ptr(dst_addr);
        uint8_t src_idx = 0u;

        while (byte_mask != 0u) {
            if ((byte_mask & 0x01u) != 0u) {
                *dst_p++ = sub_ram->rx_payload[src_idx];
            }
            byte_mask >>= 1u;
            src_idx++;
        }
        *hal_ram_u8_ptr(flg_addr) |= flg_mask;
        state_nibble = 1u;
        sub_ram->ctrl_state_56 = (sub_ram->ctrl_state_56 & 0xF0u) | 1u;
    }

    if ((ctrl & 0x80u) != 0u) {
        /* Top-half notification already active */
        if ((state_nibble == 1u) && (evt_code == 0x40u)) {
            cw_far_fn_t cb_23 = volcano_gread_far_fn_at(net_desc, 0x23u);
            sub_ram->ctrl_state_56 &= 0x80u;
            ram_net->tx_pending_flag = 1u;
            cw_call_ind(cb_23);
            return 0u;
        }
        goto check_mode_match;
    }

    if (evt_code == 0u) {
        sub_ram->ctrl_state_56 &= 0x80u;
        return 0u;
    }

    /* Dequeue next RX frame descriptor if state_nibble == 1 and evt_counter_59 != 0 */
    if ((state_nibble == 1u) && (sub_ram->evt_counter_59 != 0u) && !volcano_far_ptr_is_null(mode_ptr)) {
        cw_far_ptr_t m_ptr = volcano_gread_far_ptr_at(mode_ptr, 0x04u);
        while ((volcano_gread8_at(m_ptr, 0x0Du) & 0x08u) != 0u) {
            uint16_t rx_flg_addr = volcano_gread16(m_ptr);
            uint8_t  rx_flg_mask = volcano_gread8_at(m_ptr, 0x0Au);
            if ((*hal_ram_u8_ptr(rx_flg_addr) & rx_flg_mask) != 0u) {
                sub_ram->active_mode_page = ram_net->active_mode_page;
                sub_ram->active_mode_addr = ram_net->active_mode_addr;
                sub_ram->mode_flag_50     = ram_net->tx_pending_flag;

                ram_net->active_mode_page = volcano_gread8_at(m_ptr, 0x02u);
                ram_net->active_mode_addr = volcano_gread16_at(m_ptr, 0x03u);
                ram_net->tx_pending_flag  = 1u;
                *hal_ram_u8_ptr(rx_flg_addr) &= ~rx_flg_mask;
                sub_ram->evt_counter_59--;
                break;
            }
            m_ptr.addr += 0x10u;
        }
    }

    ram_net->tx_pending_flag--;
    if (ram_net->tx_pending_flag == 0u) {
        if (state_nibble != 1u) {
            cw_far_ptr_t active_rx = { sub_ram->active_rx_page, sub_ram->active_rx_addr };
            uint16_t or_val = volcano_gread16_at(active_rx, 0x0Eu);
            sub_ram->queue_word_52 |= or_val;
            if ((state_nibble >= 2u) && (state_nibble < 7u)) {
                sub_ram->queue_word_52 |= 0x0001u;
            } else if (state_nibble == 7u) {
                sub_ram->queue_word_52 |= 0x0004u;
            }
            cpu_sei();
            sub_ram->ctrl_state_56 = (sub_ram->ctrl_state_56 & 0xF0u) | 1u;
            cpu_cli();
        }

        cpu_sei();
        if (sub_ram->queue_word_54 != 0u) {
            sub_ram->queue_word_52 |= 0x0080u;
        }
        sub_ram->queue_word_54 = sub_ram->queue_word_52;
        sub_ram->queue_word_52 = 0u;
        cpu_cli();

        if (evt_code == 0x40u) {
            cw_far_fn_t cb_23 = volcano_gread_far_fn_at(net_desc, 0x23u);
            cpu_sei();
            sub_ram->ctrl_state_56 &= 0x80u;
            cpu_cli();
            ram_net->tx_pending_flag = 1u;
            cw_call_ind(cb_23);
            return 0u;
        }
    }

check_mode_match:
    for (i = 0u; i < 8u; i++) {
        if (sub_ram->evt_bitmap[i] != 0u) {
            any_pending = true;
            break;
        }
    }
    if (!any_pending && (sub_ram->queue_word_54 == 0u) && (sub_ram->queue_word_52 == 0u)) {
        goto finish;
    }

    if (evt_code == 0x40u) {
        cw_far_fn_t cb_23 = volcano_gread_far_fn_at(net_desc, 0x23u);
        cpu_sei();
        sub_ram->ctrl_state_56 &= 0x80u;
        cpu_cli();
        ram_net->tx_pending_flag = 1u;
        cw_call_ind(cb_23);
        return 0u;
    }

    if (!volcano_far_ptr_is_null(mode_ptr) &&
        (ram_net->mode_change_req == 0u) &&
        (ram_net->tx_pending_flag == 0u)) {
        cw_far_ptr_t rx_p = { ram_net->active_mode_page, ram_net->active_mode_addr };
        uint16_t next_a = volcano_gread16_at(rx_p, 0x22u);
        ram_net->tx_pending_flag = volcano_gread8_at(rx_p, 0x20u);
        ram_net->active_mode_addr = rx_p.addr + 0x22u;

        if (volcano_gread8_at(rx_p, 0x42u) == 0u) {
            if (next_a == 0u) {
                cw_far_ptr_t new_m = volcano_resolve_mode_ptr(ram_net->active_mode_idx);
                cw_far_ptr_t next_m = volcano_gread_far_ptr(new_m.page, new_m.addr);
                ram_net->active_mode_page = next_m.page;
                ram_net->active_mode_addr = next_m.addr;
            }
        }
    }

    if ((ram_net->tx_pending_flag == 1u) && !volcano_far_ptr_is_null(mode_ptr)) {
        cw_far_ptr_t m_hi = volcano_gread_far_ptr(mode_ptr.page, mode_ptr.addr);
        if ((m_hi.page == ram_net->active_mode_page) && (m_hi.addr == ram_net->active_mode_addr)) {
            sub_ram->evt_counter_59 = volcano_gread8_at(mode_ptr, 0x0Fu);
            mode_matched = true;
        }
    }

finish:
    return mode_matched ? 1u : 0u;
}
