/**
 * @file bcm_xgate_can.c
 * @brief Reverse-engineered XGATE RISC Coprocessor Volcano CAN TX/RX Engine
 *        located in Flash PPAGE 0xE1 (0x784400..0x784936 / XGATE 0x4400..0x4936).
 *
 * Covers disasm/decompiled_fixed.c lines 3-619 (originally merged by Ghidra into
 * a single garbled function `XGATE_Code_Start @ 0x784400`). Verified directly
 * against disasm/pages/page_E1.asm and XGATE RAM routines at 0x0F8000..0x0F8FB1.
 *
 * Architecture & Memory Map (XGATE local address space):
 *   - 0x0000..0x07FF : MCU peripheral registers (MSCAN0=0x0140, MSCAN1=0x0180,
 *                      MSCAN2=0x01C0, XGSWT=0x0398)
 *   - 0x0800..0x3FFF : Flash PPAGE 0xE0 -> Volcano SIGCFG (BV6N-14C403-BA.vbf),
 *                      including per-controller structs at 0x0920/0x0940/0x0960
 *   - 0x4000..0x7FFF : Flash PPAGE 0xE1 -> this code (executed in-place from Flash)
 *   - 0x8000..0xFFFF : 32 KB shared RAM (GPAGE 0x0F 0x0F8000..0x0FFFFF)
 *
 * Functions recovered from 0x784400..0x784910:
 *   1. xg_find_first_set_bit_256      @ 0x784400 [XG:4400..4446]
 *   2. xg_can_abort_lowest_prio_tx_buf @ 0x784448 [XG:4448..447E]
 *   3. xg_can_tx_schedule             @ 0x784480 [XG:4480..45EC]
 *   4. xg_can_tx_isr                  @ 0x7845EE [XG:45EE..4636]
 *   5. xg_can_rx_isr                  @ 0x784638 [XG:4638..4910]
 * Plus trailing descriptor & mask table @ 0x784912..0x784936 [XG:4912..4936].
 *
 * Compiler/Assembler Quirk Note:
 *   At 0x784612, 0x78462A, and 0x78481C, the firmware encodes `0x02F1` (CSEM #2)
 *   immediately after loading `R2 = sem_id` (an assembler encoding quirk where
 *   `CSEM R2` would be `0x02F0`). Preserved as a comment at each release site.
 */

#include "bcm_fixed_upper.h"

/* ========================================================================== */
/* Trailing Flash Descriptor & Bitmask Table (0x784912 - 0x784936 / XG:4912)  */
/* ========================================================================== */

/** Pointer to Volcano SIGCFG root header in XGATE PPAGE 0xE0 window (0x492A) */
static const uint16_t xg_volcano_sigcfg_base = 0x0800u; /* 0x00E08800 */

/** MSCAN TX buffer select/flag/abort masks for hardware slots 0..2 (0x492C..0x4936) */
static const uint8_t xg_can_tbsel_mask[3] = { 0x01u, 0x02u, 0x04u }; /* 0x492C */
static const uint8_t xg_can_tflg_mask[3]  = { 0x01u, 0x02u, 0x04u }; /* 0x4930 */
static const uint8_t xg_can_taak_mask[3]  = { 0x01u, 0x02u, 0x04u }; /* 0x4934 */

/**
 * Per-controller descriptors (0x784912..0x784929 / XG:4912..4929):
 *   - 0x4912: CAN1 (MSCAN1 @ 0x0180, sigcfg 0x0920, ram_state 0xA04A, net_cfg 0xA000)
 *   - 0x491A: CAN0 (MSCAN0 @ 0x0140, sigcfg 0x0940, ram_state 0xA3C8, net_cfg 0xA37E)
 *   - 0x4922: CAN2 (MSCAN2 @ 0x01C0, sigcfg 0x0960, ram_state 0xA412, net_cfg 0xA3C8)
 */
const xg_can_ctrl_desc_t xg_can_ctrl_table[3] = {
    { (void *)0xA04Au, (xg_sigcfg_ctrl_t *)0x0920u, (uint8_t *)0xA000u, 0x0000u }, /* CAN1 */
    { (void *)0xA3C8u, (xg_sigcfg_ctrl_t *)0x0940u, (uint8_t *)0xA37Eu, 0x0600u }, /* CAN0 */
    { (void *)0xA412u, (xg_sigcfg_ctrl_t *)0x0960u, (uint8_t *)0xA3C8u, 0x0700u }, /* CAN2 */
};

/* External XGATE RAM helpers (copied to 0x0F8000..0x0F8FB1 by _Startup_CopyDown) */
extern uint32_t xg_ram_lshr32_8228(uint32_t val, uint8_t shift);
extern uint8_t  xg_volcano_lookup_rx_id(const xg_sigcfg_ctrl_t *sc,
                                        const xg_volcano_mode_entry_t *me,
                                        uint16_t id_hi, uint16_t id_lo);

/* Pack MSCAN RXIDR0..3 registers into right-aligned 11-bit or 29-bit CAN ID */
static uint32_t xg_pack_mscan_id(uint16_t id_hi, uint16_t id_lo)
{
    if ((id_hi & MSCAN_IDR_IDE) == 0u) {
        /* Standard 11-bit ID occupies bits [15:5] of id_hi */
        return (uint32_t)(id_hi >> 5);
    }
    /* Extended 29-bit ID: IDR0..1[15:5]=ID[28:18], IDR1[2:0]=ID[17:15], IDR2..3[15:1]=ID[14:0] */
    uint32_t raw = ((uint32_t)id_hi << 16) | (uint32_t)id_lo;
    uint32_t upper11 = ((uint32_t)(id_hi >> 5) & 0x07FFu) << 18;
    uint32_t lower18 = xg_ram_lshr32_8228(raw & 0x0007FFFEu, 1u);
    return upper11 | lower18;
}

/* ========================================================================== */
/* XGATE Function 1: 256-Bit Pending TX Bitmap Scanner                        */
/* ========================================================================== */

/**
 * @brief Scans a 256-bit (16 x uint16_t) Volcano pending-TX bitmap and returns
 *        the lowest set bit index (0..255), or 0x00FF if no frame is pending.
 *
 * Address: 0x784400..0x784446 [E1:8400 / XG:4400]
 * ABI: In R2 = bitmap pointer; Out R2 = bit index (0..255 or 0xFF).
 */
uint16_t xg_find_first_set_bit_256(const uint16_t *bitmap)
{
    uint16_t bit_base = 0u;

    for (uint16_t word_idx = 0u; word_idx < 16u; word_idx++) {
        uint16_t w = bitmap[word_idx];
        if (w != 0u) {
            for (uint16_t b = 0u; b < 16u; b++) {
                if ((w & (uint16_t)(1u << b)) != 0u) {
                    return (uint16_t)(bit_base + b);
                }
            }
        }
        bit_base = (uint16_t)(bit_base + 16u);
    }

    return 0x00FFu;
}

/* ========================================================================== */
/* XGATE Function 2: MSCAN TX Priority-Inversion Abort Helper                 */
/* ========================================================================== */

/**
 * @brief Prevents CAN TX priority inversion when all 3 MSCAN TX buffers are
 *        occupied. Compares candidate_prio (lower index = higher priority)
 *        against the 3 active slots and writes CANTARQ to abort the single
 *        lowest-priority buffer if strictly lower priority than candidate_prio.
 *
 * Address: 0x784448..0x78447E [E1:8448 / XG:4448]
 * ABI: In R2 = tx_slot_prio[3], R3 = mscan, R4 = candidate_prio.
 */
void xg_can_abort_lowest_prio_tx_buf(const uint8_t *tx_slot_prio,
                                     mscan_regs_t *mscan,
                                     uint8_t candidate_prio)
{
    uint8_t abort_mask = 0u;
    uint8_t worst      = candidate_prio;

    if (tx_slot_prio[0] > worst) {
        worst      = tx_slot_prio[0];
        abort_mask = 0x01u;
    }
    if (tx_slot_prio[1] > worst) {
        worst      = tx_slot_prio[1];
        abort_mask = 0x02u;
    }
    if (tx_slot_prio[2] > worst) {
        abort_mask = 0x04u;
    }

    mscan->tarq = abort_mask; /* CANTARQ (+0x08) */
}

/* ========================================================================== */
/* XGATE Function 3: MSCAN 3-Slot TX Scheduler                                */
/* ========================================================================== */

/**
 * @brief Services all 3 MSCAN TX buffer slots (0..2): recovers aborted frames
 *        (CANTAAK) back into ram_tx_pending, pops the highest-priority pending
 *        Volcano frame via xg_find_first_set_bit_256(), loads IDR/DLR/DSR/TBPR,
 *        triggers transmission via CANTFLG, and updates CANTIER.
 *
 * Address: 0x784480..0x7845EC [E1:8480 / XG:4480]
 * ABI: In R2 = can_ctrl_desc pointer (0x4912 CAN1 / 0x491A CAN0 / 0x4922 CAN2).
 */
void xg_can_tx_schedule(const xg_can_ctrl_desc_t *desc)
{
    xg_sigcfg_ctrl_t *sc    = desc->sigcfg;
    mscan_regs_t     *mscan = sc->mscan;
    uint8_t           mode  = desc->net_cfg[0x43];

    xg_can_tx_frame_desc_t **tx_table = NULL;
    if (mode != 0u) {
        const xg_volcano_mode_entry_t *me =
            (const xg_volcano_mode_entry_t *)(uintptr_t)(xg_volcano_sigcfg_base + 6u * mode);
        tx_table = me->tx_frames;
    }

    for (uint8_t slot = 0u; slot < 3u; slot++) {
        uint8_t tflg_mask = xg_can_tflg_mask[slot];

        /* Skip hardware TX slot if not empty (CANTFLG.TXEx == 0) */
        if ((mscan->tflg & tflg_mask) == 0u) {
            continue;
        }

        /* Select hardware TX buffer window */
        mscan->tbsel = xg_can_tbsel_mask[slot];

        /* If the previous frame in this slot was aborted (CANTAAK), requeue it */
        if ((mscan->taak & xg_can_taak_mask[slot]) != 0u) {
            uint8_t  old_idx = sc->tx_slot_prio[slot];
            uint16_t bit     = (uint16_t)(1u << (old_idx & 0x0Fu));
            uint8_t  word    = (uint8_t)(old_idx >> 4);

            if ((sc->ram_tx_inflight[word] & bit) != 0u) {
                sc->ram_tx_pending[word] |= bit;
            }
            if (old_idx != 0xFFu) {
                sc->ram_tx_inflight[word] &= (uint16_t)~bit;
            }
        }

        /* Pick highest-priority pending TX frame from 256-bit bitmap */
        uint16_t fidx = xg_find_first_set_bit_256(sc->ram_tx_pending);
        mscan->txtbpr         = (uint8_t)fidx;
        sc->tx_slot_prio[slot] = (uint8_t)fidx;

        if (fidx == 0x00FFu) {
            /* No more frames pending: disable TX empty interrupt for this slot */
            mscan->tier &= (uint8_t)~tflg_mask;
        } else {
            uint16_t bit  = (uint16_t)(1u << (fidx & 0x0Fu));
            uint8_t  word = (uint8_t)(fidx >> 4);

            if (tx_table != NULL && tx_table[fidx] != NULL) {
                const xg_can_tx_frame_desc_t *fd = tx_table[fidx];

                sc->ram_tx_inflight[word] |= bit;

                mscan->txdlr    = fd->dlc;
                mscan->txidr_hi = fd->idr_hi;
                mscan->txidr_lo = fd->idr_lo;

                const uint8_t *src   = fd->data_ptr;
                uint8_t        bmask = fd->byte_mask;
                for (uint8_t i = 0u; i < 8u; i++) {
                    mscan->txdsr[i] = ((bmask & 1u) != 0u) ? *src++ : 0u;
                    bmask >>= 1;
                }

                /* Launch transmission (write 1 to CANTFLG) and enable TXEIE */
                mscan->tflg  = tflg_mask;
                mscan->tier |= tflg_mask;
            }

            sc->ram_tx_pending[word] &= (uint16_t)~bit;
        }
    }
}

/* ========================================================================== */
/* XGATE Function 4: Common CAN TX Interrupt Handler                          */
/* ========================================================================== */

/**
 * @brief Common CAN TX ISR invoked by XGATE RAM vector wrappers (0x82AA CAN0,
 *        0x82E2 CAN1, 0x82FA CAN2). Acquires the controller hardware semaphore,
 *        refills empty TX slots, and requests abort of the lowest-priority
 *        in-flight frame if a higher-priority frame remains queued.
 *
 * Address: 0x7845EE..0x784636 [E1:85EE / XG:45EE]
 * ABI: In R2 = can_ctrl_desc pointer.
 */
void xg_can_tx_isr(const xg_can_ctrl_desc_t *desc)
{
    xg_sigcfg_ctrl_t *sc    = desc->sigcfg;
    volatile uint8_t *flags = sc->flags;

    flags[1] = 1u; /* Mark XGATE TX active */

    if (flags[0] == 0u) { /* Proceed only when S12X CPU lock flag is clear */
        while (!xg_ssem(sc->tx_sem)) {
            /* Spin on hardware semaphore */
        }
        xg_can_tx_schedule(desc);
        xg_csem(2u); /* Binary encodes 0x02F1 (CSEM #2); intended sc->tx_sem */

        while (!xg_ssem(sc->tx_sem)) {
            /* Spin on hardware semaphore */
        }
        uint16_t next_fidx = xg_find_first_set_bit_256(sc->ram_tx_pending);
        xg_can_abort_lowest_prio_tx_buf(sc->tx_slot_prio, sc->mscan, (uint8_t)next_fidx);
        xg_csem(2u); /* Binary encodes 0x02F1 (CSEM #2); intended sc->tx_sem */
    }

    flags[1] = 0u;
}

/* ========================================================================== */
/* XGATE Function 5: Common CAN RX Interrupt Handler                          */
/* ========================================================================== */

/**
 * @brief Common CAN RX ISR invoked by XGATE RAM vector wrappers (0x82B6 CAN0,
 *        0x82EE CAN1, 0x8306 CAN2). Drains the MSCAN RX FIFO (CANRFLG.RXF),
 *        matches incoming frames against Volcano SIGCFG RX tables (fast match +
 *        search modes 1/2/3) to unpack signals into shared RAM, and forwards
 *        unmatched frames matching the pass-through acceptance filter (e.g.,
 *        UDS diagnostic traffic) to the S12X raw mailbox + XGSWT interrupt.
 *
 * Address: 0x784638..0x784910 [E1:8638 / XG:4638]
 * ABI: In R2 = can_ctrl_desc pointer; Out R2 = Volcano notify_flag (0 or non-0).
 */
uint16_t xg_can_rx_isr(const xg_can_ctrl_desc_t *desc)
{
    xg_sigcfg_ctrl_t *sc    = desc->sigcfg;
    mscan_regs_t     *mscan = sc->mscan;
    uint8_t           mode  = desc->net_cfg[0x43];

    const xg_volcano_mode_entry_t *me = NULL;
    if (mode != 0u) {
        me = (const xg_volcano_mode_entry_t *)(uintptr_t)(xg_volcano_sigcfg_base + 6u * mode);
    }

    uint16_t notify_flag = 0u;
    sc->flags[2] = 1u; /* Mark XGATE RX active */

    while (((mscan->rflg & MSCAN_RFLG_RXF) != 0u) &&
           (notify_flag == 0u) &&
           (sc->flags[0] == 0u)) {
        uint8_t  dlc   = (uint8_t)(mscan->rxdlr & 0x0Fu);
        uint16_t id_hi = mscan->rxidr_hi;
        uint16_t id_lo = mscan->rxidr_lo;

        if ((id_hi & MSCAN_IDR_IDE) == 0u) {
            /* Standard 11-bit identifier: mask off unused bits */
            id_hi &= 0xFFF0u;
            id_lo  = 0u;
        }

        uint8_t buf[8];
        for (uint8_t i = 0u; i < dlc && i < 8u; i++) {
            buf[i] = mscan->rxdsr[i];
        }

        /* Release MSCAN hardware RX FIFO buffer (write 1 to RXF) */
        mscan->rflg = MSCAN_RFLG_RXF;

        if (me != NULL) {
            uint8_t fidx = xg_volcano_lookup_rx_id(sc, me, id_hi, id_lo);
            if (fidx != 0xFFu) {
                const xg_can_rx_frame_desc_t *rd = &me->rx_frames[fidx];
                if (rd->dlc == dlc) {
                    while (!xg_ssem(sc->rx_sem)) {
                        /* Spin on hardware semaphore */
                    }

                    uint8_t *dst   = rd->buf_ptr;
                    uint8_t  bmask = rd->byte_mask;
                    for (uint8_t i = 0u; bmask != 0u && i < 8u; i++, bmask >>= 1) {
                        if ((bmask & 1u) != 0u) {
                            *dst++ = buf[i];
                        }
                    }
                    *rd->rx_flag_ptr |= rd->rx_flag_bit;

                    xg_csem(2u); /* Binary encodes 0x02F1 (CSEM #2); intended sc->rx_sem */
                    notify_flag = rd->notify_flag;
                }
                continue;
            }
        }

        /* Unmatched frame: check S12X pass-through filter (e.g., UDS / TP frames) */
        if ((sc->sw_trig_cfg != 0u) &&
            ((id_hi & sc->sw_mask_hi) == sc->sw_code_hi) &&
            ((id_lo & sc->sw_mask_lo) == sc->sw_code_lo)) {
            /* Map vector offset (0x64..0x72) to XGSWT trigger bit (7..0):
             *   CAN0 -> XGSWT3 (0x0808), CAN1 -> XGSWT4 (0x1010), CAN2 -> XGSWT5 (0x2020) */
            uint8_t trig_bit = (uint8_t)(7u - (uint8_t)((int8_t)(sc->sw_trig_cfg - 0x64u) >> 1));
            uint8_t pending_mask = (uint8_t)(1u << trig_bit);

            /* Wait until S12X ISR acknowledges the previous mailbox frame */
            while ((REG_XGSWTL & pending_mask) != 0u) {
                /* Spin */
            }

            xg_s12_rx_mbox_t *mb = sc->s12_rx_mbox;
            mb->is_ext    = ((id_hi & MSCAN_IDR_IDE) != 0u) ? 1u : 0u;
            mb->dlc       = dlc;
            mb->packed_id = xg_pack_mscan_id(id_hi, id_lo);
            for (uint8_t i = 0u; i < dlc && i < 8u; i++) {
                mb->data[i] = buf[i];
            }

            /* Fire XGATE-to-S12X software trigger interrupt */
            REG_XGSWT = (uint16_t)(0x0101u << trig_bit);
        }
    }

    sc->flags[2] = 0u;
    return notify_flag;
}
