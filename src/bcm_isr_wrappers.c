/**
 * @file bcm_isr_wrappers.c
 * @brief Reverse-engineered Fixed-Flash Category-1 ISR Wrappers (0x7FDF48..0x7FE874)
 *        and Bootloader Trampoline Vector Mapping for BCMii BV6N-14C094-AS.
 *
 * Covers all 81 ISR wrapper functions in disasm/decompiled_fixed.c (lines 6258-12980),
 * replacing ~6,723 lines of Ghidra register-bank noise with exact, verified C wrappers.
 *
 * Byte-for-byte verification (disasm/fixed_FF_C000.asm, 0x7FDF48..0x7FE874):
 *   All 81 wrappers are 29 bytes (stride 0x1D) with the exact same prologue/epilogue:
 *     1. Save PPAGE (0x0015), EPAGE (0x0017), GPAGE (0x0010), RPAGE (0x0016) to stack
 *     2. Execute `CALL <addr16>, 0xEB` into paged ISR body in PPAGE 0xEB
 *     3. Restore RPAGE, GPAGE, EPAGE, PPAGE from stack
 *     4. Execute `RTI`
 *
 * Bootloader Trampoline Mapping Note (0x7FC000..0x7FC1EE, 99 x 5-byte entries):
 *   - Indices 0..63 map linearly as HW vector = 0xFFFE - 2*index (Reset..SCI7).
 *   - Past index 63, the Primary Bootloader ROM skips reserved 0xFF7C and moves
 *     API (0xFF7E) to index 81, so:
 *       * Indices 65..68 -> PIT0..PIT3 (HW 0xFF7A..0xFF74; PIT1 & PIT3 routed to XGATE)
 *       * Indices 69..76 -> XGATE SWT0..SWT7 (HW 0xFF72..0xFF64)
 *       * Indices 77..80 -> PIT4..PIT7 (HW 0xFF5E..0xFF58 / 0xFF60..0xFF5A)
 *       * Index 81       -> API (HW 0xFF7E)
 *       * Index 95       -> XGATE SW Error / LVI fatal reset handler (EB:A2A3)
 *       * Index 96       -> MPU Access Error (EB:A29E -> clears MPUFLG.AEF)
 *       * Index 98       -> Spurious Interrupt (EB:A29C -> BGND trap)
 *   - Non-wrapper entries in the 99-entry table:
 *       * Indices 0..2   -> Reset_Entry      (0x7FC24E, in bcm_startup.c)
 *       * Index 4        -> osSwiDispatchISR (0x7FD653, in bcm_osek_rtos.c)
 *       * Index 26       -> osTickISR        (0x7FD2EB, in bcm_osek_rtos.c)
 *
 * Target summary across the 81 wrappers:
 *   - 35 wrappers (covering 48 vectors; Vect82_DF65 is shared by 14 indices)
 *     call EB:A29C (`BGND` trap stub).
 *   - 4 wrappers call single-`RTC` no-op stubs (SCI6, ATD1, ATD0, API).
 *   - 42 wrappers call active peripheral/XGATE handlers in PPAGE 0xEB.
 */

#include "bcm_fixed_upper.h"

/**
 * Defines a 29-byte fixed-flash Category-1 ISR wrapper that preserves all four
 * MC9S12XEP768 paging registers across a far call to PPAGE 0xEB.
 */
#define DEFINE_ISR_WRAPPER(fn_name, orig_sym, wrap_addr, eb_target) \
    void fn_name(void)                                              \
    {                                                               \
        /* Original: orig_sym @ wrap_addr -> CALL eb_target, 0xEB */\
        uint8_t saved_ppage = REG_PPAGE;                            \
        uint8_t saved_epage = REG_EPAGE;                            \
        uint8_t saved_gpage = REG_GPAGE;                            \
        uint8_t saved_rpage = REG_RPAGE;                            \
        cpu_far_call(0xEBu, (eb_target));                           \
        REG_RPAGE = saved_rpage;                                    \
        REG_GPAGE = saved_gpage;                                    \
        REG_EPAGE = saved_epage;                                    \
        REG_PPAGE = saved_ppage;                                    \
        cpu_rti();                                                  \
    }

/* ========================================================================== */
/* System / Trap / Fault Wrappers (0x7FDF48 - 0x7FDF9F)                       */
/* ========================================================================== */

/* Vect 98 (Spurious Interrupt) -> BGND trap stub */
DEFINE_ISR_WRAPPER(isr_spurious_trap,         ISR_Vect98_DF48, 0x7FDF48, 0xA29Cu)

/* Vect 82..94, 97 (14 unused vectors: TIM0..7, TIM Ovf/PA, ATD Cmp) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_unused_shared_trap,    ISR_Vect82_DF65, 0x7FDF65, 0xA29Cu)

/* Vect 96 (MPU Access Error) -> BSET 0x0114, 0x80 (clears MPUFLG.AEF) */
DEFINE_ISR_WRAPPER(isr_mpu_access_error,      ISR_Vect96_DF82, 0x7FDF82, 0xA29Eu)

/* Vect 95 (XGATE SW Error / LVI fatal trap) -> sets 0x3F1F/0x3F20, forces COP reset */
DEFINE_ISR_WRAPPER(isr_fatal_sys_error_reset, ISR_Vect95_DF9F, 0x7FDF9F, 0xA2A3u)

/* ========================================================================== */
/* XGATE Software Trigger 7..0 Wrappers (0x7FDFBC - 0x7FE087, HW 0xFF64..72)  */
/* ========================================================================== */

/* Vect 76 (HW 0xFF64, XGATE SWT7, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_xgate_swt7_unused,     ISR_Vect76_DFBC, 0x7FDFBC, 0xA29Cu)

/* Vect 75 (HW 0xFF66, XGATE SWT6) -> drains XGATE CAN RX mailboxes 0x7C00..03, XGSWT=0x4000 */
DEFINE_ISR_WRAPPER(isr_xgate_swt6_can_mbox,   ISR_Vect75_DFD9, 0x7FDFD9, 0xA2B1u)

/* Vect 74 (HW 0xFF68, XGATE SWT5) -> CAN2 XGATE-offload event callback (0x7D:01E3) */
DEFINE_ISR_WRAPPER(isr_xgate_swt5_can2_evt,   ISR_Vect74_DFF6, 0x7FDFF6, 0xA3DEu)

/* Vect 73 (HW 0xFF6A, XGATE SWT4) -> CAN1 XGATE-offload event callback (0x7D:0000) */
DEFINE_ISR_WRAPPER(isr_xgate_swt4_can1_evt,   ISR_Vect73_E013, 0x7FE013, 0xA3E8u)

/* Vect 72 (HW 0xFF6C, XGATE SWT3) -> CAN0 XGATE-offload event callback (0x7D:019E) */
DEFINE_ISR_WRAPPER(isr_xgate_swt3_can0_evt,   ISR_Vect72_E030, 0x7FE030, 0xA3F2u)

/* Vect 71 (HW 0xFF6E, XGATE SWT2) -> reads 0x7C3A, logs fault 0x1001/1002, XGSWT=0x0400 */
DEFINE_ISR_WRAPPER(isr_xgate_swt2_fault,      ISR_Vect71_E04D, 0x7FE04D, 0xA3FCu)

/* Vect 70 (HW 0xFF70, XGATE SWT1) -> reads 0x7C39, calls E8:A274, XGSWT=0x0200 */
DEFINE_ISR_WRAPPER(isr_xgate_swt1_notify,     ISR_Vect70_E06A, 0x7FE06A, 0xA419u)

/* Vect 69 (HW 0xFF72, XGATE SWT0) -> reads 0x7C38 & 0x59EF, calls E8:A287, XGSWT=0x0100 */
DEFINE_ISR_WRAPPER(isr_xgate_swt0_notify,     ISR_Vect69_E087, 0x7FE087, 0xA427u)

/* ========================================================================== */
/* PIT Channels 7..0 Wrappers (0x7FE0A4 - 0x7FE16F)                           */
/* ========================================================================== */

/* Vect 80 (PIT Ch7, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_pit7_unused,           ISR_Vect80_E0A4, 0x7FE0A4, 0xA29Cu)

/* Vect 79 (PIT Ch6, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_pit6_unused,           ISR_Vect79_E0C1, 0x7FE0C1, 0xA29Cu)

/* Vect 78 (PIT Ch5) -> EB:B0C4(5), clears PITTF bit 0x20 */
DEFINE_ISR_WRAPPER(isr_pit5,                  ISR_Vect78_E0DE, 0x7FE0DE, 0xA438u)

/* Vect 77 (PIT Ch4) -> EB:B0C4(4), clears PITTF bit 0x10 */
DEFINE_ISR_WRAPPER(isr_pit4,                  ISR_Vect77_E0FB, 0x7FE0FB, 0xA43Du)

/* Vect 68 (HW 0xFF74, PIT Ch3; routed to XGATE) -> fallback EB:B0C4(3), PITTF 0x08 */
DEFINE_ISR_WRAPPER(isr_pit3_xgate_fallback,   ISR_Vect68_E118, 0x7FE118, 0xA442u)

/* Vect 67 (HW 0xFF76, PIT Ch2) -> EB:B0C4(2), clears PITTF bit 0x04 */
DEFINE_ISR_WRAPPER(isr_pit2,                  ISR_Vect67_E135, 0x7FE135, 0xA447u)

/* Vect 66 (HW 0xFF78, PIT Ch1; routed to XGATE) -> clears PITTF bit 0x02 */
DEFINE_ISR_WRAPPER(isr_pit1_xgate_fallback,   ISR_Vect66_E152, 0x7FE152, 0xA44Cu)

/* Vect 65 (HW 0xFF7A, PIT Ch0) -> EB:B0C4(0), clears PITTF bit 0x01 */
DEFINE_ISR_WRAPPER(isr_pit0,                  ISR_Vect65_E16F, 0x7FE16F, 0xA452u)

/* ========================================================================== */
/* SCI7 / IIC1 / SCI5..SCI2 / PWM / Port P Wrappers (0x7FE18C - 0x7FE274)     */
/* ========================================================================== */

/* Vect 64 (Reserved 0xFF7C) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_vect64_reserved,       ISR_Vect64_E18C, 0x7FE18C, 0xA29Cu)

/* Vect 63 (HW 0xFF80, SCI7, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_sci7_unused,           ISR_Vect63_E1A9, 0x7FE1A9, 0xA29Cu)

/* Vect 62 (HW 0xFF82, IIC1, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_iic1_unused,           ISR_Vect62_E1C6, 0x7FE1C6, 0xA29Cu)

/* Vect 61 (HW 0xFF84, SCI5) -> EA:98AB(0) SCI/LIN state machine */
DEFINE_ISR_WRAPPER(isr_sci5,                  ISR_Vect61_E1E3, 0x7FE1E3, 0xA457u)

/* Vect 60 (HW 0xFF86, SCI4) -> EA:98AB(3), E8:94F7(0x7D:00CF), SCI4 regs 0x130/31/35 */
DEFINE_ISR_WRAPPER(isr_sci4,                  ISR_Vect60_E200, 0x7FE200, 0xA45Cu)

/* Vect 59 (HW 0xFF88, SCI3) -> EA:98AB(4), E8:94F7(0x7D:0114) */
DEFINE_ISR_WRAPPER(isr_sci3,                  ISR_Vect59_E21D, 0x7FE21D, 0xA48Fu)

/* Vect 58 (HW 0xFF8A, SCI2) -> EA:98AB(5), E8:94F7(0x7D:0159) */
DEFINE_ISR_WRAPPER(isr_sci2,                  ISR_Vect58_E23A, 0x7FE23A, 0xA49Du)

/* Vect 57 (HW 0xFF8C, PWM Emergency Shutdown, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_pwm_shutdown_unused,   ISR_Vect57_E257, 0x7FE257, 0xA29Cu)

/* Vect 56 (HW 0xFF8E, Port P, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_port_p_unused,         ISR_Vect56_E274, 0x7FE274, 0xA29Cu)

/* ========================================================================== */
/* MSCAN4..MSCAN0 Wrappers (0x7FE291 - 0x7FE4B8, HW 0xFF90..0xFFB6)           */
/* ========================================================================== */

/* Vect 55..52 (HW 0xFF90..0xFF96, CAN4 TX/RX/Err/Wake, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_can4_tx_unused,        ISR_Vect55_E291, 0x7FE291, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can4_rx_unused,        ISR_Vect54_E2AE, 0x7FE2AE, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can4_err_unused,       ISR_Vect53_E2CB, 0x7FE2CB, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can4_wake_unused,      ISR_Vect52_E2E8, 0x7FE2E8, 0xA29Cu)

/* Vect 51..48 (HW 0xFF98..0xFF9E, CAN3 TX/RX/Err/Wake, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_can3_tx_unused,        ISR_Vect51_E305, 0x7FE305, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can3_rx_unused,        ISR_Vect50_E322, 0x7FE322, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can3_err_unused,       ISR_Vect49_E33F, 0x7FE33F, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can3_wake_unused,      ISR_Vect48_E35C, 0x7FE35C, 0xA29Cu)

/* Vect 47..44 (HW 0xFFA0..0xFFA6, CAN2: TX/RX routed to XGATE; Err/Wake on S12X) */
DEFINE_ISR_WRAPPER(isr_can2_tx_xgate_trap,    ISR_Vect47_E379, 0x7FE379, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can2_rx_xgate_trap,    ISR_Vect46_E396, 0x7FE396, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can2_error,            ISR_Vect45_E3B3, 0x7FE3B3, 0xA4ABu) /* E8:8DE7(0x7D:01E3) */
DEFINE_ISR_WRAPPER(isr_can2_wakeup,           ISR_Vect44_E3D0, 0x7FE3D0, 0xA4B5u) /* CAN2RFLG.WUPIF=1 */

/* Vect 43..40 (HW 0xFFA8..0xFFAE, CAN1: TX/RX routed to XGATE; Err/Wake on S12X) */
DEFINE_ISR_WRAPPER(isr_can1_tx_xgate_trap,    ISR_Vect43_E3ED, 0x7FE3ED, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can1_rx_xgate_trap,    ISR_Vect42_E40A, 0x7FE40A, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can1_error,            ISR_Vect41_E427, 0x7FE427, 0xA4C8u) /* E8:8DE7(0x7D:0000) */
DEFINE_ISR_WRAPPER(isr_can1_wakeup,           ISR_Vect40_E444, 0x7FE444, 0xA4D2u) /* CAN1RFLG.WUPIF=1 */

/* Vect 39..36 (HW 0xFFB0..0xFFB6, CAN0: TX/RX routed to XGATE; Err/Wake on S12X) */
DEFINE_ISR_WRAPPER(isr_can0_tx_xgate_trap,    ISR_Vect39_E461, 0x7FE461, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can0_rx_xgate_trap,    ISR_Vect38_E47E, 0x7FE47E, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_can0_error,            ISR_Vect37_E49B, 0x7FE49B, 0xA4E5u) /* E8:8DE7(0x7D:019E) */
DEFINE_ISR_WRAPPER(isr_can0_wakeup,           ISR_Vect36_E4B8, 0x7FE4B8, 0xA4EFu) /* CAN0RFLG.WUPIF=1 */

/* ========================================================================== */
/* Flash / SPI / IIC0 / CRG / Ports / ATD / SCI1..0 (0x7FE4D5 - 0x7FE688)     */
/* ========================================================================== */

/* Vect 35 (HW 0xFFB8, Flash Fault, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_flash_fault_unused,    ISR_Vect35_E4D5, 0x7FE4D5, 0xA29Cu)

/* Vect 34 (HW 0xFFBA, Flash Cmd/ECC Error) -> checks/clears FERSTAT (0x0107) */
DEFINE_ISR_WRAPPER(isr_flash_ecc_error,       ISR_Vect34_E4F2, 0x7FE4F2, 0xA652u)

/* Vect 33..31 (HW 0xFFBC..0xFFC0, SPI2, SPI1, IIC0, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_spi2_unused,           ISR_Vect33_E50F, 0x7FE50F, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_spi1_unused,           ISR_Vect32_E52C, 0x7FE52C, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_iic0_unused,           ISR_Vect31_E549, 0x7FE549, 0xA29Cu)

/* Vect 30 (HW 0xFFC2, SCI6) -> EA:9A52 no-op RTC */
DEFINE_ISR_WRAPPER(isr_sci6_noop,             ISR_Vect30_E566, 0x7FE566, 0xA501u)

/* Vect 29 (HW 0xFFC4, CRG Self-Clock Mode) -> clears CRGFLG.SCMIF, logs 0x283D, BGND */
DEFINE_ISR_WRAPPER(isr_crg_self_clock_mode,   ISR_Vect29_E583, 0x7FE583, 0xA506u)

/* Vect 28 (HW 0xFFC6, CRG PLL Lock) -> clears CRGFLG.LOCKIF, checks LOCK, logs 0x283E */
DEFINE_ISR_WRAPPER(isr_crg_pll_lock,          ISR_Vect28_E5A0, 0x7FE5A0, 0xA50Cu)

/* Vect 27 (HW 0xFFC8, Pulse Accumulator B Overflow, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_pab_ovf_unused,        ISR_Vect27_E5BD, 0x7FE5BD, 0xA29Cu)

/* Vect 25 (HW 0xFFCC, Port H) -> sets 0x4253=1, clears PIEH bit 2 (0x0266) */
DEFINE_ISR_WRAPPER(isr_port_h,                ISR_Vect25_E5DA, 0x7FE5DA, 0xA511u)

/* Vect 24 (HW 0xFFCE, Port J) -> clears PIFJ (0x026F), logs wakeup, clears PIEJ */
DEFINE_ISR_WRAPPER(isr_port_j_wakeup,         ISR_Vect24_E5F7, 0x7FE5F7, 0xA516u)

/* Vect 23..22 (HW 0xFFD0..0xFFD2, ATD1/ATD0; routed to XGATE) -> single RTC no-op */
DEFINE_ISR_WRAPPER(isr_atd1_xgate_noop,       ISR_Vect23_E614, 0x7FE614, 0xA596u)
DEFINE_ISR_WRAPPER(isr_atd0_xgate_noop,       ISR_Vect22_E631, 0x7FE631, 0xA597u)

/* Vect 21 (HW 0xFFD4, SCI1) -> SCI1 regs 0xD0/D1/D5, EA:98AB(2), E8:94F7(0x7D:008A) */
DEFINE_ISR_WRAPPER(isr_sci1,                  ISR_Vect21_E64E, 0x7FE64E, 0xA598u)

/* Vect 20 (HW 0xFFD6, SCI0) -> EA:98AB(1), E8:94F7(0x7D:0045) */
DEFINE_ISR_WRAPPER(isr_sci0,                  ISR_Vect20_E66B, 0x7FE66B, 0xA5C5u)

/* Vect 19 (HW 0xFFD8, SPI0, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_spi0_unused,           ISR_Vect19_E688, 0x7FE688, 0xA29Cu)

/* ========================================================================== */
/* ECT Channels 7..0, API, RTI, IRQ, XIRQ, Unimp Trap (0x7FE6A5 - 0x7FE858)   */
/* ========================================================================== */

/* Vect 18..16 (HW 0xFFDA..0xFFDE, PA Edge, PA A Ovf, ECT Ovf, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_pa_edge_unused,        ISR_Vect18_E6A5, 0x7FE6A5, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_pa_ovf_unused,         ISR_Vect17_E6C2, 0x7FE6C2, 0xA29Cu)
DEFINE_ISR_WRAPPER(isr_ect_ovf_unused,        ISR_Vect16_E6DF, 0x7FE6DF, 0xA29Cu)

/* Vect 15..8 (HW 0xFFE0..0xFFEE, ECT Ch7..Ch0) -> dispatch & clear TFLG1 bits 7..0 */
DEFINE_ISR_WRAPPER(isr_ect_ch7,               ISR_Vect15_E6FC, 0x7FE6FC, 0xA5D3u)
DEFINE_ISR_WRAPPER(isr_ect_ch6,               ISR_Vect14_E719, 0x7FE719, 0xA5E3u)
DEFINE_ISR_WRAPPER(isr_ect_ch5,               ISR_Vect13_E736, 0x7FE736, 0xA5ECu)
DEFINE_ISR_WRAPPER(isr_ect_ch4,               ISR_Vect12_E753, 0x7FE753, 0xA5F5u)
DEFINE_ISR_WRAPPER(isr_ect_ch3,               ISR_Vect11_E770, 0x7FE770, 0xA5FEu)
DEFINE_ISR_WRAPPER(isr_ect_ch2,               ISR_Vect10_E78D, 0x7FE78D, 0xA607u)
DEFINE_ISR_WRAPPER(isr_ect_ch1,               ISR_Vect09_E7AA, 0x7FE7AA, 0xA614u)
DEFINE_ISR_WRAPPER(isr_ect_ch0,               ISR_Vect08_E7C7, 0x7FE7C7, 0xA61Du)

/* Vect 81 (HW 0xFF7E, VREG Autonomous Periodical Interrupt API) -> EA:9A53 no-op RTC */
DEFINE_ISR_WRAPPER(isr_vreg_api_noop,         ISR_Vect81_E7E4, 0x7FE7E4, 0xA626u)

/* Vect 7 (HW 0xFFF0, CRG Real-Time Interrupt RTI) -> clears CRGFLG.RTIF, periodic cnt */
DEFINE_ISR_WRAPPER(isr_crg_rti,               ISR_Vect07_E801, 0x7FE801, 0xA62Bu)

/* Vect 6 (HW 0xFFF2, External IRQ Pin) -> logs wakeup bit 0x20, calls EB:B1A9(0x10) */
DEFINE_ISR_WRAPPER(isr_external_irq,          ISR_Vect06_E81E, 0x7FE81E, 0xA636u)

/* Vect 5 (HW 0xFFF4, XIRQ Pin, unused) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_xirq_unused,           ISR_Vect05_E83B, 0x7FE83B, 0xA29Cu)

/* Vect 3 (HW 0xFFF8, Unimplemented Instruction Trap) -> BGND trap */
DEFINE_ISR_WRAPPER(isr_unimp_opcode_trap,     ISR_Vect03_E858, 0x7FE858, 0xA29Cu)
