/**
 * @file bcm_hw_init.c
 * @brief Early boot, MC9S12XEP768 CRG/PLL clock setup, AUTOSAR MCAL MCU/DET
 *        helpers, and MPU descriptor initialization for BCMii BV6N-14C094-AS.
 *
 * Covers all 11 functions in disasm/decompiled_backbone/group1_boot_hw_init.c,
 * verified instruction-by-instruction against disasm/pages/page_D6.asm,
 * page_D7.asm, page_EA.asm, page_EB.asm, and disasm/fixed_FF_C000.asm:
 *   1.  app_main             @ 0x7593A6 [D6:93A6]
 *   2.  hw_init_early        @ 0x7AE192 [EB:A192]
 *   3.  hal_eb_fn_EB_A1B3    @ 0x7AE1B3 [EB:A1B3]  (Mcu clock mode 0 + PLL switch)
 *   4.  hal_eb_fn_EB_A1DB    @ 0x7AE1DB [EB:A1DB]  (Poll PLL lock & distribute)
 *   5.  crg_pll_init         @ 0x7AE661 [EB:A661]  (AUTOSAR Mcu_Init)
 *   6.  crg_drv_D7_BF1D      @ 0x75FF1D [D7:BF1D]  (Fatal clock/MCAL COP reset)
 *   7.  crg_clock_mode_cfg   @ 0x7AE6B9 [EB:A6B9]  (AUTOSAR Mcu_InitClock)
 *   8.  crg_drv_EB_A73C      @ 0x7AE73C [EB:A73C]  (AUTOSAR Mcu_DistributePllClock)
 *   9.  hal_eb_fn_EB_A77C    @ 0x7AE77C [EB:A77C]  (AUTOSAR Mcu_GetPllStatus)
 *   10. lib_hal_eb_fn_EB_A887@ 0x7AE887 [EB:A887]  (AUTOSAR Det_ReportError latch)
 *   11. mpu_init             @ 0x7A9E5F [EA:9E5F]  (S12XMPU 6-region setup + RAM test)
 *
 * Note on MMCCTL1 = 0x0F:
 *   Reset_Entry (FF:C24E) sets MMCCTL1 = 0x0F (RAMHM=1, ROMHM=1), remapping
 *   CPU local 0x4000..0x7FFF to internal RAM (global 0x0FC000..0x0FFFFF).
 *   Ghidra decompilation treats 0x4000..0x7FFF as Flash (0x7F4000..0x7F7FFF);
 *   all 0x38xx..0x7Axx addresses below are internal RAM.
 */

#include "bcm_fixed_upper.h"

/* ========================================================================== */
/* Local Hardware Register Definitions (MC9S12XEP768)                         */
/* (Kept local so shared headers remain untouched.)                           */
/* ========================================================================== */

/* PIM Port E [CONFIRMED: MC9S12XEP768 Port E @ 0x0008] */
#define REG_PORTE         REG8(0x0008u)
#define PORTE_BIT6_MASK   0x40u

/* IRQ Control Register [CONFIRMED: REG_IRQCR @ 0x001E] */
#define IRQCR_IRQE        0x80u  /* Edge-sensitive IRQ trigger (IRQEN=0 disabled) */

/* CRG Clock & Reset Generator [CONFIRMED: MC9S12XEP768 CRG 0x0034..0x003F] */
#define REG_SYNR          REG8(0x0034u)  /* Synthesizer Register                 */
#define REG_REFDV         REG8(0x0035u)  /* Reference Divider Register           */
#define REG_POSTDIV       REG8(0x0036u)  /* Post Divider Register                */
#define REG_CLKSEL        REG8(0x0039u)  /* Clock Select Register                */

#define CRGFLG_SCM        0x01u  /* Self-Clock Mode status [UNKNOWN why BSET 0x37,0x01 in EB:A769] */
#define CRGFLG_SCMIF      0x02u  /* Self-Clock Mode Interrupt Flag       */
#define CRGFLG_LOCK       0x08u  /* PLL Lock Status (1 = locked)         */
#define CRGFLG_LOCKIF     0x10u  /* PLL Lock Interrupt Flag              */
#define CRGFLG_LVRF       0x20u  /* Low-Voltage Reset Flag (W1C)         */
#define CRGFLG_PORF       0x40u  /* Power-On Reset Flag (W1C)            */
/* Clear mask written at EB:A692: PORF|LVRF|bit2(0x04) [bit2 UNKNOWN/reserved on S12XE] */
#define CRGFLG_INIT_CLR   0x64u

#define CRGINT_SCMIE      0x02u  /* Self-Clock Mode Interrupt Enable     */
#define CRGINT_LOCKIE     0x10u  /* Lock Interrupt Enable                */
#define CRGINT_BIT5_20    0x20u  /* Written in EB:A778 [UNKNOWN / reserved on S12XE] */

#define CLKSEL_PLLSEL     0x80u  /* 1 = System clocks derived from PLL   */

#define PLLCTL_SCME       0x01u  /* Self-Clock Mode Enable               */
#define PLLCTL_PLLON      0x40u  /* Phase-Locked Loop On                 */

#define COPCTL_CR_MAX     0x07u  /* COP watchdog enabled, rate select 7  */

/* S12XMPU Memory Protection Unit [CONFIRMED: MC9S12XEP768 MPU 0x0119..0x011F] */
#define REG_MPUSEL        REG8(0x0119u)  /* MPU Descriptor Select / SVSEN        */
#define REG_MPUDESC0      REG8(0x011Au)  /* MSTR[7:4] | LOW_ADDR[22:19]          */
#define REG_MPUDESC1      REG8(0x011Bu)  /* LOW_ADDR[18:11]                      */
#define REG_MPUDESC2      REG8(0x011Cu)  /* LOW_ADDR[10:3]                       */
#define REG_MPUDESC3      REG8(0x011Du)  /* WP(0x80) | NEX(0x40) | HIGH_ADDR[22:19] */
#define REG_MPUDESC4      REG8(0x011Eu)  /* HIGH_ADDR[18:11]                     */
#define REG_MPUDESC5      REG8(0x011Fu)  /* HIGH_ADDR[10:3]                      */

#define MPUSEL_SVSEN      0x80u  /* Supervisor State Enable              */
#define MPUSEL_SEL_MASK   0x07u  /* Descriptor index 0..7                */

#define MPUDESC0_MSTR0    0x80u  /* Master 0: S12X CPU Supervisor state  */
#define MPUDESC0_MSTR1    0x40u  /* Master 1: S12X CPU User state        */
#define MPUDESC0_MSTR2    0x20u  /* Master 2: XGATE coprocessor          */
#define MPUDESC0_MSTR3    0x10u  /* Master 3: Unused                     */
#define MPUDESC0_MSTR_MASK 0xF0u

#define MPUDESC3_WP       0x80u  /* Write Protect (1 = read-only)        */
#define MPUDESC3_NEX      0x40u  /* No Execute (1 = fetch prohibited)    */

/* ========================================================================== */
/* AUTOSAR MCAL MCU & DET Constants [INFERRED from DET args]                  */
/* ========================================================================== */

#define DET_MODULE_MCU            0x0065u  /* AUTOSAR MCU Module ID (101) */
#define DET_MCU_INITCLOCK_API     0x02u    /* Mcu_InitClock service ID    */
#define DET_MCU_DISTRIBUTEPLL_API 0x03u    /* Mcu_DistributePllClock ID   */
#define DET_MCU_GETPLLSTATUS_API  0x04u    /* Mcu_GetPllStatus service ID */

#define MCU_E_PARAM_CLOCK         0x0Bu    /* Invalid clock mode index    */
#define MCU_E_PLL_NOT_LOCKED      0x0Eu    /* PLL not locked on distribute*/
#define MCU_E_UNINIT              0x0Fu    /* MCU driver uninitialized    */

#define MCU_PLL_LOCKED            0u       /* Mcu_GetPllStatus: locked    */
#define MCU_PLL_UNLOCKED          1u       /* Mcu_GetPllStatus: unlocked  */
#define MCU_PLL_STATUS_UNDEFINED  2u       /* Mcu_GetPllStatus: uninit    */

#define CRG_FATAL_CLOCK_FAULT     0x1300u  /* Passed to crg_drv_D7_BF1D   */

/* ========================================================================== */
/* Flash Configuration & External Callee Declarations                         */
/* (crg_clock_mode_entry_t and crg_mcu_cfg_t are defined in bcm_structs.h)    */
/* ========================================================================== */

/* Default CRG config pointer in fixed flash (GPAGE=0x7F, addr=0xC661 -> 0x7FC661) */
#define CRG_DEFAULT_CFG_GPAGE  0x7Fu
#define CRG_DEFAULT_CFG_ADDR   0xC661u

/* Fixed-flash CRG feature flags at FF:C63C and FF:C63E [INFERRED: 1 = enabled] */
#define CRG_CFG_ENABLE_SCM_16  (*BCM_ROM_PTR(volatile uint16_t, 0xC63Cu)) /* = 0x0001 */
#define CRG_CFG_ENABLE_LOCK_16 (*BCM_ROM_PTR(volatile uint16_t, 0xC63Eu)) /* = 0x0001 */

/* 23-bit global read intrinsics (GPAGE:offset16 -> GLDAA / GLDY) */
extern uint8_t  cpu_gload8(uint8_t gpage, uint16_t off);
extern uint16_t cpu_gload16(uint8_t gpage, uint16_t off);

/* External diagnostic fault logger @ 0x75FF36 [D7:BF36] [CONFIRMED] */
extern void diag_fault_log_report(uint16_t fault_code);

/* ========================================================================== */
/* Internal RAM Globals (via MMCCTL1 = 0x0F -> 0x0FC000..0x0FFFFF)            */
/* ========================================================================== */

/* CRG/MCU driver state in RAM 0x4294..0x429B (global 0x0FC294..0x0FC29B) [CONFIRMED] */
#define g_crg_ram                BCM_RAM_PTR(crg_driver_ram_t, 0x4294u)

/* Reset / fault state in fixed RAM (global 0x0FFF1F..0x0FFFFF) */
extern volatile uint8_t  g_reset_flags_3F1F;         /* 0x3F1F [INFERRED]              */
extern volatile uint8_t  g_reset_code_3F20;          /* 0x3F20 [INFERRED]              */
extern volatile uint8_t  g_reset_state_3FFF;         /* 0x3FFF [INFERRED]              */
extern volatile uint16_t g_fatal_fault_code_44DC;    /* 0x44DC [INFERRED]              */

/* AUTOSAR DET error latch in RAM 0x5774..0x5778 (global 0x0FD774..0x0FD778) [CONFIRMED] */
#define g_det_err                BCM_RAM_PTR(det_error_record_t, 0x5774u)

/* Task 2 ASIL safety monitor RAM (0x3803 and 0x7A00..0x7A9F) */
extern volatile uint8_t  g_safety_fault_flags_3803;  /* 0x3803 [INFERRED: bit6=0x40]   */
#define g_task2_ram              BCM_RAM_PTR(task2_safety_ram_t, 0x7A00u)

#define TASK2_SAFETY_RAM_MARCH_START  0x7A04u

/* ========================================================================== */
/* Forward Declarations                                                       */
/* ========================================================================== */

void     app_main(void);
void     hw_init_early(void);
void     hal_eb_fn_EB_A1B3(void);
uint8_t  hal_eb_fn_EB_A1DB(void);
void     crg_pll_init(cw_far_ptr_t cfg_ptr);
void     crg_drv_D7_BF1D(uint16_t fault_code);
uint8_t  crg_clock_mode_cfg(uint8_t clock_mode_id);
void     crg_drv_EB_A73C(void);
uint16_t hal_eb_fn_EB_A77C(void);
void     lib_hal_eb_fn_EB_A887(uint16_t module_id, uint8_t instance_id,
                               uint8_t api_id, uint8_t error_id);
void     mpu_init(void);

/* Helper: compare 23-bit far pointer against NULL using cw_far_ptr_cmp */
static bool crg_far_ptr_is_null(cw_far_ptr_t ptr)
{
    cw_far_ptr_t null_ptr = { 0u, 0x0000u };
    return (cw_far_ptr_cmp(ptr, null_ptr) == 0);
}

/* Helper: program one S12XMPU descriptor slot (0..7) */
static void mpu_write_descriptor(uint8_t slot,
                                 uint8_t masters_mask,
                                 uint32_t start_addr,
                                 uint32_t end_addr,
                                 bool write_protect,
                                 bool no_execute)
{
    uint32_t low_shifted  = start_addr >> 3;
    uint32_t high_shifted = end_addr >> 3;
    uint8_t  desc3_flags  = (write_protect ? MPUDESC3_WP  : 0u) |
                            (no_execute    ? MPUDESC3_NEX : 0u);

    REG_MPUSEL   = (REG_MPUSEL & ~MPUSEL_SEL_MASK) | (slot & MPUSEL_SEL_MASK);
    REG_MPUDESC0 = (masters_mask & MPUDESC0_MSTR_MASK) | ((low_shifted >> 16) & 0x0Fu);
    REG_MPUDESC1 = low_shifted >> 8;
    REG_MPUDESC2 = low_shifted;
    REG_MPUDESC3 = desc3_flags | ((high_shifted >> 16) & 0x0Fu);
    REG_MPUDESC4 = high_shifted >> 8;
    REG_MPUDESC5 = high_shifted;
}

/* ========================================================================== */
/* Reconstructed Functions (11 functions)                                     */
/* ========================================================================== */

/**
 * @brief Application C entry point invoked by Reset_Init_Main (FF:C266).
 *
 * Original symbol: app_main @ 0x7593A6 [D6:93A6] [CONFIRMED]
 * Disassembly:     disasm/pages/page_D6.asm (CALL EB:A192, CLRB, JSR FF:D721, RTC)
 */
void app_main(void)
{
    hw_init_early();
    StartOS(0u); /* OSDEFAULTAPPMODE; never returns */
}

/**
 * @brief Early MCU hardware initialization before StartOS().
 *
 * Original symbol: hw_init_early @ 0x7AE192 [EB:A192] [CONFIRMED]
 * Disassembly:     disasm/pages/page_EB.asm
 *
 * Sequence:
 *   1. Disable interrupts (SEI) and configure IRQCR = 0x80 (IRQE=1, IRQEN=0).
 *   2. Initialize CRG/PLL driver with config table at 0x7FC661 [FF:C661].
 *   3. Configure clock mode 0 and attempt PLL distribution (EB:A1B3).
 *   4. Poll hal_eb_fn_EB_A1DB() until it returns 1 (PLL locked & CLKSEL.PLLSEL=1).
 *   5. Configure 6-region S12XMPU descriptors and Task 2 safety RAM (EA:9E5F).
 *   6. Re-enable interrupts (CLI).
 */
void hw_init_early(void)
{
    cw_far_ptr_t default_cfg = { CRG_DEFAULT_CFG_GPAGE, CRG_DEFAULT_CFG_ADDR };

    cpu_sei();
    REG_IRQCR = IRQCR_IRQE;

    crg_pll_init(default_cfg);
    hal_eb_fn_EB_A1B3();

    while (hal_eb_fn_EB_A1DB() != 1u) {
        /* Wait for CRGFLG.LOCK and PLL clock distribution */
    }

    mpu_init();
    cpu_cli();
}

/**
 * @brief Configures clock mode 0 and switches system clock to PLL if locked.
 *
 * Original symbol: hal_eb_fn_EB_A1B3 @ 0x7AE1B3 [EB:A1B3] [INFERRED: Mcu init clock helper]
 * Disassembly:     disasm/pages/page_EB.asm
 *
 * Forces a fatal COP reset via crg_drv_D7_BF1D(0x1300) if crg_clock_mode_cfg(0) fails.
 */
void hal_eb_fn_EB_A1B3(void)
{
    if (crg_clock_mode_cfg(0u) != 0u) {
        crg_drv_D7_BF1D(CRG_FATAL_CLOCK_FAULT);
    }

    crg_drv_EB_A73C();
}

/**
 * @brief Polls PLL lock status and distributes the PLL clock once locked.
 *
 * Original symbol: hal_eb_fn_EB_A1DB @ 0x7AE1DB [EB:A1DB] [INFERRED: PLL lock poll step]
 * Disassembly:     disasm/pages/page_EB.asm
 *
 * Note: Returns 1 when PLL is locked (and crg_drv_EB_A73C has been called),
 *       or 2 when PLL is not yet locked / uninitialized. This matches the
 *       `DBNE B, 0x7ae1a5` loop in hw_init_early.
 *
 * @return 1 if PLL locked and distributed, 2 if still waiting.
 */
uint8_t hal_eb_fn_EB_A1DB(void)
{
    if (hal_eb_fn_EB_A77C() == MCU_PLL_LOCKED) {
        crg_drv_EB_A73C();
        return 1u;
    }
    return 2u;
}

/**
 * @brief Initializes the CRG/PLL driver state and interrupt enables (AUTOSAR Mcu_Init).
 *
 * Original symbol: crg_pll_init @ 0x7AE661 [EB:A661] [CONFIRMED]
 * Disassembly:     disasm/pages/page_EB.asm
 *
 * @param cfg_ptr 23-bit far pointer to crg_mcu_cfg_t; falls back to 0x7FC661 if NULL.
 */
void crg_pll_init(cw_far_ptr_t cfg_ptr)
{
    volatile crg_driver_ram_t *crg = g_crg_ram;

    if (crg_far_ptr_is_null(cfg_ptr)) {
        cfg_ptr.page = CRG_DEFAULT_CFG_GPAGE;
        cfg_ptr.addr = CRG_DEFAULT_CFG_ADDR;
    }

    crg->cfg_ptr = cfg_ptr;

    if (RAM_RESET_MARKER_3FFE != 0x02u) {
        g_reset_state_3FFF = 0u;
    }

    /* Latch initial reset/status flags before clearing PORF/LVRF */
    if (crg->reset_crgflg == 0u) {
        crg->reset_crgflg = REG_CRGFLG;
    }

    REG_CRGFLG |= CRGFLG_INIT_CLR;

    if (CRG_CFG_ENABLE_SCM_16 == 1u) {
        REG_PLLCTL |= PLLCTL_SCME;
    } else {
        REG_PLLCTL &= ~PLLCTL_SCME;
    }

    REG_CRGINT |= CRGINT_SCMIE;

    if (CRG_CFG_ENABLE_LOCK_16 == 1u) {
        REG_CRGINT |= CRGINT_LOCKIE;
    } else {
        REG_CRGINT &= ~CRGINT_LOCKIE;
    }

    cpu_cli();
}

/**
 * @brief Logs a fatal MCAL/CRG fault and forces an immediate COP watchdog reset.
 *
 * Original symbol: crg_drv_D7_BF1D @ 0x75FF1D [D7:BF1D] [CONFIRMED]
 * Disassembly:     disasm/pages/page_D7.asm
 *
 * @param fault_code 16-bit fault identifier (e.g. 0x1300 from EB:A1BB / EB:A1D3).
 */
void crg_drv_D7_BF1D(uint16_t fault_code)
{
    g_fatal_fault_code_44DC = fault_code;
    diag_fault_log_report(fault_code);

    g_reset_flags_3F1F |= 0x04u;
    g_reset_code_3F20   = 0x04u;

    for (;;) {
        REG_COPCTL = COPCTL_CR_MAX;
        REG_ARMCOP = 0x00u; /* Invalid COP sequence forces immediate reset */
    }
}

/**
 * @brief Applies a CRG clock mode / PLL divider entry (AUTOSAR Mcu_InitClock).
 *
 * Original symbol: crg_clock_mode_cfg @ 0x7AE6B9 [EB:A6B9] [CONFIRMED]
 * Disassembly:     disasm/pages/page_EB.asm
 *
 * @param clock_mode_id Index into cfg->clock_modes[] (0..cfg->num_clock_modes-1).
 * @return 0 on success (E_OK), 1 on DET error (E_NOT_OK).
 */
uint8_t crg_clock_mode_cfg(uint8_t clock_mode_id)
{
    volatile crg_driver_ram_t *crg = g_crg_ram;
    uint8_t num_modes;
    uint16_t table_addr;
    const crg_clock_mode_entry_t *mode;

    if (crg_far_ptr_is_null(crg->cfg_ptr)) {
        lib_hal_eb_fn_EB_A887(DET_MODULE_MCU, 0u,
                              DET_MCU_INITCLOCK_API, MCU_E_UNINIT);
        return 1u;
    }

    REG_GPAGE = crg->cfg_ptr.page;
    num_modes = cpu_gload8(crg->cfg_ptr.page,
                           crg->cfg_ptr.addr + offsetof(crg_mcu_cfg_t, num_clock_modes));

    if (clock_mode_id >= num_modes) {
        lib_hal_eb_fn_EB_A887(DET_MODULE_MCU, 0u,
                              DET_MCU_INITCLOCK_API, MCU_E_PARAM_CLOCK);
        return 1u;
    }

    table_addr = cpu_gload16(crg->cfg_ptr.page,
                             crg->cfg_ptr.addr + offsetof(crg_mcu_cfg_t, clock_modes));
    mode = &BCM_ROM_PTR(crg_clock_mode_entry_t, table_addr)[clock_mode_id];

    if (mode->use_pll == 0u) {
        REG_CLKSEL &= ~CLKSEL_PLLSEL;
        return 0u;
    }

    REG_CRGINT &= ~CRGINT_LOCKIE;

    crg->cached_pllctl  = mode->pllctl;
    crg->cached_synr    = mode->synr;
    crg->cached_refdv   = mode->refdv;
    crg->cached_postdiv = mode->postdiv;

    REG_CLKSEL  = 0x00u;
    REG_PLLCTL  = crg->cached_pllctl;
    REG_SYNR    = crg->cached_synr;
    REG_REFDV   = crg->cached_refdv;
    REG_POSTDIV = crg->cached_postdiv;
    REG_PLLCTL  = crg->cached_pllctl | PLLCTL_PLLON;

    return 0u;
}

/**
 * @brief Switches system clocks to the locked PLL (AUTOSAR Mcu_DistributePllClock).
 *
 * Original symbol: crg_drv_EB_A73C @ 0x7AE73C [EB:A73C] [CONFIRMED]
 * Disassembly:     disasm/pages/page_EB.asm
 */
void crg_drv_EB_A73C(void)
{
    if (crg_far_ptr_is_null(g_crg_ram->cfg_ptr)) {
        lib_hal_eb_fn_EB_A887(DET_MODULE_MCU, 0u,
                              DET_MCU_DISTRIBUTEPLL_API, MCU_E_UNINIT);
        return;
    }

    if ((REG_CRGFLG & CRGFLG_LOCK) == 0u) {
        lib_hal_eb_fn_EB_A887(DET_MODULE_MCU, 0u,
                              DET_MCU_DISTRIBUTEPLL_API, MCU_E_PLL_NOT_LOCKED);
        return;
    }

    REG_CRGFLG |= CRGFLG_SCM;
    REG_CLKSEL |= CLKSEL_PLLSEL;

    if (CRG_CFG_ENABLE_SCM_16 == 1u) {
        REG_CRGINT |= CRGINT_LOCKIE;
        REG_CRGINT |= CRGINT_BIT5_20;
    }
}

/**
 * @brief Queries current PLL lock state (AUTOSAR Mcu_GetPllStatus).
 *
 * Original symbol: hal_eb_fn_EB_A77C @ 0x7AE77C [EB:A77C] [CONFIRMED]
 * Disassembly:     disasm/pages/page_EB.asm (uses `BRN` overlap trick at 0x7AE7A4)
 *
 * @return 0 (MCU_PLL_LOCKED), 1 (MCU_PLL_UNLOCKED), or 2 (MCU_PLL_STATUS_UNDEFINED).
 */
uint16_t hal_eb_fn_EB_A77C(void)
{
    if (crg_far_ptr_is_null(g_crg_ram->cfg_ptr)) {
        lib_hal_eb_fn_EB_A887(DET_MODULE_MCU, 0u,
                              DET_MCU_GETPLLSTATUS_API, MCU_E_UNINIT);
        return MCU_PLL_STATUS_UNDEFINED;
    }

    if ((REG_CRGFLG & CRGFLG_LOCK) != 0u) {
        return MCU_PLL_LOCKED;
    }

    return MCU_PLL_UNLOCKED;
}

/**
 * @brief Latches the most recent AUTOSAR MCAL DET error into RAM (0x5774..0x5778).
 *
 * Original symbol: lib_hal_eb_fn_EB_A887 @ 0x7AE887 [EB:A887] [CONFIRMED]
 * Disassembly:     disasm/pages/page_EB.asm
 *
 * @param module_id   AUTOSAR module ID (e.g. 0x0065=MCU, 0x0078=DIO).
 * @param instance_id Driver instance ID.
 * @param api_id      Service/API ID within the module.
 * @param error_id    Error code (e.g. 0x0F=UNINIT, 0x0B=PARAM_CLOCK, 0x0E=PLL_NOT_LOCKED).
 */
void lib_hal_eb_fn_EB_A887(uint16_t module_id,
                           uint8_t instance_id,
                           uint8_t api_id,
                           uint8_t error_id)
{
    volatile det_error_record_t *det = g_det_err;

    det->module_id   = module_id;
    det->instance_id = instance_id;
    det->api_id      = api_id;
    det->error_id    = error_id;
}

/**
 * @brief Configures MC9S12XEP768 S12XMPU descriptors 0..5, tests Task 2 ASIL RAM,
 *        samples PORTE.6, and enables MPU supervisor enforcement (MPUSEL.SVSEN = 1).
 *
 * Original symbol: mpu_init @ 0x7A9E5F [EA:9E5F] [CONFIRMED]
 * Disassembly:     disasm/pages/page_EA.asm
 *
 * MPU Region Layout (23-bit global address space, 8-byte granularity):
 *   - Slot 0: 0x000000..0x0FF9FF  MSTR=CPU_SUPV|XGATE, RWX  (IO, D-Flash, RAM < 0x7A00)
 *   - Slot 1: 0x0FFA00..0x0FFA9F  MSTR=NONE, NEX=1          (Task 2 ASIL RAM 0x7A00..0x7A9F;
 *                                                            blocked whenever SVSEN=1)
 *   - Slot 2: 0x0FFAA0..0x13FFFF  MSTR=CPU_SUPV|XGATE, RWX  (RAM >= 0x7AA0 + D-Flash)
 *   - Slot 3: 0x760000..0x760FFF  MSTR=CPU_SUPV, WP=1,NEX=1 (Task 2 ASIL code D8:8000..8FFF;
 *                                                            Task 2 clears SVSEN via EA:9E5A)
 *   - Slot 4: 0x761000..0x77FFFF  MSTR=CPU_SUPV|XGATE, WP=1 (Flash D8:9000..DF:BFFF)
 *   - Slot 5: 0x740000..0x75FFFF  MSTR=CPU_SUPV|XGATE, WP=1 (Flash D0:8000..D7:BFFF)
 */
void mpu_init(void)
{
    const uint8_t mstr_cpu_xgate = MPUDESC0_MSTR0 | MPUDESC0_MSTR2;
    volatile task2_safety_ram_t *t2 = g_task2_ram;

    /* Descriptor 0: 0x000000..0x0FF9FF (RWX for CPU Supervisor & XGATE) */
    mpu_write_descriptor(0u, mstr_cpu_xgate, 0x000000u, 0x0FF9FFu, false, false);

    /* Descriptor 1: 0x0FFA00..0x0FFA9F (local 0x7A00..0x7A9F Task 2 ASIL RAM, isolated) */
    mpu_write_descriptor(1u, 0x00u,          0x0FFA00u, 0x0FFA9Fu, false, true);

    /* Descriptor 2: 0x0FFAA0..0x13FFFF (RWX for CPU Supervisor & XGATE) */
    mpu_write_descriptor(2u, mstr_cpu_xgate, 0x0FFAA0u, 0x13FFFFu, false, false);

    /* Descriptor 3: 0x760000..0x760FFF (D8:8000..8FFF Task 2 ASIL code, WP+NEX while SVSEN=1) */
    mpu_write_descriptor(3u, MPUDESC0_MSTR0, 0x760000u, 0x760FFFu, true,  true);

    /* Descriptor 4: 0x761000..0x77FFFF (Flash D8:9000..DF:BFFF, Read-Only + Exec) */
    mpu_write_descriptor(4u, mstr_cpu_xgate, 0x761000u, 0x77FFFFu, true,  false);

    /* Descriptor 5: 0x740000..0x75FFFF (Flash D0:8000..D7:BFFF, Read-Only + Exec) */
    mpu_write_descriptor(5u, mstr_cpu_xgate, 0x740000u, 0x75FFFFu, true,  false);

    /* Initial RAM march sanity check on Task 2 safety RAM (0x7A00..0x7A03) */
    t2->march_fault      = 0u;
    t2->march_saved_word = 0xAAAAu;
    t2->march_cursor     = 0x5555u;

    if (t2->march_cursor != 0x5555u) {
        t2->march_fault = 1u;
    }

    t2->march_cursor = 0xAAAAu;
    if (t2->march_cursor != 0xAAAAu) {
        t2->march_fault = 1u;
    } else if (t2->march_fault == 0u) {
        /* Point Task 2 walking RAM march cursor to 0x7A04 */
        t2->march_cursor = TASK2_SAFETY_RAM_MARCH_START;
    }

    if ((t2->march_fault & 0x01u) != 0u) {
        g_safety_fault_flags_3803 |= 0x40u;
    } else {
        g_safety_fault_flags_3803 &= ~0x40u;
    }

    t2->pats_subfault    = 0u;
    t2->pats_subgate     = 0u;
    t2->porte6_gate      = 0u;
    t2->prev_porte6_gate = 0u;

    /* Latch PORTE.6 initial state for Task 2 ESCL/PATS output gate (D8:816F) */
    t2->prev_porte6_pin = ((REG_PORTE & PORTE_BIT6_MASK) != 0u) ? 1u : 0u;

    /* Enable MPU enforcement in supervisor mode (MPUSEL.SVSEN = 1) */
    REG_MPUSEL |= MPUSEL_SVSEN;
}
