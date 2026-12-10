/**
 * @file bcm_startup.c
 * @brief Reset vector entry, stack/memory-map initialization, BSS zero-fill,
 *        and initialized RAM copy-down routines for BCMii BV6N-14C094-AS.
 *
 * Covers disasm/decompiled_fixed.c lines 620-850:
 *   - _Startup_CopyDown @ 0x7FC1F0 [FF:C1F0]
 *   - Reset_Entry       @ 0x7FC24E [FF:C24E]
 *   - Reset_Init_Main   @ 0x7FC258 [FF:C258]
 *
 * Verified against disasm/fixed_FF_C000.asm (0x7FC1F0..0x7FC275).
 */

#include "bcm_fixed_upper.h"

/**
 * @brief Zero-fills all 8 BSS regions and copies all 72 initialized data records
 *        from Flash PPAGE 0xD4 (D4:9986..D4:B37D) into internal RAM using
 *        23-bit global stores (GPAGE + GSTD/GSTAA).
 *
 * Original symbol: _Startup_CopyDown @ 0x7FC1F0 [FF:C1F0]
 * Calling convention: CALL 0xC1F0, 0x00 -> RTC
 *
 * Key data copied during Phase 2:
 *   - Record [20] (D4:9E32) populates 4,018 bytes at 0x0F8000..0x0F8FB1, which
 *     holds the XGATE RAM vector table (0x8000..0x81C3) and XGATE RAM routines
 *     (ATD0/ATD1 acquisition, PIT1/PIT3 timers, CAN/XGSWT dispatchers).
 *   - BSS descriptor #2 (0x0FD002..0x0FF207) zeroes the entire OSEK RTOS RAM
 *     region (local 0x6D38..0x7142 = global 0x0FED38..0x0FF142).
 *
 * Note: At 0x7FC21E, STAA 0x0015 writes PPAGE (NOT DIRECT) with 0xD4 so that
 *       logical addresses 0x9986..0xB37D read from Flash PPAGE 0xD4.
 */
void _Startup_CopyDown(void)
{
    /* Phase 1: Zero-fill 8 BSS regions listed at 0xFF:C272 (count at 0xFF:C26B) */
    const bss_zero_desc_t *bss = STARTUP_BSS_TABLE;
    uint16_t bss_count = STARTUP_BSS_COUNT;

    for (uint16_t i = 0; i < bss_count; i++) {
        uint8_t  gpage = bss[i].gpage;
        uint16_t dest  = bss[i].dest16;
        uint16_t size  = bss[i].size;

        REG_GPAGE = gpage;

        /* Word-wise zero fill (GSTD 2, IY+) */
        uint16_t words = (uint16_t)(size >> 1);
        for (uint16_t w = 0; w < words; w++) {
            cpu_gstore16(gpage, dest, 0x0000u);
            dest = (uint16_t)(dest + 2u);
        }

        /* Trailing odd byte (GSTAA 1, IY+) */
        if ((size & 1u) != 0u) {
            cpu_gstore8(gpage, dest, 0x00u);
        }
    }

    /* Phase 2: Copy initialized data records from PPAGE 0xD4 (D4:9986) */
    REG_PPAGE = STARTUP_COPYDOWN_PPAGE; /* 0xD4 -> maps 0x8000..0xBFFF to Flash D4 */
    const uint8_t *cursor = (const uint8_t *)(uintptr_t)STARTUP_COPYDOWN_PTR;

    for (;;) {
        uint16_t size = (uint16_t)(((uint16_t)cursor[0] << 8) | cursor[1]);
        cursor += 2;
        if (size == 0u) {
            break; /* Terminated by 0x0000 at D4:B37D */
        }

        uint8_t  gpage = cursor[0];
        uint16_t dest  = (uint16_t)(((uint16_t)cursor[1] << 8) | cursor[2]);
        cursor += 3;

        REG_GPAGE = gpage;

        /* Word-wise copy (LDD 2, IX+ / GSTD 2, IY+) */
        uint16_t words = (uint16_t)(size >> 1);
        for (uint16_t w = 0; w < words; w++) {
            uint16_t val = (uint16_t)(((uint16_t)cursor[0] << 8) | cursor[1]);
            cursor += 2;
            cpu_gstore16(gpage, dest, val);
            dest = (uint16_t)(dest + 2u);
        }

        /* Trailing odd byte (LDAA 1, IX+ / GSTAA 1, IY+) */
        if ((size & 1u) != 0u) {
            cpu_gstore8(gpage, dest, *cursor++);
        }
    }
    /* Returns via RTC (restores caller's PPAGE from stack) */
}

/**
 * @brief Application reset entry point reached via bootloader trampolines 0..2
 *        (HW vectors 0xFFFE Reset, 0xFFFC Clock Monitor Reset, 0xFFFA COP Reset).
 *
 * Original symbol: Reset_Entry @ 0x7FC24E [FF:C24E]
 *
 * Configures MC9S12XEP768 memory mapping (MMCCTL1 = 0x0F -> local 0x4000..0x7FFF
 * remapped to internal RAM 0x0FC000..0x0FFFFF), clears the reset marker at
 * 0x3FFE (global 0x0FFFFE), and jumps to Reset_Init_Main.
 *
 * Note: Bytes 0x7FC246..0x7FC24D immediately preceding Reset_Entry encode an
 *       alternate warm-entry stub (`LDAB #2; STAB 0x3FFE; JSR 0xC258`).
 */
void Reset_Entry(void)
{
    REG_MMCCTL1 = 0x0Fu;       /* RAMHM=1, EROMON=1, ROMHM=1, ROMON=1 */
    RAM_RESET_MARKER_3FFE = 0; /* Clear cold-reset marker at 0x0FFFFE */
    Reset_Init_Main();         /* Tail JMP 0xC258                     */
}

/**
 * @brief Initializes the CPU stack pointer and RPAGE, runs C startup copy-down,
 *        and invokes application main() at D6:93A6.
 *
 * Original symbol: Reset_Init_Main @ 0x7FC258 [FF:C258]
 *
 * Stack setup:
 *   - SP = 0x1100 with RPAGE = 0xF9 -> global 0x0F9100 (256-byte startup/idle
 *     stack spanning 0x0F9000..0x0F90FF).
 *   - app_main_D6_93A6 initializes hardware/MPU/XGATE (EB:A192) and calls
 *     StartOS (FF:D721), which never returns.
 */
void Reset_Init_Main(void)
{
    cpu_set_sp(0x1100u);  /* LDS #0x1100 (global 0x0F9100 under RPAGE=0xF9) */
    REG_MMCCTL1 = 0x0Fu;  /* Ensure RAMHM|EROMON|ROMHM|ROMON active         */
    REG_RPAGE   = 0xF9u;  /* Map 0x1000..0x1FFF to RAM bank 0xF9            */

    _Startup_CopyDown();  /* CALL 0xC1F0, 0x00                              */
    app_main_D6_93A6();   /* CALL 0x93A6, 0xD6 (main -> EB:A192 -> StartOS) */
}
