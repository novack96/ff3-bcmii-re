/**
 * @file mc9s12xep768_regs.h
 * @brief Freescale/NXP MC9S12XEP768 hardware register definitions and CPU intrinsics
 *        observed in Ford Focus MK3 (MY2012) BCMii firmware (BV6N-14C094-AS).
 *
 * Architecture notes (verified from BV6N-14C094-AS disassembly):
 * - Reset_Entry (0x7FC24E) sets MMCCTL1 (0x0013) = 0x0F (RAMHM=1, EROMON=1, ROMHM=1, ROMON=1).
 *   With ROMHM=1 and RAMHM=1 on MC9S12XEP768:
 *     - Local 0x0000..0x03FF : Memory-mapped I/O registers (DIRECT = 0x00)
 *     - Local 0x0800..0x0BFF : Paged D-Flash/EEPROM window (EPAGE)
 *     - Local 0x0C00..0x0FFF : Fixed D-Flash/EEPROM (EPAGE 0xFF -> global 0x13FC00..0x13FFFF)
 *     - Local 0x1000..0x1FFF : Paged RAM window (RPAGE; Reset_Init_Main sets RPAGE = 0xF9)
 *     - Local 0x2000..0x3FFF : Fixed internal RAM (global 0x0FE000..0x0FFFFF)
 *     - Local 0x4000..0x7FFF : Remapped to internal RAM (global 0x0FC000..0x0FFFFF, RPAGE 0xFC..0xFF)
 *                              Note: PPAGE 0xFD flash is accessed via CALL/paged window (0x8000..0xBFFF).
 *     - Local 0x8000..0xBFFF : Paged Flash window (PPAGE)
 *     - Local 0xC000..0xFFFF : Fixed Upper Flash (PPAGE 0xFF -> global 0x7FC000..0x7FFFFF)
 * - On MC9S12XE, PPAGE is at 0x0015 (NOT 0x0030), and DIRECT is at 0x0011 (left at 0x00).
 */

#ifndef MC9S12XEP768_REGS_H
#define MC9S12XEP768_REGS_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* ========================================================================== */
/* Register Access Helpers                                                    */
/* ========================================================================== */

#define REG8(addr)   (*(volatile uint8_t  *)(uintptr_t)(addr))
#define REG16(addr)  (*(volatile uint16_t *)(uintptr_t)(addr))

/* ========================================================================== */
/* S12XMMC - Memory Mapping Control Registers (0x0010 - 0x001F)               */
/* ========================================================================== */

#define REG_GPAGE    REG8(0x0010)  /* Global Page Index Register (bits 22:16) */
#define REG_DIRECT   REG8(0x0011)  /* Direct Page Register (remains 0x00)     */
#define REG_MMCCTL1  REG8(0x0013)  /* MMC Control 1 (0x0F: RAMHM|EROMON|ROMHM|ROMON) */
#define REG_PPAGE    REG8(0x0015)  /* Program Page Index Register (MC9S12XE)  */
#define REG_RPAGE    REG8(0x0016)  /* RAM Page Index Register                 */
#define REG_EPAGE    REG8(0x0017)  /* EEPROM/D-Flash Page Index Register      */
#define REG_IRQCR    REG8(0x001E)  /* IRQ Control Register                    */

/* ========================================================================== */
/* CRG - Clock and Reset Generator (0x0034 - 0x003F)                          */
/* ========================================================================== */

#define REG_CRGFLG   REG8(0x0037)  /* CRG Flags (RTIF=0x80, LOCKIF=0x10, SCMIF=0x02) */
#define REG_CRGINT   REG8(0x0038)  /* CRG Interrupt Enable                    */
#define REG_PLLCTL   REG8(0x003A)  /* PLL Control                             */
#define REG_COPCTL   REG8(0x003C)  /* COP Control                             */
#define REG_ARMCOP   REG8(0x003F)  /* COP Timer Arm/Reset (0x55/0xAA; invalid forces reset) */

/* ========================================================================== */
/* ECT - Enhanced Capture Timer (0x0040 - 0x007F)                             */
/* ========================================================================== */

#define REG_ECT_TSCR1    REG8(0x0046)  /* Timer System Control 1 (PRNT = 0x08) */
#define REG_ECT_TFLG1    REG8(0x004E)  /* Main Timer Interrupt Flag 1 (Ch0..7) */
#define REG_ECT_MCCTL    REG8(0x0066)  /* Modulus Down-Counter Control         */
#define REG_ECT_MCFLG    REG8(0x0067)  /* Modulus Down-Counter Flag (MCZF=0x80)*/
#define REG_ECT_PTMCPSR  REG8(0x006F)  /* Precision Timer Modulus Prescaler    */
#define REG_ECT_MCCNT    REG16(0x0076) /* Modulus Down-Counter Count Register  */

#define ECT_TSCR1_PRNT   0x08u  /* Precision Timer Enable                      */
#define ECT_MCCTL_MCEN   0x04u  /* Modulus Down-Counter Enable                 */
#define ECT_MCCTL_FLMC   0x08u  /* Force Load Register into Modulus Counter    */
#define ECT_MCCTL_MODMC  0x40u  /* Modulus Mode Enable (periodic reload)       */
#define ECT_MCCTL_MCZI   0x80u  /* Modulus Counter Underflow Interrupt Enable  */
#define ECT_MCFLG_MCZF   0x80u  /* Modulus Counter Underflow Flag (write 1 clr)*/

/* ========================================================================== */
/* FTM / MPU / INT Controllers (0x0100 - 0x012F)                              */
/* ========================================================================== */

#define REG_FSTAT        REG8(0x0106)  /* Flash Status Register                */
#define REG_FERSTAT      REG8(0x0107)  /* Flash Error Status Register          */
#define REG_MPUFLG       REG8(0x0114)  /* MPU Flag Register (AEF = 0x80)       */
#define REG_INT_CFADDR   REG8(0x0127)  /* Interrupt Config Address (bits 7:4)  */
#define REG_INT_CFDATA0  REG8(0x0128)  /* Interrupt Config Data 0..7           */

/* ========================================================================== */
/* MSCAN0 / MSCAN1 / MSCAN2 Base Addresses (0x0140, 0x0180, 0x01C0)           */
/* ========================================================================== */

#define MSCAN0_BASE  0x0140u
#define MSCAN1_BASE  0x0180u
#define MSCAN2_BASE  0x01C0u

typedef struct {
    volatile uint8_t  ctl0;        /* +0x00 CANCTL0  */
    volatile uint8_t  ctl1;        /* +0x01 CANCTL1  */
    volatile uint8_t  btr0;        /* +0x02 CANBTR0  */
    volatile uint8_t  btr1;        /* +0x03 CANBTR1  */
    volatile uint8_t  rflg;        /* +0x04 CANRFLG  (RXF=0x01, WUPIF=0x80) */
    volatile uint8_t  rier;        /* +0x05 CANRIER  */
    volatile uint8_t  tflg;        /* +0x06 CANTFLG  (TXE0..2 = 0x01..0x04) */
    volatile uint8_t  tier;        /* +0x07 CANTIER  (TXEIE0..2)            */
    volatile uint8_t  tarq;        /* +0x08 CANTARQ  (ABTRQ0..2)            */
    volatile uint8_t  taak;        /* +0x09 CANTAAK  (ABTAK0..2)            */
    volatile uint8_t  tbsel;       /* +0x0A CANTBSEL (TX0..2 select)        */
    volatile uint8_t  idac;        /* +0x0B CANIDAC  */
    volatile uint8_t  reserved0c;  /* +0x0C          */
    volatile uint8_t  misc;        /* +0x0D CANMISC  */
    volatile uint8_t  rxerr;       /* +0x0E CANRXERR */
    volatile uint8_t  txerr;       /* +0x0F CANTXERR */
    volatile uint8_t  idar0[4];    /* +0x10..0x13    */
    volatile uint8_t  idmr0[4];    /* +0x14..0x17    */
    volatile uint8_t  idar1[4];    /* +0x18..0x1B    */
    volatile uint8_t  idmr1[4];    /* +0x1C..0x1F    */
    volatile uint16_t rxidr_hi;    /* +0x20..0x21 CANRXIDR0..1 */
    volatile uint16_t rxidr_lo;    /* +0x22..0x23 CANRXIDR2..3 */
    volatile uint8_t  rxdsr[8];    /* +0x24..0x2B CANRXDSR0..7 */
    volatile uint8_t  rxdlr;       /* +0x2C CANRXDLR (DLC in [3:0]) */
    volatile uint8_t  reserved2d;  /* +0x2D          */
    volatile uint16_t rxtsr;       /* +0x2E..0x2F CANRXTSR     */
    volatile uint16_t txidr_hi;    /* +0x30..0x31 CANTXIDR0..1 */
    volatile uint16_t txidr_lo;    /* +0x32..0x33 CANTXIDR2..3 */
    volatile uint8_t  txdsr[8];    /* +0x34..0x3B CANTXDSR0..7 */
    volatile uint8_t  txdlr;       /* +0x3C CANTXDLR           */
    volatile uint8_t  txtbpr;      /* +0x3D CANTXTBPR (local TX priority) */
    volatile uint16_t txtsr;       /* +0x3E..0x3F CANTXTSR     */
} mscan_regs_t;

#define MSCAN_RFLG_RXF    0x01u
#define MSCAN_RFLG_WUPIF  0x80u
#define MSCAN_IDR_IDE     0x0008u  /* Extended 29-bit ID flag in IDR1 bit 3 */

/* ========================================================================== */
/* PIT & XGATE Control Registers (0x0340 - 0x039F)                            */
/* ========================================================================== */

#define REG_PITINTE   REG8(0x0342)   /* PIT Interrupt Enable                  */
#define REG_PITTF     REG8(0x0345)   /* PIT Time-Out Flag (Ch0..7)            */

#define REG_XGMCTL    REG16(0x0380)  /* XGATE Module Control                  */
#define REG_XGISPSEL  REG8(0x0385)   /* XGATE Initial SP / VBR Select         */
#define REG_XGVBR     REG16(0x0386)  /* XGATE Vector Base / ISP74 / ISP31     */
#define REG_XGSWT     REG16(0x0398)  /* XGATE Software Trigger (mask:val)     */
#define REG_XGSWTL    REG8(0x0399)   /* XGATE Software Trigger Low (pending)  */

/* ========================================================================== */
/* HCS12X / XGATE CPU Intrinsics (declared for portable C syntax checking)    */
/* ========================================================================== */

extern void     cpu_cli(void);                    /* CLI (enable IRQ)          */
extern void     cpu_sei(void);                    /* SEI (disable IRQ)         */
extern void     cpu_swi(void);                    /* SWI (0x3F -> FF:D653)     */
extern void     cpu_rti(void);                    /* RTI (return from ISR)     */
extern void     cpu_bgnd(void);                   /* BGND (0x00 debug trap)    */
extern uint8_t  cpu_get_ccr(void);                /* TPA / TFR CCRL, B         */
extern void     cpu_set_ccr(uint8_t ccr);         /* TAP / TFR B, CCRL         */
extern uint8_t  cpu_get_ccrh(void);               /* TFR CCRH, B (IPL [2:0])   */
extern void     cpu_set_ccrh(uint8_t ipl);        /* ANDCC / ORCC / TFR B,CCRH */
extern uint16_t cpu_get_sp(void);                 /* STS                       */
extern void     cpu_set_sp(uint16_t sp);          /* LDS                       */

/* 23-bit global addressing (GPAGE:offset16 -> GSTD/GSTAA/GLDD/GLDAA) */
extern void     cpu_gstore16(uint8_t gpage, uint16_t off, uint16_t val);
extern void     cpu_gstore8(uint8_t gpage, uint16_t off, uint8_t val);

/* Paged far call helper: CALL addr16, ppage */
extern void     cpu_far_call(uint8_t ppage, uint16_t addr16);

/* XGATE hardware semaphore instructions (SSEM / CSEM) */
extern bool     xg_ssem(uint8_t sem_id);          /* SSEM Rn -> returns lock ok */
extern void     xg_csem(uint8_t sem_id);          /* CSEM #imm / Rn             */

#endif /* MC9S12XEP768_REGS_H */
