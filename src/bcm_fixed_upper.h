/**
 * @file bcm_fixed_upper.h
 * @brief Shared types, memory-mapped globals, Flash configuration tables,
 *        and function prototypes for the reverse-engineered BCMii fixed upper
 *        flash (PPAGE 0xFF, 0x7FC000..0x7FE874) and XGATE CAN engine
 *        (PPAGE 0xE1, 0x784400..0x784936).
 *
 * Source artifact: disasm/decompiled_fixed.c (159 Ghidra functions) +
 *                  disasm/fixed_FF_C000.asm + disasm/pages/page_E1.asm.
 * Target firmware: Ford Focus MK3 (MY2012) BCMii BV6N-14C094-AS.VBF
 */

#ifndef BCM_FIXED_UPPER_H
#define BCM_FIXED_UPPER_H

#include "mc9s12xep768_regs.h"

/* ========================================================================== */
/* 1. Startup & Copy-Down Descriptors (FF:C26B - FF:C299, D4:9986 - D4:B37D)  */
/* ========================================================================== */

/** 5-byte BSS zero-fill descriptor stored at 0xFF:C272 (8 entries) */
typedef struct {
    uint8_t  gpage;    /* 23-bit global page (0x0F for internal RAM) */
    uint16_t dest16;   /* 16-bit offset within GPAGE                 */
    uint16_t size;     /* Byte count to zero-fill                    */
} bss_zero_desc_t;

/** Variable-length copy-down record stored in PPAGE 0xD4 (D4:9986, 72 records) */
typedef struct {
    uint16_t size;     /* Byte count (0x0000 terminates table at D4:B37D) */
    uint8_t  gpage;    /* Destination GPAGE                               */
    uint16_t dest16;   /* Destination 16-bit offset within GPAGE          */
    uint8_t  data[];   /* 'size' payload bytes immediately follow         */
} copydown_rec_t;

/* Fixed-flash startup table header (0x7FC26B - 0x7FC271) */
#define STARTUP_BSS_COUNT       (*(const uint16_t *)0xC26B)  /* = 8      */
#define STARTUP_BSS_TABLE       (*(const bss_zero_desc_t * const *)0xC26D) /* = 0xC272 */
#define STARTUP_COPYDOWN_PPAGE  (*(const uint8_t  *)0xC26F)  /* = 0xD4   */
#define STARTUP_COPYDOWN_PTR    (*(const uint16_t *)0xC270)  /* = 0x9986 */

/* Reset scratch / warm-boot marker in fixed RAM (global 0x0FFFFE) */
#define RAM_RESET_MARKER_3FFE   (*(volatile uint8_t *)0x3FFE)

/* Startup functions */
void _Startup_CopyDown(void);   /* 0x7FC1F0 [FF:C1F0] */
void Reset_Entry(void);         /* 0x7FC24E [FF:C24E] */
void Reset_Init_Main(void);     /* 0x7FC258 [FF:C258] */

/* External paged application entry points */
extern void app_main_D6_93A6(void);                      /* CALL 0x93A6, 0xD6 */
extern void app_idle_hook_D6_92BE(void);                 /* CALL 0x92BE, 0xD6 */
extern void far_memset_FD_821A(void *dst, uint8_t val, uint16_t len); /* CALL 0x821A, 0xFD */

/* ========================================================================== */
/* 2. OSEK/VDX OS (ECC1 + BCC1) Kernel RAM & Flash Tables                     */
/* ========================================================================== */
/*
 * With MMCCTL1 = 0x0F, local 0x6D38..0x7142 maps to internal RAM 0x0FED38..0x0FF142.
 * Ghidra mislabeled these as Flash DAT_7f6d38..DAT_7f7142 because it assumes ROMHM=0.
 */

#define OS_NUM_TASKS       3u   /* 0=Idle, 1=Extended(D6:92C3), 2=Basic(D6:9320) */
#define OS_NUM_RESOURCES   2u
#define OS_NUM_COUNTERS    3u
#define OS_NUM_ALARMS      2u
#define OS_NUM_AUTO_ALARMS 1u

#define OS_INVALID_ID      0xFFu
#define OS_ISR_STACK_TOP   0x6E1Fu
#define OS_TASK1_STACK_BOT 0x6E41u
#define OS_TASK1_STACK_LEN 0x0302u  /* 770 bytes (0x6E41..0x7142), 0x55-filled */

/* Task state flags (osTaskState[t]) */
#define OS_TASK_FIRST_START  0x01u  /* Needs fresh entry call on first dispatch */
#define OS_TASK_WAITING      0x02u  /* Blocked in WaitEvent                     */
#define OS_TASK_ACTIVE       0x04u  /* Activated / Ready / Running / Waiting    */

/* Task configuration flags (osTaskFlags[t] @ 0xFF:CC1F) */
#define OS_FLAG_AUTOSTART       0x08u
#define OS_FLAG_NON_PREEMPTIVE  0x40u
#define OS_FLAG_EXTENDED        0x80u

/* OSEK Error codes */
#define E_OK        0u
#define E_OS_STATE  7u

/* ORTI SERVICETRACE IDs: (id << 1) | 1 on entry, (id << 1) on exit */
#define ORTI_START_OS_ENTER         0x03u
#define ORTI_START_OS_EXIT          0x02u
#define ORTI_TERMINATE_TASK_ENTER   0x13u
#define ORTI_TERMINATE_TASK_EXIT    0x12u
#define ORTI_GET_RESOURCE_ENTER     0x31u
#define ORTI_GET_RESOURCE_EXIT      0x30u
#define ORTI_RELEASE_RESOURCE_ENTER 0x33u
#define ORTI_RELEASE_RESOURCE_EXIT  0x32u
#define ORTI_CLEAR_EVENT_ENTER      0x43u
#define ORTI_CLEAR_EVENT_EXIT       0x42u
#define ORTI_WAIT_EVENT_ENTER       0x47u
#define ORTI_WAIT_EVENT_EXIT        0x46u
#define ORTI_SET_REL_ALARM_ENTER    0x85u
#define ORTI_SET_REL_ALARM_EXIT     0x84u
#define ORTI_IDLE_LOOP_ENTER        0x9Bu
#define ORTI_IDLE_LOOP_EXIT         0x9Au

/** 3-byte far task entry descriptor in Flash (0xFF:CC13..0xFF:CC1B) */
typedef struct {
    uint16_t addr16;
    uint8_t  ppage;
} os_far_entry_t;

/* Flash-resident OSEK ROM configuration tables (PPAGE 0xFF, 0xCC10..0xCCA9) */
extern const uint8_t         osRomTaskCount;                           /* 0xFF:CC11 (= 3)       */
extern const os_far_entry_t  osTaskEntryTable[OS_NUM_TASKS];           /* 0xFF:CC13..0xFF:CC1B  */
extern const uint8_t         osTaskInitPrio[OS_NUM_TASKS];             /* 0xFF:CC1C [0, 1, 2]   */
extern const uint8_t         osTaskFlags[OS_NUM_TASKS];                /* 0xFF:CC1F [00,88,40]  */
extern const uint16_t        osTaskInitSP[2];                          /* 0xFF:CC22 [0, 0x7142] */
extern const uint8_t         osResCeilingPrio[OS_NUM_RESOURCES];       /* 0xFF:CC26 [254, 2]    */
extern const uint8_t         osIntCfDataTable[114];                    /* 0xFF:CC28..0xFF:CC99  */
extern const uint16_t        osCounterMax[OS_NUM_COUNTERS];            /* 0xFF:CC9A             */
extern const uint8_t         osAlarmCounter[OS_NUM_ALARMS];            /* 0xFF:CCA0 [0, 0]      */
extern const uint8_t         osAlarmTask[OS_NUM_ALARMS];               /* 0xFF:CCA2 [1, 2]      */
extern const uint8_t         osAlarmEvent[OS_NUM_ALARMS];              /* 0xFF:CCA4 [1, 0]      */
extern const uint16_t        osAutoAlarmStart[OS_NUM_AUTO_ALARMS];     /* 0xFF:CCA6 [1]         */
extern const uint16_t        osAutoAlarmCycle[OS_NUM_AUTO_ALARMS];     /* 0xFF:CCA8 [1]         */

/* RAM-resident OSEK kernel control block (0x6D38..0x6E40 -> global 0x0FED38..0x0FEE40) */
extern volatile uint8_t  osCurTask;                           /* 0x6D38 */
extern volatile uint8_t  osReadyNext[OS_NUM_TASKS];           /* 0x6D39..0x6D3B */
extern volatile uint8_t  osTaskPrio[OS_NUM_TASKS];            /* 0x6D3C..0x6D3E */
extern volatile uint8_t  osIsrNesting;                        /* 0x6D3F */
extern volatile uint8_t  osSavedCCRH;                         /* 0x6D40 */
extern volatile uint8_t  osScratchPrev;                       /* 0x6D41 */
extern volatile uint8_t  osScratchCur;                        /* 0x6D42 */
extern volatile uint16_t osCurSP;                             /* 0x6D43..0x6D44 */
extern volatile uint8_t  osSharedStackIdx;                    /* 0x6D45 */
extern volatile uint8_t  osSharedStackOwners[2];              /* 0x6D46..0x6D47 */
extern volatile uint16_t osTaskSP[OS_NUM_TASKS];              /* 0x6D48..0x6D4D */
extern volatile uint8_t  osTaskState[OS_NUM_TASKS];           /* 0x6D4E..0x6D50 */
extern volatile uint8_t  osWaitEventArr[1];                   /* 0x6D51 (indexed [task-1]) */
extern volatile uint8_t  osSetEventArr[1];                    /* 0x6D52 (indexed [task-1]) */
extern volatile uint8_t  osTaskPPage[OS_NUM_TASKS];           /* 0x6D53..0x6D55 */
extern volatile uint8_t  osReserved6E1F;                      /* 0x6E1F */
extern volatile uint8_t  osReserved6E20;                      /* 0x6E20 */
extern volatile uint8_t  osSavedCCR_IntInit;                  /* 0x6E21 */
extern volatile uint8_t  osResSavedPrio[OS_NUM_RESOURCES];    /* 0x6E22..0x6E23 */
extern volatile uint8_t  osResPrevRes[OS_NUM_RESOURCES];      /* 0x6E24..0x6E25 */
extern volatile uint8_t  osTaskTopRes[OS_NUM_TASKS];          /* 0x6E26..0x6E28 */
extern volatile uint8_t  osCounterAlarmHead[OS_NUM_COUNTERS]; /* 0x6E29..0x6E2B */
extern volatile uint16_t osCounterValue[OS_NUM_COUNTERS];     /* 0x6E2C..0x6E31 */
extern volatile uint8_t  osAlarmNext[OS_NUM_ALARMS];          /* 0x6E32..0x6E33 */
extern volatile uint16_t osAlarmExpiry[OS_NUM_ALARMS];        /* 0x6E34..0x6E37 */
extern volatile uint16_t osAlarmCycle[OS_NUM_ALARMS];         /* 0x6E38..0x6E3B */
extern volatile uint8_t  osLastError;                         /* 0x6E3C */
extern volatile uint8_t  osOrtiInIsr;                         /* 0x6E3D */
extern volatile uint8_t  osOrtiServiceId;                     /* 0x6E3E */
extern volatile uint8_t  osOrtiPendingServiceId;              /* 0x6E3F */
extern volatile uint8_t  osAppMode;                           /* 0x6E40 */

/* OSEK kernel functions exported in decompiled_fixed.c (13 functions) */
void    osInitAutoStartAlarms(void);                           /* FUN_7fd0c2       @ 0x7FD0C2 */
void    osFireAlarmAction(uint8_t alarm_id);                   /* FUN_7fd13b       @ 0x7FD13B */
void    osAdvanceCounterAlarms(uint8_t counter_id);            /* FUN_7fd171       @ 0x7FD171 */
void    osStopTickTimer(void);                                 /* FUN_7fd2e4       @ 0x7FD2E4 */
void    osTickISR(void);                                       /* ISR_Vect26_D2EB  @ 0x7FD2EB */
void    j_osStopTickTimer(void);                               /* thunk_FUN_7fd2e4 @ 0x7FD376 */
void    osStartTickTimer(void);                                /* FUN_7fd379       @ 0x7FD379 */
uint8_t osSetEvent_Core(uint8_t mask, uint8_t task_id);        /* FUN_7fd397       @ 0x7FD397 */
void    osInitInterruptPriorities(void);                       /* FUN_7fd440       @ 0x7FD440 */
void    osIsrExitAndDispatch(void);                            /* FUN_7fd482       @ 0x7FD482 */
uint8_t osReadyQueueInsert(uint8_t task_id);                   /* FUN_7fd60c       @ 0x7FD60C */
void    osSwiDispatchISR(void);                                /* ISR_Vect04_D653  @ 0x7FD653 */
void    StartOS(uint8_t app_mode);                             /* FUN_7fd721       @ 0x7FD721 */

/* Additional 8 OSEK API functions recovered from undisassembled bytes in FF:D206..D830 */
uint8_t osSetAbsAlarm_Core(uint8_t alarm_id, uint16_t start, uint16_t cycle); /* 0x7FD206 */
uint8_t SetRelAlarm(uint8_t alarm_id, uint16_t increment, uint16_t cycle);    /* 0x7FD291 */
uint8_t ClearEvent(uint8_t mask);                                             /* 0x7FD3CB */
uint8_t WaitEvent(uint8_t mask);                                              /* 0x7FD3F5 */
uint8_t GetResource(uint8_t res_id);                                          /* 0x7FD514 */
uint8_t ReleaseResource(uint8_t res_id);                                      /* 0x7FD564 */
void    osRescheduleCurrentTask(void);                                        /* 0x7FD5C3 */
uint8_t TerminateTask(void);                                                  /* 0x7FD802 */

/* ========================================================================== */
/* 3. CodeWarrior HCS12X Compiler Runtime Library (0x7FD831 - 0x7FDEE2)       */
/* ========================================================================== */

/** Internal 6-byte unpacked IEEE-754 float representation used on stack */
typedef struct {
    int16_t  exp;   /* (ieee_exp == 0) ? 0 : (ieee_exp - 1); 1.0f => 0x7E */
    uint8_t  sign;  /* 0x00 = positive, 0xFF = negative, 0xFE = overflow  */
    uint32_t mant;  /* 24-bit unsigned significand (bit 23 = implicit 1)  */
} cw_unpacked_f32_t;

#pragma pack(push, 1)
/** 24-bit HCS12X far data pointer (GPAGE:offset16) */
typedef struct {
    uint8_t  page;
    uint16_t addr;
} cw_far_ptr_t;

/** 24-bit HCS12X far function pointer ([addr16_hi, addr16_lo, ppage]) */
typedef struct {
    uint16_t addr16;
    uint8_t  ppage;
} cw_far_fn_t;
#pragma pack(pop)

/* C runtime errno slot in RAM (0x45EB -> global 0x0FC5EB) */
extern volatile uint16_t cw_errno_45EB;

/* Runtime library functions (61 functions matching 0x7FD831..0x7FDEE2) */
float    cw_thunk_modff(float x, float *iptr);                 /* thunk_FUN_7fd933 @ 0x7FD831 */
float    cw_thunk_frexpf(float x, int16_t *exp);               /* thunk_FUN_7fd94b @ 0x7FD834 */
float    cw_thunk_ldexpf(float x, int16_t n);                  /* thunk_FUN_7fd971 @ 0x7FD837 */
void     cw_fadd_core(cw_unpacked_f32_t *a, cw_unpacked_f32_t *b); /* FUN_7fd83a   @ 0x7FD83A */
float    cw_fadd(float a, float b);                            /* FUN_7fd898       @ 0x7FD898 */
float    cw_fsub(float a, float b);                            /* FUN_7fd8ad       @ 0x7FD8AD */
float    cw_fneg(float x);                                     /* FUN_7fd8c0       @ 0x7FD8C0 */
void     cw_fmodf_core(cw_unpacked_f32_t *a, cw_unpacked_f32_t *b); /* FUN_7fd8cb  @ 0x7FD8CB */
void     cw_ffrexp_core(cw_unpacked_f32_t *a, int16_t *exp_out);    /* FUN_7fd903  @ 0x7FD903 */
bool     cw_fldexp_core(cw_unpacked_f32_t *a, int16_t n);      /* FUN_7fd922       @ 0x7FD922 */
float    cw_modff(float x, float *iptr);                       /* FUN_7fd933       @ 0x7FD933 */
float    cw_frexpf(float x, int16_t *exp);                     /* FUN_7fd94b       @ 0x7FD94B */
float    cw_ldexpf(float x, int16_t n);                        /* FUN_7fd971       @ 0x7FD971 */
int8_t   cw_fcmp(float a, float b);                            /* FUN_7fd98f       @ 0x7FD98F */
void     cw_funpacked_to_u32(const cw_unpacked_f32_t *a, uint32_t *out); /* FUN_7fd9b5 @ 0x7FD9B5 */
void     cw_u32_to_f_norm(cw_unpacked_f32_t *a, uint32_t mag); /* FUN_7fd9e7       @ 0x7FD9E7 */
float    cw_ltof(int32_t v);                                   /* FUN_7fda05       @ 0x7FDA05 */
float    cw_ultof(uint32_t v);                                 /* FUN_7fda17       @ 0x7FDA17 */
int32_t  cw_ftol(float x);                                     /* FUN_7fda29       @ 0x7FDA29 */
int32_t  cw_thunk_ftol(float x);                               /* thunk_FUN_7fda29 @ 0x7FDA3A */
void     cw_fdiv_core(cw_unpacked_f32_t *a, cw_unpacked_f32_t *b); /* FUN_7fda3d   @ 0x7FDA3D */
void     cw_fmul_core(cw_unpacked_f32_t *a, const cw_unpacked_f32_t *b); /* FUN_7fdac1 @ 0x7FDAC1 */
float    cw_fmul(float a, float b);                            /* FUN_7fdb18       @ 0x7FDB18 */
float    cw_fdiv(float a, float b);                            /* FUN_7fdb2c       @ 0x7FDB2C */
void     cw_funpack_a(cw_unpacked_f32_t *a, uint32_t bits);    /* FUN_7fdb4a       @ 0x7FDB4A */
void     cw_funpack_b(cw_unpacked_f32_t *b, uint32_t bits);    /* FUN_7fdb5f       @ 0x7FDB5F */
uint32_t cw_fpack_a(const cw_unpacked_f32_t *a);               /* FUN_7fdb74       @ 0x7FDB74 */
void     cw_fpack_b_to_ptr(float *out, const cw_unpacked_f32_t *b); /* FUN_7fdb87  @ 0x7FDB87 */
void     cw_fcopy_b_to_a(cw_unpacked_f32_t *a, const cw_unpacked_f32_t *b); /* FUN_7fdb9e @ 0x7FDB9E */
void     cw_fswap_ab(cw_unpacked_f32_t *a, cw_unpacked_f32_t *b); /* FUN_7fdbab    @ 0x7FDBAB */
void     cw_fzero_a(cw_unpacked_f32_t *a);                     /* FUN_7fdbcc       @ 0x7FDBCC */
void     cw_fzero_b(cw_unpacked_f32_t *b);                     /* LAB_7fdbd7       @ 0x7FDBD7 */
void     cw_foverflow_a(cw_unpacked_f32_t *a);                 /* LAB_7fdbe3       @ 0x7FDBE3 */
void     cw_fnorm_a(cw_unpacked_f32_t *a);                     /* FUN_7fdbec       @ 0x7FDBEC */

uint8_t  cw_bshru(uint8_t val, uint8_t shift);                 /* FUN_7fdc23       @ 0x7FDC23 */
int32_t  cw_ladd(int32_t a, int32_t b);                        /* FUN_7fdc2b       @ 0x7FDC2B */
int8_t   cw_lcmp(int32_t a, int32_t b);                        /* FUN_7fdc34       @ 0x7FDC34 */
int32_t  cw_lneg(int32_t a);                                   /* FUN_7fdc3e       @ 0x7FDC3E */
uint32_t cw_lcom(uint32_t a);                                  /* FUN_7fdc47       @ 0x7FDC47 */
int32_t  cw_ldec(int32_t a);                                   /* FUN_7fdc4c       @ 0x7FDC4C */
uint32_t cw_lmul(uint32_t a, uint32_t b);                      /* FUN_7fdc54       @ 0x7FDC54 */
uint32_t cw_lmulu16(uint32_t a, uint16_t b);                   /* FUN_7fdc7b       @ 0x7FDC7B */
void     cw_ldivmodu_core(uint32_t *quot, uint32_t *rem_inout, uint32_t divisor); /* FUN_7fdc8a @ 0x7FDC8A */
uint32_t cw_ldivu(uint32_t a, uint32_t b);                     /* FUN_7fdd2c       @ 0x7FDD2C */
void     cw_lneg_mem32(int32_t *p);                            /* FUN_7fdd3a       @ 0x7FDD3A */
int32_t  cw_ldivs(int32_t a, int32_t b);                       /* FUN_7fdd46       @ 0x7FDD46 */
uint32_t cw_lmodu(uint32_t a, uint32_t b);                     /* FUN_7fdd7b       @ 0x7FDD7B */
int32_t  cw_lmods(int32_t a, int32_t b);                       /* FUN_7fdd8c       @ 0x7FDD8C */

uint16_t cw_switch_tab8_rel(uint16_t idx, const uint8_t *tbl, uint16_t base);     /* FUN_7fddbe @ 0x7FDDBE */
uint16_t cw_switch_tab16_abs(uint16_t idx, const uint16_t *tbl);                  /* FUN_7fddc3 @ 0x7FDDC3 */
uint16_t cw_switch_tab8_u8_rel(uint16_t idx, const uint8_t *tbl, uint16_t base);  /* FUN_7fddce @ 0x7FDDCE */
uint16_t cw_switch_search16_abs(uint16_t key, const uint16_t *tbl);               /* FUN_7fdde2 @ 0x7FDDE2 */
uint16_t cw_switch_search16_rel(uint16_t key, const uint8_t *tbl, uint16_t base); /* FUN_7fddf6 @ 0x7FDDF6 */
uint16_t cw_switch_search8_abs(uint16_t key, const uint8_t *tbl);                 /* FUN_7fde0d @ 0x7FDE0D */
uint16_t cw_switch_search8_rel(uint16_t key, const uint8_t *tbl, uint16_t base);  /* FUN_7fde24 @ 0x7FDE24 */

void     cw_call_ind(cw_far_fn_t fn);                          /* FUN_7fde3e       @ 0x7FDE3E */
int8_t   cw_far_ptr_cmp(cw_far_ptr_t p1, cw_far_ptr_t p2);     /* FUN_7fde4f       @ 0x7FDE4F */
void     cw_apply_sign_32(uint8_t *sign, int32_t *val);        /* FUN_7fde5e       @ 0x7FDE5E */
void     cw_u32_set_pos(uint8_t *sign);                        /* FUN_7fde66       @ 0x7FDE66 */
void     cw_i32_abs_sign(uint8_t *sign, int32_t *val);         /* FUN_7fde69       @ 0x7FDE69 */
void     cw_global_to_logical(uint8_t *page_inout, uint16_t *addr_inout); /* FUN_7fde73 @ 0x7FDE73 */
void     cw_thunk_global_to_logical(uint8_t *page_inout, uint16_t *addr_inout); /* thunk_FUN_7fde73 @ 0x7FDEDF */
cw_far_ptr_t cw_logical_to_global(uint16_t logical_addr);      /* FUN_7fdee2       @ 0x7FDEE2 */

/* ========================================================================== */
/* 4. XGATE Volcano CAN Coprocessor Driver (PPAGE 0xE1, 0x784400 - 0x784936)  */
/* ========================================================================== */

/** Volcano TX frame descriptor (in SIGCFG PPAGE 0xE0, XGATE 0x0800..0x3FFF) */
typedef struct {
    uint16_t idr_hi;     /* +0x00 MSCAN CANTXIDR0..1 */
    uint16_t idr_lo;     /* +0x02 MSCAN CANTXIDR2..3 */
    uint8_t *data_ptr;   /* +0x04 Pointer to packed signal payload in XGATE RAM */
    uint8_t  dlc;        /* +0x06 Data Length Code (0..8)                       */
    uint8_t  byte_mask;  /* +0x07 Bitmask of active payload bytes               */
} xg_can_tx_frame_desc_t;

/** Volcano RX frame descriptor (8 bytes/entry in SIGCFG) */
typedef struct {
    uint8_t *buf_ptr;     /* +0x00 Destination signal buffer in XGATE RAM */
    uint8_t *rx_flag_ptr; /* +0x02 Destination RX-indication flag byte    */
    uint16_t notify_flag; /* +0x04 Non-zero flag returned to XGATE wrapper*/
    uint8_t  dlc;         /* +0x06 Expected DLC                           */
    uint8_t  byte_mask;   /* +0x07 Bitmask of bytes to unpack             */
    uint8_t  rx_flag_bit; /* +0x08 Bit mask OR'd into *rx_flag_ptr        */
} xg_can_rx_frame_desc_t;

/** Volcano bus mode table entry (6 bytes/mode at *(0x492A) + 6 * mode) */
typedef struct {
    xg_can_rx_frame_desc_t *rx_frames;  /* +0x00 RX frame descriptor array */
    xg_can_tx_frame_desc_t **tx_frames; /* +0x02 TX frame pointer array    */
    const void             *rx_lookup;  /* +0x04 RX ID lookup table        */
} xg_volcano_mode_entry_t;

/** Raw CAN RX mailbox passed from XGATE to S12X via XGSWT (0xA474/0xA4EA/0xA560) */
typedef struct {
    uint8_t  is_ext;     /* +0x00 1 if 29-bit extended ID, 0 if 11-bit standard */
    uint8_t  dlc;        /* +0x01 Payload length (0..8)                         */
    uint32_t packed_id;  /* +0x02 Right-aligned CAN identifier                  */
    uint8_t  data[8];    /* +0x06 Payload bytes                                 */
} xg_s12_rx_mbox_t;

/** Volcano per-controller SIGCFG descriptor (0x0920 CAN1, 0x0940 CAN0, 0x0960 CAN2) */
typedef struct {
    mscan_regs_t     *mscan;           /* +0x00 MSCAN peripheral base (0x0140/80/C0) */
    uint16_t          fast_id0_hi;     /* +0x02 Fast-path RX ID 0                    */
    const void       *search_tbl0;     /* +0x04 RX ID search table metadata          */
    const void       *search_tbl1;     /* +0x06                                      */
    uint16_t          search_mode;     /* +0x08 1=shift, 2=2-level, 3=binary search  */
    uint16_t         *ram_tx_pending;  /* +0x0A 256-bit pending TX bitmap (16 x u16) */
    uint16_t         *ram_tx_inflight; /* +0x0C 256-bit in-flight TX bitmap          */
    uint8_t          *tx_slot_prio;    /* +0x0E Frame indices in TX slots 0..2       */
    volatile uint8_t *flags;           /* +0x10 [0]=CPU lock, [1]=TX busy, [2]=RX busy */
    xg_s12_rx_mbox_t *s12_rx_mbox;     /* +0x12 Pass-through mailbox to S12X (UDS)   */
    uint16_t          sw_mask_hi;      /* +0x14 Pass-through filter mask hi          */
    uint16_t          sw_code_hi;      /* +0x16 Pass-through filter code hi          */
    uint16_t          sw_mask_lo;      /* +0x18 Pass-through filter mask lo          */
    uint16_t          sw_code_lo;      /* +0x1A Pass-through filter code lo          */
    uint8_t           sw_trig_cfg;     /* +0x1C XGSWT vector offset (0x64..0x72)     */
    uint8_t           tx_sem;          /* +0x1D Hardware semaphore ID (1/3/5)        */
    uint8_t           rx_sem;          /* +0x1E Hardware semaphore ID for RX unpack  */
} xg_sigcfg_ctrl_t;

/** 8-byte CAN controller descriptor in trailing Flash table (0x784912..0x784929) */
typedef struct {
    void             *ram_state;  /* +0x00 Per-channel RAM state (0xA04A/A3C8/A412) */
    xg_sigcfg_ctrl_t *sigcfg;     /* +0x02 SIGCFG controller struct (0x0920/40/60)  */
    uint8_t          *net_cfg;    /* +0x04 Network RAM config (+0x43 = bus mode)    */
    uint16_t          channel;    /* +0x06 Channel tag (0x0000/0x0600/0x0700)       */
} xg_can_ctrl_desc_t;

/* XGATE Volcano CAN functions (originally merged as XGATE_Code_Start @ 0x784400) */
uint16_t xg_find_first_set_bit_256(const uint16_t *bitmap);                    /* 0x784400 */
void     xg_can_abort_lowest_prio_tx_buf(const uint8_t *tx_slot_prio,
                                         mscan_regs_t *mscan,
                                         uint8_t candidate_prio);              /* 0x784448 */
void     xg_can_tx_schedule(const xg_can_ctrl_desc_t *desc);                   /* 0x784480 */
void     xg_can_tx_isr(const xg_can_ctrl_desc_t *desc);                        /* 0x7845EE */
uint16_t xg_can_rx_isr(const xg_can_ctrl_desc_t *desc);                        /* 0x784638 */

#include "bcm_structs.h"

#endif /* BCM_FIXED_UPPER_H */
