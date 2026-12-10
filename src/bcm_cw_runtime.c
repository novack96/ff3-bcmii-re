/**
 * @file bcm_cw_runtime.c
 * @brief Reverse-engineered Freescale/Metrowerks CodeWarrior HCS12X C Compiler
 *        Runtime Library located in fixed upper flash (0x7FD831..0x7FDEE2).
 *
 * Covers all 61 runtime functions in disasm/decompiled_fixed.c (lines 2362-6257),
 * verified directly against disasm/fixed_FF_C000.asm:
 *   - IEEE-754 single-precision float math (32 functions: 0x7FD831..0x7FDBEC)
 *   - 8/32-bit integer arithmetic & shift  (14 functions: 0x7FDC23..0x7FDD8C)
 *   - Switch jump/search table dispatchers  (7 functions: 0x7FDDBE..0x7FDE24)
 *   - Far call, pointer compare, sign & MC9S12X address translation
 *                                           (8 functions: 0x7FDE3E..0x7FDEE2)
 *
 * HCS12X CodeWarrior ABI notes:
 *   - 32-bit values (float, int32_t, uint32_t) pass/return in X:D (X=MSW, D=LSW).
 *   - Binary 32-bit integer helpers (_LADD, _LCMP, _LMUL, _LDIVU/S, _LMODU/S)
 *     are callee-cleaned (pop the 4-byte stack argument before returning).
 *   - Comparison helpers (_FCMP, _LCMP, _FAR_PTR_CMP) return results in CPU CCR;
 *     modeled here as int8_t (-1, 0, +1) for readable portable C.
 */

#include "bcm_fixed_upper.h"
#include <string.h>

/* IEEE-754 bit-cast helpers (strict-aliasing safe) */
static uint32_t f32_to_bits(float f)
{
    uint32_t u;
    memcpy(&u, &f, sizeof(u));
    return u;
}

static float bits_to_f32(uint32_t u)
{
    float f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

/* Internal overflow helper LAB_7fd964 (sets errno=1 at 0x45EB, returns +Inf) */
static float cw_ret_erange_inf(void)
{
    cw_errno_45EB = 1u; /* ERANGE */
    return bits_to_f32(0x7F800000u); /* +INFINITY loaded from 0xFF:C2A9 */
}

/* ========================================================================== */
/* Section 1: IEEE-754 Single-Precision Float Library (0x7FD831 - 0x7FDBEC)   */
/* ========================================================================== */

/* 1. thunk_FUN_7fd933 @ 0x7FD831 [FF:D831] -> JMP 0xD933 (_FMODF) */
float cw_thunk_modff(float x, float *iptr)
{
    return cw_modff(x, iptr);
}

/* 2. thunk_FUN_7fd94b @ 0x7FD834 [FF:D834] -> JMP 0xD94B (_FFREXP) */
float cw_thunk_frexpf(float x, int16_t *exp)
{
    return cw_frexpf(x, exp);
}

/* 3. thunk_FUN_7fd971 @ 0x7FD837 [FF:D837] -> JMP 0xD971 (_FLDEXP) */
float cw_thunk_ldexpf(float x, int16_t n)
{
    return cw_ldexpf(x, n);
}

/* 4. FUN_7fd83a @ 0x7FD83A [FF:D83A] -> _FADD_CORE (unpacked float add/sub) */
void cw_fadd_core(cw_unpacked_f32_t *a, cw_unpacked_f32_t *b)
{
    int16_t diff = (int16_t)(a->exp - b->exp);

    if (diff < 0) {
        cw_fswap_ab(a, b);
        if (diff < -23) {
            return;
        }
        diff = (int16_t)(-diff);
    } else if (diff >= 23) {
        return;
    }

    if (diff != 0) {
        b->mant >>= (uint16_t)diff;
    }

    if (a->sign == b->sign) {
        uint32_t sum = a->mant + b->mant;
        if ((sum & 0x01000000u) != 0u) {
            sum >>= 1;
            a->exp++;
        }
        a->mant = sum & 0x00FFFFFFu;
    } else {
        int32_t sub = (int32_t)a->mant - (int32_t)b->mant;
        if (sub < 0) {
            a->sign ^= 0xFFu;
            a->mant  = (uint32_t)(-sub);
        } else {
            a->mant  = (uint32_t)sub;
        }
        cw_fnorm_a(a);
    }
}

/* 5. FUN_7fd898 @ 0x7FD898 [FF:D898] -> _FADD (float a + b) */
float cw_fadd(float a, float b)
{
    cw_unpacked_f32_t ua, ub;
    cw_funpack_a(&ua, f32_to_bits(a));
    cw_funpack_b(&ub, f32_to_bits(b));
    cw_fadd_core(&ua, &ub);
    return bits_to_f32(cw_fpack_a(&ua));
}

/* 6. FUN_7fd8ad @ 0x7FD8AD [FF:D8AD] -> _FSUB (float a - b) */
float cw_fsub(float a, float b)
{
    uint32_t bb = f32_to_bits(b);
    if (bb != 0u) {
        bb ^= 0x80000000u; /* Flip sign bit of non-zero b */
    }
    return cw_fadd(a, bits_to_f32(bb));
}

/* 7. FUN_7fd8c0 @ 0x7FD8C0 [FF:D8C0] -> _FNEG (float -x, preserves +0.0f) */
float cw_fneg(float x)
{
    uint32_t bits = f32_to_bits(x);
    if (bits != 0u) {
        bits ^= 0x80000000u;
    }
    return bits_to_f32(bits);
}

/* 8. FUN_7fd8cb @ 0x7FD8CB [FF:D8CB] -> _FMODF_CORE (split into frac a, int b) */
void cw_fmodf_core(cw_unpacked_f32_t *a, cw_unpacked_f32_t *b)
{
    int16_t int_bits = (int16_t)(a->exp - 0x7D);

    if (int_bits <= 0) {
        /* |x| < 1.0f: integer part b = 0, fractional part a = x */
        cw_fzero_b(b);
        return;
    }
    if (int_bits > 24) {
        /* |x| >= 2^24: pure integer, fractional part a = 0 */
        cw_fzero_a(a);
        return;
    }

    uint32_t mask = ~((1u << (24 - int_bits)) - 1u);
    b->mant &= mask;
    a->mant -= b->mant;
    cw_fnorm_a(a);
}

/* 9. FUN_7fd903 @ 0x7FD903 [FF:D903] -> _FFREXP_CORE (split mantissa/exponent) */
void cw_ffrexp_core(cw_unpacked_f32_t *a, int16_t *exp_out)
{
    if (a->exp == 0) {
        a->exp = 24;
        cw_fnorm_a(a);
        if (a->exp == 0) {
            *exp_out = 0;
            return;
        }
    }
    *exp_out = (int16_t)(a->exp - 0x7D);
    a->exp   = 0x7D; /* Scales mantissa into [0.5, 1.0) */
}

/* 10. FUN_7fd922 @ 0x7FD922 [FF:D922] -> _FLDEXP_CORE (add exponent n; true on overflow) */
bool cw_fldexp_core(cw_unpacked_f32_t *a, int16_t n)
{
    int32_t sum = (int32_t)a->exp + (int32_t)n;
    if (sum < -32768 || sum >= 256) {
        return true; /* Sets V=1 in CCR */
    }
    a->exp = (int16_t)sum;
    return false;
}

/* 11. FUN_7fd933 @ 0x7FD933 [FF:D933] -> _FMODF / modff() */
float cw_modff(float x, float *iptr)
{
    cw_unpacked_f32_t a, b;
    cw_funpack_b(&b, f32_to_bits(x));
    cw_fcopy_b_to_a(&a, &b);
    cw_fmodf_core(&a, &b);
    cw_fpack_b_to_ptr(iptr, &b);
    return bits_to_f32(cw_fpack_a(&a));
}

/* 12. FUN_7fd94b @ 0x7FD94B [FF:D94B] -> _FFREXP / frexpf() */
float cw_frexpf(float x, int16_t *exp)
{
    cw_unpacked_f32_t a, b;
    int16_t e = 0;
    cw_funpack_b(&b, f32_to_bits(x));
    cw_fcopy_b_to_a(&a, &b);
    cw_ffrexp_core(&a, &e);
    *exp = e;
    return bits_to_f32(cw_fpack_a(&a));
}

/* 13. FUN_7fd971 @ 0x7FD971 [FF:D971] -> _FLDEXP / ldexpf() */
float cw_ldexpf(float x, int16_t n)
{
    cw_unpacked_f32_t a, b;
    cw_funpack_b(&b, f32_to_bits(x));
    cw_fcopy_b_to_a(&a, &b);
    if (cw_fldexp_core(&a, n)) {
        return cw_ret_erange_inf(); /* LAB_7fd964: errno=1, +Inf */
    }
    return bits_to_f32(cw_fpack_a(&a));
}

/* 14. FUN_7fd98f @ 0x7FD98F [FF:D98F] -> _FCMP (sets CCR for signed branches) */
int8_t cw_fcmp(float a, float b)
{
    uint32_t ua = f32_to_bits(a);
    uint32_t ub = f32_to_bits(b);

    if (((ua ^ ub) & 0x80000000u) != 0u) {
        return ((ua & 0x80000000u) != 0u) ? -1 : 1;
    }
    if (ua == ub) {
        return 0;
    }
    int8_t dir = ((ua & 0x80000000u) != 0u) ? -1 : 1;
    return (ua < ub) ? (int8_t)(-dir) : dir;
}

/* 15. FUN_7fd9b5 @ 0x7FD9B5 [FF:D9B5] -> _F_UNPACKED_TO_U32 (shift mantissa to u32) */
void cw_funpacked_to_u32(const cw_unpacked_f32_t *a, uint32_t *out)
{
    int16_t  shift = (int16_t)(a->exp - 0x9D); /* 0x9D = exponent of 2^31 */
    uint32_t mag   = a->mant << 8;

    if (shift < -32) {
        *out = 0u;
    } else if (shift < 0) {
        *out = mag >> (uint16_t)(-shift);
    } else if (shift == 0) {
        *out = mag;
    } else {
        *out = (shift < 32) ? (mag << (uint16_t)shift) : 0u;
    }
}

/* 16. FUN_7fd9e7 @ 0x7FD9E7 [FF:D9E7] -> _U32_TO_F_NORM (normalize u32 into unpacked) */
void cw_u32_to_f_norm(cw_unpacked_f32_t *a, uint32_t mag)
{
    if (mag == 0u) {
        a->exp  = 0;
        a->mant = 0u;
        return;
    }

    int16_t exp = 0x9D;
    while ((mag & 0x80000000u) == 0u) {
        mag <<= 1;
        exp--;
    }

    a->mant = mag >> 8; /* Truncates low 8 bits (CodeWarrior round-to-zero) */
    a->exp  = exp;
}

/* 17. FUN_7fda05 @ 0x7FDA05 [FF:DA05] -> _LTOF (int32_t -> float) */
float cw_ltof(int32_t v)
{
    cw_unpacked_f32_t a;
    int32_t mag = v;
    cw_i32_abs_sign(&a.sign, &mag);
    cw_u32_to_f_norm(&a, (uint32_t)mag);
    return bits_to_f32(cw_fpack_a(&a));
}

/* 18. FUN_7fda17 @ 0x7FDA17 [FF:DA17] -> _ULTOF (uint32_t -> float) */
float cw_ultof(uint32_t v)
{
    cw_unpacked_f32_t a;
    cw_u32_set_pos(&a.sign);
    cw_u32_to_f_norm(&a, v);
    return bits_to_f32(cw_fpack_a(&a));
}

/* 19. FUN_7fda29 @ 0x7FDA29 [FF:DA29] -> _FTOL (float -> int32_t) */
int32_t cw_ftol(float x)
{
    cw_unpacked_f32_t a;
    uint32_t uval = 0u;
    cw_funpack_a(&a, f32_to_bits(x));
    cw_funpacked_to_u32(&a, &uval);
    int32_t sval = (int32_t)uval;
    cw_apply_sign_32(&a.sign, &sval);
    return sval;
}

/* 20. thunk_FUN_7fda29 @ 0x7FDA3A [FF:DA3A] -> JMP 0xDA29 (_FTOL) */
int32_t cw_thunk_ftol(float x)
{
    return cw_ftol(x);
}

/* 21. FUN_7fda3d @ 0x7FDA3D [FF:DA3D] -> _FDIV_CORE (24-bit restoring division) */
void cw_fdiv_core(cw_unpacked_f32_t *a, cw_unpacked_f32_t *b)
{
    a->sign ^= b->sign;
    int16_t exp = (int16_t)(a->exp - b->exp + 0x7E);

    if ((b->mant & 0x00800000u) == 0u) {
        int8_t cnt = 0;
        do {
            cnt++;
            if (cnt < 0) {
                /* Divisor was zero: signal overflow sentinel */
                cw_foverflow_a(a);
                return;
            }
            b->mant <<= 1;
        } while ((b->mant & 0x00800000u) == 0u);
        exp = (int16_t)(exp + cnt);
    }

    a->exp = exp;

    uint32_t quot = 0u;
    uint32_t rem  = a->mant;
    uint32_t div  = b->mant;
    for (int i = 0; i < 24; i++) {
        quot <<= 1;
        if (rem >= div) {
            rem  -= div;
            quot |= 1u;
        }
        rem <<= 1;
    }

    a->mant = quot;
    cw_fnorm_a(a);
}

/* 22. FUN_7fdac1 @ 0x7FDAC1 [FF:DAC1] -> _FMUL_CORE (24x24->24 EMUL/MUL) */
void cw_fmul_core(cw_unpacked_f32_t *a, const cw_unpacked_f32_t *b)
{
    a->sign ^= b->sign;
    int16_t exp = (int16_t)(a->exp + b->exp - 0x7D);

    if (exp < 0) {
        cw_fzero_a(a);
        return;
    }

    a->exp  = exp;
    a->mant = (uint32_t)(((uint64_t)a->mant * (uint64_t)b->mant) >> 24);
    cw_fnorm_a(a);
}

/* 23. FUN_7fdb18 @ 0x7FDB18 [FF:DB18] -> _FMUL (float a * b) */
float cw_fmul(float a, float b)
{
    cw_unpacked_f32_t ua, ub;
    cw_funpack_a(&ua, f32_to_bits(a));
    cw_funpack_b(&ub, f32_to_bits(b));
    cw_fmul_core(&ua, &ub);
    return bits_to_f32(cw_fpack_a(&ua));
}

/* 24. FUN_7fdb2c @ 0x7FDB2C [FF:DB2C] -> _FDIV (float a / b, canonicalizes -0.0f) */
float cw_fdiv(float a, float b)
{
    cw_unpacked_f32_t ua, ub;
    cw_funpack_b(&ub, f32_to_bits(b));
    cw_funpack_a(&ua, f32_to_bits(a));
    cw_fdiv_core(&ua, &ub);
    uint32_t res = cw_fpack_a(&ua);
    return (res == 0x80000000u) ? 0.0f : bits_to_f32(res);
}

/* 25. FUN_7fdb4a @ 0x7FDB4A [FF:DB4A] -> _F_UNPACK_A (unpack IEEE-754 slot A) */
void cw_funpack_a(cw_unpacked_f32_t *a, uint32_t bits)
{
    uint8_t raw_exp = (uint8_t)((bits >> 23) & 0xFFu);
    a->sign = ((bits & 0x80000000u) != 0u) ? 0xFFu : 0x00u;
    if (raw_exp != 0u) {
        a->exp  = (int16_t)(raw_exp - 1u);
        a->mant = (bits & 0x007FFFFFu) | 0x00800000u;
    } else {
        a->exp  = 0;
        a->mant = bits & 0x007FFFFFu;
    }
}

/* 26. FUN_7fdb5f @ 0x7FDB5F [FF:DB5F] -> _F_UNPACK_B (unpack IEEE-754 slot B) */
void cw_funpack_b(cw_unpacked_f32_t *b, uint32_t bits)
{
    cw_funpack_a(b, bits);
}

/* 27. FUN_7fdb74 @ 0x7FDB74 [FF:DB74] -> _F_PACK_A (pack unpacked A to IEEE-754) */
uint32_t cw_fpack_a(const cw_unpacked_f32_t *a)
{
    uint8_t exp = (uint8_t)(a->exp & 0xFF);
    if ((a->mant & 0x00800000u) != 0u) {
        exp = (uint8_t)(exp + 1u);
    }
    uint32_t sign_bit = (a->sign != 0u) ? 0x80000000u : 0u;
    return sign_bit | ((uint32_t)exp << 23) | (a->mant & 0x007FFFFFu);
}

/* 28. FUN_7fdb87 @ 0x7FDB87 [FF:DB87] -> _F_PACK_B_TO_IY (pack B and store to *out) */
void cw_fpack_b_to_ptr(float *out, const cw_unpacked_f32_t *b)
{
    *out = bits_to_f32(cw_fpack_a(b));
}

/* 29. FUN_7fdb9e @ 0x7FDB9E [FF:DB9E] -> _F_COPY_B_TO_A */
void cw_fcopy_b_to_a(cw_unpacked_f32_t *a, const cw_unpacked_f32_t *b)
{
    *a = *b;
}

/* 30. FUN_7fdbab @ 0x7FDBAB [FF:DBAB] -> _F_SWAP_A_B */
void cw_fswap_ab(cw_unpacked_f32_t *a, cw_unpacked_f32_t *b)
{
    cw_unpacked_f32_t tmp = *a;
    *a = *b;
    *b = tmp;
}

/* 31. FUN_7fdbcc @ 0x7FDBCC [FF:DBCC] -> _F_ZERO_A (and LAB_7fdbd7 / LAB_7fdbe3) */
void cw_fzero_a(cw_unpacked_f32_t *a)
{
    a->exp  = 0;
    a->sign = 0u;
    a->mant = 0u;
}

/* LAB_7fdbd7 @ 0x7FDBD7 -> _F_ZERO_B */
void cw_fzero_b(cw_unpacked_f32_t *b)
{
    b->exp  = 0;
    b->sign = 0u;
    b->mant = 0u;
}

/* LAB_7fdbe3 @ 0x7FDBE3 -> _F_OVERFLOW_A (CodeWarrior overflow sentinel sign=0xFE) */
void cw_foverflow_a(cw_unpacked_f32_t *a)
{
    cw_fzero_a(a);
    a->sign = 0xFEu;
}

/* 32. FUN_7fdbec @ 0x7FDBEC [FF:DBEC] -> _F_NORM_A (normalize unpacked A) */
void cw_fnorm_a(cw_unpacked_f32_t *a)
{
    int16_t exp = a->exp;

    if (exp < 0) {
        uint16_t sh = (uint16_t)(-exp);
        a->mant = (sh < 32u) ? (a->mant >> sh) : 0u;
        a->exp  = 0;
        return;
    }

    if (exp > 0) {
        if (a->mant == 0u) {
            exp     = 0;
            a->sign = 0u;
        } else {
            while (((a->mant & 0x00800000u) == 0u) && (exp > 0)) {
                a->mant <<= 1;
                exp--;
            }
        }
        a->exp = exp;
    }

    if ((uint16_t)exp >= 0x00FFu) {
        cw_foverflow_a(a);
    }
}

/* ========================================================================== */
/* Section 2: 8/32-Bit Integer Arithmetic Helpers (0x7FDC23 - 0x7FDD8C)       */
/* ========================================================================== */

/* 33. FUN_7fdc23 @ 0x7FDC23 [FF:DC23] -> _BSHRU (variable 8-bit logical shift right) */
uint8_t cw_bshru(uint8_t val, uint8_t shift)
{
    while (shift != 0u) {
        val >>= 1;
        shift--;
    }
    return val;
}

/* 34. FUN_7fdc2b @ 0x7FDC2B [FF:DC2B] -> _LADD (ADDD + ADEX, callee-cleaned) */
int32_t cw_ladd(int32_t a, int32_t b)
{
    return (int32_t)((uint32_t)a + (uint32_t)b);
}

/* 35. FUN_7fdc34 @ 0x7FDC34 [FF:DC34] -> _LCMP (CPD + CPEX, sets CCR, callee-cleaned) */
int8_t cw_lcmp(int32_t a, int32_t b)
{
    return (a < b) ? -1 : ((a > b) ? 1 : 0);
}

/* 36. FUN_7fdc3e @ 0x7FDC3E [FF:DC3E] -> _LNEG (32-bit two's-complement negate) */
int32_t cw_lneg(int32_t a)
{
    return (int32_t)(0u - (uint32_t)a);
}

/* 37. FUN_7fdc47 @ 0x7FDC47 [FF:DC47] -> _LCOM (32-bit bitwise NOT) */
uint32_t cw_lcom(uint32_t a)
{
    return ~a;
}

/* 38. FUN_7fdc4c @ 0x7FDC4C [FF:DC4C] -> _LDEC (SUBD #1 + SBEX #0) */
int32_t cw_ldec(int32_t a)
{
    return (int32_t)((uint32_t)a - 1u);
}

/* 39. FUN_7fdc54 @ 0x7FDC54 [FF:DC54] -> _LMUL (3x EMUL low-32 multiply, callee-cleaned) */
uint32_t cw_lmul(uint32_t a, uint32_t b)
{
    return (uint32_t)(a * b);
}

/* 40. FUN_7fdc7b @ 0x7FDC7B [FF:DC7B] -> _LMULU16 (u32 * u16 -> low u32 via 2x EMUL) */
uint32_t cw_lmulu16(uint32_t a, uint16_t b)
{
    return (uint32_t)(a * (uint32_t)b);
}

/* 41. FUN_7fdc8a @ 0x7FDC8A [FF:DC8A] -> _LDIVMODU_CORE (unsigned 32/32 div+mod via EDIV/EMUL) */
void cw_ldivmodu_core(uint32_t *quot, uint32_t *rem_inout, uint32_t divisor)
{
    uint32_t dividend = *rem_inout;
    if (divisor == 0u) {
        *quot      = 0xFFFFFFFFu;
        *rem_inout = dividend;
        return;
    }
    *quot      = dividend / divisor;
    *rem_inout = dividend % divisor;
}

/* 42. FUN_7fdd2c @ 0x7FDD2C [FF:DD2C] -> _LDIVU (unsigned 32-bit divide, callee-cleaned) */
uint32_t cw_ldivu(uint32_t a, uint32_t b)
{
    uint32_t q = 0u, r = a;
    cw_ldivmodu_core(&q, &r, b);
    return q;
}

/* 43. FUN_7fdd3a @ 0x7FDD3A [FF:DD3A] -> _LNEG_MEM32 (in-place negate *p) */
void cw_lneg_mem32(int32_t *p)
{
    *p = (int32_t)(0u - (uint32_t)(*p));
}

/* 44. FUN_7fdd46 @ 0x7FDD46 [FF:DD46] -> _LDIVS (signed 32-bit divide, callee-cleaned) */
int32_t cw_ldivs(int32_t a, int32_t b)
{
    bool neg = false;
    int32_t num = a, den = b;

    if (den < 0) {
        cw_lneg_mem32(&den);
        neg = !neg;
    }
    if (num < 0) {
        cw_lneg_mem32(&num);
        neg = !neg;
    }

    uint32_t q = 0u, r = (uint32_t)num;
    cw_ldivmodu_core(&q, &r, (uint32_t)den);
    int32_t sq = (int32_t)q;
    if (neg) {
        cw_lneg_mem32(&sq);
    }
    return sq;
}

/* 45. FUN_7fdd7b @ 0x7FDD7B [FF:DD7B] -> _LMODU (unsigned 32-bit modulo, callee-cleaned) */
uint32_t cw_lmodu(uint32_t a, uint32_t b)
{
    uint32_t q = 0u, r = a;
    cw_ldivmodu_core(&q, &r, b);
    return r;
}

/* 46. FUN_7fdd8c @ 0x7FDD8C [FF:DD8C] -> _LMODS (signed 32-bit modulo, callee-cleaned) */
int32_t cw_lmods(int32_t a, int32_t b)
{
    int32_t num = a, den = b;
    bool neg_rem = false;

    if (den < 0) {
        cw_lneg_mem32(&den);
    }
    if (num < 0) {
        cw_lneg_mem32(&num);
        neg_rem = true;
    }

    uint32_t q = 0u, r = (uint32_t)num;
    cw_ldivmodu_core(&q, &r, (uint32_t)den);
    int32_t sr = (int32_t)r;
    if (neg_rem) {
        cw_lneg_mem32(&sr);
    }
    return sr;
}

/* ========================================================================== */
/* Section 3: Switch Jump-Table & Search Dispatchers (0x7FDDBE - 0x7FDE24)    */
/* ========================================================================== */
/*
 * In the binary, callers invoke these helpers with `JSR` immediately followed
 * by an inline constant table; the helper pops the return address as the table
 * pointer and jumps directly to the resolved case address. Here each function
 * returns the resolved 16-bit target address for readability.
 */

/* 47. FUN_7fddbe @ 0x7FDDBE [FF:DDBE] -> _SWITCH_TAB_8_REL (unchecked u8 offset) */
uint16_t cw_switch_tab8_rel(uint16_t idx, const uint8_t *tbl, uint16_t base)
{
    return (uint16_t)(base + tbl[idx]);
}

/* 48. FUN_7fddc3 @ 0x7FDDC3 [FF:DDC3] -> _SWITCH_TAB_16_ABS (90 callers) */
uint16_t cw_switch_tab16_abs(uint16_t idx, const uint16_t *tbl)
{
    uint16_t count        = tbl[0];
    uint16_t default_addr = tbl[1];
    return (idx < count) ? tbl[2u + idx] : default_addr;
}

/* 49. FUN_7fddce @ 0x7FDDCE [FF:DDCE] -> _SWITCH_TAB_8_U8_REL (129 callers) */
uint16_t cw_switch_tab8_u8_rel(uint16_t idx, const uint8_t *tbl, uint16_t base)
{
    uint8_t count   = tbl[0];
    uint8_t def_off = tbl[1];
    uint8_t off     = (idx < (uint16_t)count) ? tbl[2u + idx] : def_off;
    return (uint16_t)(base + 2u + off);
}

/* 50. FUN_7fdde2 @ 0x7FDDE2 [FF:DDE2] -> _SWITCH_SEARCH_16_ABS (sorted {u16 key, u16 addr}) */
uint16_t cw_switch_search16_abs(uint16_t key, const uint16_t *tbl)
{
    uint16_t max_key      = tbl[0];
    uint16_t default_addr = tbl[1];
    if (key > max_key) {
        return default_addr;
    }
    const uint16_t *entry = &tbl[2];
    while (entry[0] < key) {
        entry += 2;
    }
    return (entry[0] == key) ? entry[1] : default_addr;
}

/* 51. FUN_7fddf6 @ 0x7FDDF6 [FF:DDF6] -> _SWITCH_SEARCH_16_REL (sorted {u16 key, u8 rel}) */
uint16_t cw_switch_search16_rel(uint16_t key, const uint8_t *tbl, uint16_t base)
{
    uint16_t max_key = (uint16_t)(((uint16_t)tbl[0] << 8) | tbl[1]);
    uint8_t  def_off = tbl[2];
    if (key > max_key) {
        return (uint16_t)(base + def_off);
    }
    uint16_t pos = 3u;
    for (;;) {
        uint16_t ek = (uint16_t)(((uint16_t)tbl[pos] << 8) | tbl[pos + 1u]);
        if (ek >= key) {
            return (ek == key)
                       ? (uint16_t)(base + pos + tbl[pos + 2u])
                       : (uint16_t)(base + def_off);
        }
        pos = (uint16_t)(pos + 3u);
    }
}

/* 52. FUN_7fde0d @ 0x7FDE0D [FF:DE0D] -> _SWITCH_SEARCH_8_ABS (sorted {u8 key, u16 addr}) */
uint16_t cw_switch_search8_abs(uint16_t key, const uint8_t *tbl)
{
    uint8_t  max_key      = tbl[0];
    uint16_t default_addr = (uint16_t)(((uint16_t)tbl[1] << 8) | tbl[2]);
    if (key > (uint16_t)max_key) {
        return default_addr;
    }
    const uint8_t *entry = &tbl[3];
    while (entry[0] < (uint8_t)key) {
        entry += 3;
    }
    return (entry[0] == (uint8_t)key)
               ? (uint16_t)(((uint16_t)entry[1] << 8) | entry[2])
               : default_addr;
}

/* 53. FUN_7fde24 @ 0x7FDE24 [FF:DE24] -> _SWITCH_SEARCH_8_REL (sorted {u8 key, u8 rel}) */
uint16_t cw_switch_search8_rel(uint16_t key, const uint8_t *tbl, uint16_t base)
{
    uint8_t max_key = tbl[0];
    uint8_t def_off = tbl[1];
    if (key > (uint16_t)max_key) {
        return (uint16_t)(base + def_off);
    }
    uint16_t pos = 2u;
    while (tbl[pos] < (uint8_t)key) {
        pos = (uint16_t)(pos + 2u);
    }
    return (tbl[pos] == (uint8_t)key)
               ? (uint16_t)(base + pos + tbl[pos + 1u])
               : (uint16_t)(base + def_off);
}

/* ========================================================================== */
/* Section 4: Far Call, Pointer Compare, Sign & Address Translation           */
/* ========================================================================== */

/* 54. FUN_7fde3e @ 0x7FDE3E [FF:DE3E] -> _CALL_IND (97 callers; indirect paged call) */
void cw_call_ind(cw_far_fn_t fn)
{
    /* Rotates stack return frame and target [addr_hi, addr_lo, ppage], then RTC */
    cpu_far_call(fn.ppage, fn.addr16);
}

/* 55. FUN_7fde4f @ 0x7FDE4F [FF:DE4F] -> _FAR_PTR_CMP (78 callers; 24-bit ptr cmp) */
int8_t cw_far_ptr_cmp(cw_far_ptr_t p1, cw_far_ptr_t p2)
{
    if (p1.page != p2.page) {
        return (p1.page < p2.page) ? -1 : 1;
    }
    if (p1.addr != p2.addr) {
        return (p1.addr < p2.addr) ? -1 : 1;
    }
    return 0;
}

/* 56. FUN_7fde5e @ 0x7FDE5E [FF:DE5E] -> _APPLY_SIGN_32 (negates *val if *sign != 0) */
void cw_apply_sign_32(uint8_t *sign, int32_t *val)
{
    if (*sign != 0u) {
        /* Tail-jumps to LAB_7fde57: flips *sign and negates *val in place */
        *sign ^= 0xFFu;
        cw_lneg_mem32(val);
    }
}

/* 57. FUN_7fde66 @ 0x7FDE66 [FF:DE66] -> _U32_SET_POS */
void cw_u32_set_pos(uint8_t *sign)
{
    *sign = 0u;
}

/* 58. FUN_7fde69 @ 0x7FDE69 [FF:DE69] -> _I32_ABS_SIGN */
void cw_i32_abs_sign(uint8_t *sign, int32_t *val)
{
    *sign = 0u;
    if (*val < 0) {
        *sign = 0xFFu;
        cw_lneg_mem32(val);
    }
}

/* 59. FUN_7fde73 @ 0x7FDE73 [FF:DE73] -> _GLOBAL_TO_LOGICAL (23-bit GPAGE:off -> page:logical) */
void cw_global_to_logical(uint8_t *page_inout, uint16_t *addr_inout)
{
    uint8_t  gpage = *page_inout;
    uint16_t addr  = *addr_inout;
    uint32_t g     = ((uint32_t)gpage << 16) | (uint32_t)addr;

    if (gpage >= 0x40u) {
        /* P-Flash: 0x400000..0x7FFFFF */
        if (gpage == 0x7Fu && addr >= 0xC000u) {
            *page_inout = 0u; /* Fixed PPAGE 0xFF window */
        } else {
            *page_inout = (uint8_t)(g >> 14);
            *addr_inout = (uint16_t)(0x8000u | (addr & 0x3FFFu));
        }
    } else if (gpage >= 0x10u) {
        /* D-Flash / EEPROM: 0x100000..0x13FFFF */
        if (gpage >= 0x13u && addr >= 0xFC00u) {
            *page_inout = 0u; /* Fixed EPAGE 0xFF window (0x0C00..0x0FFF) */
            *addr_inout = (uint16_t)(addr + 0x1000u);
        } else {
            *page_inout = (uint8_t)(g >> 10);
            *addr_inout = (uint16_t)(0x0800u | (addr & 0x03FFu));
        }
    } else {
        /* I/O Registers & Internal RAM: 0x000000..0x0FFFFF */
        if (gpage == 0u && addr < 0x1000u) {
            *page_inout = 0u;
        } else if (gpage == 0x0Fu && addr >= 0xA000u) {
            *page_inout = 0u; /* Fixed RAM (0x2000..0x7FFF under RAMHM=1) */
            *addr_inout = (uint16_t)(addr - 0x8000u);
        } else {
            *page_inout = (uint8_t)(g >> 12);
            *addr_inout = (uint16_t)(0x1000u | (addr & 0x0FFFu));
        }
    }
}

/* 60. thunk_FUN_7fde73 @ 0x7FDEDF [FF:DEDF] -> JMP 0xDE73 (_GLOBAL_TO_LOGICAL) */
void cw_thunk_global_to_logical(uint8_t *page_inout, uint16_t *addr_inout)
{
    cw_global_to_logical(page_inout, addr_inout);
}

/* 61. FUN_7fdee2 @ 0x7FDEE2 [FF:DEE2] -> _LOGICAL_TO_GLOBAL (40 callers) */
cw_far_ptr_t cw_logical_to_global(uint16_t logical_addr)
{
    cw_far_ptr_t out;

    if (logical_addr >= 0xC000u) {
        /* Fixed Upper Flash (PPAGE 0xFF) */
        out.page = 0x7Fu;
        out.addr = logical_addr;
    } else if (logical_addr >= 0x8000u) {
        /* Paged Flash window (PPAGE @ 0x0015) */
        uint8_t pp = REG_PPAGE;
        out.page = (uint8_t)(0x40u | (pp >> 2));
        out.addr = (uint16_t)(((uint16_t)(pp & 0x03u) << 14) | (logical_addr & 0x3FFFu));
    } else if (logical_addr >= 0x2000u) {
        /* Fixed Internal RAM (0x2000..0x7FFF -> 0x0FA000..0x0FFFFF under RAMHM=1) */
        out.page = 0x0Fu;
        out.addr = (uint16_t)(logical_addr - 0x8000u);
    } else if (logical_addr >= 0x1000u) {
        /* Paged RAM window (RPAGE @ 0x0016) */
        uint8_t rp = REG_RPAGE;
        out.page = (uint8_t)(rp >> 4);
        out.addr = (uint16_t)(((uint16_t)(rp & 0x0Fu) << 12) | (logical_addr & 0x0FFFu));
    } else if (logical_addr >= 0x0C00u) {
        /* Fixed D-Flash/EEPROM (EPAGE 0xFF) */
        out.page = 0x13u;
        out.addr = (uint16_t)(logical_addr - 0x1000u);
    } else if (logical_addr >= 0x0800u) {
        /* Paged D-Flash/EEPROM window (EPAGE @ 0x0017) */
        uint8_t ep = REG_EPAGE;
        out.page = (uint8_t)(0x10u | (ep >> 6));
        out.addr = (uint16_t)(((uint16_t)(ep & 0x3Fu) << 10) | (logical_addr & 0x03FFu));
    } else {
        /* Memory-mapped I/O registers (0x0000..0x07FF) */
        out.page = 0x00u;
        out.addr = logical_addr;
    }

    return out;
}
