/* SH-2E interpreter in C: a twin of scripts/sh2e_emu.py for long runs. Same results by test (emu_fast_emu.py), not by assumption.
   Float: single precision, rounded toward zero, denormals flushed, as the Python one. Built by fast_emu.py. */
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <xmmintrin.h>
typedef uint32_t u32; typedef int32_t s32; typedef uint8_t u8; typedef uint16_t u16; typedef int16_t s16; typedef int8_t s8; typedef uint64_t u64; typedef int64_t s64;
#define ROM_END 0x100000u
#define RAM_LO 0xFFFF0000u
#define RAM_SZ 0xC000u
#define MAGIC 0x7FFFFFF0u
typedef struct {
  u32 R[16], FR[16], pc, pr, gbr, vbr, mach, macl, fpul, fpscr, T, S, Q, M, steps, err, erra, nlog;
  u32 log[256];                     /* r4 at every call of the watched address */
  u8 rom[ROM_END], ram[RAM_SZ];
  u32 hw[0x4000];                   /* chip registers 0xFFFFC000..: last value written */
  u8 stub[ROM_END / 2];             /* 1: return at once; 2: also r0 = value; 4: watched */
  u32 stubv[ROM_END / 2];
  u8 flen[RAM_SZ]; u32 fval[RAM_SZ];/* cells held at a value */
  u64 lo, hi;                       /* clocks since the caller cleared them, SH-2E pipeline: lo without waits, hi with every possible wait */
  u8 seen[RAM_SZ];                  /* 1: read, 2: written by a program instruction */
  u32 sp;                           /* stack pointer at the start of every function */
} cpu;
enum { OK, MISALIGNED = 1, UNMAPPED, ROMWRITE, UNDECODABLE, LIMIT, SLOT, SRWRITE, FETCH };
int cpu_size(void) { return sizeof(cpu); }
static inline u32 sx8(u32 v) { return (u32)(s32)(s8)v; }
static inline u32 sx16(u32 v) { return (u32)(s32)(s16)v; }
#define FAIL(e, a) do { c->err = (e); c->erra = (a); return 0; } while (0)
static u32 rd(cpu *c, u32 a, int n) {
  if (a >= 0xFFFFC000u) { c->lo += 8; c->hi += 16; return c->hw[a - 0xFFFFC000u]; }
  if (a & (n - 1)) FAIL(MISALIGNED, a);
  const u8 *p;
  if (a + n <= ROM_END) p = c->rom + a;
  else if (a >= RAM_LO && a - RAM_LO + n <= RAM_SZ) { p = c->ram + (a - RAM_LO); for (int i = 0; i < n; i++) c->seen[a - RAM_LO + i] |= 1; }
  else FAIL(UNMAPPED, a);
  return n == 1 ? p[0] : n == 2 ? (u32)(p[0] << 8 | p[1]) : (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3];
}
static int wr(cpu *c, u32 a, int n, u32 v) {
  if (a >= 0xFFFFC000u) { c->lo += 8; c->hi += 16; c->hw[a - 0xFFFFC000u] = v; return 0; }
  if (a & (n - 1)) FAIL(MISALIGNED, a);
  if (a < ROM_END) FAIL(ROMWRITE, a);
  if (!(a >= RAM_LO && a - RAM_LO + n <= RAM_SZ)) FAIL(UNMAPPED, a);
  u32 o = a - RAM_LO; if (c->flen[o] == n) v = c->fval[o];
  u8 *p = c->ram + o; for (int i = 0; i < n; i++) c->seen[o + i] |= 2;
  if (n == 1) p[0] = v; else if (n == 2) { p[0] = v >> 8; p[1] = v; } else { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
  return 0;
}
static inline float F(u32 b) { float f; if (!(b & 0x7F800000)) b &= 0x80000000; memcpy(&f, &b, 4); return f; }
static inline u32 B(float f) { u32 b; if (f != f) return 0x7FBFFFFF; memcpy(&b, &f, 4); if (!(b & 0x7F800000)) b &= 0x80000000; return b; }
static void div1(cpu *c, int n, int m) {
  u32 *R = c->R, oq = c->Q, t2 = R[m], t0, t1; c->Q = R[n] >> 31; R[n] = R[n] << 1 | c->T; t0 = R[n];
  if (oq == c->M) { R[n] -= t2; t1 = R[n] > t0; } else { R[n] += t2; t1 = R[n] < t0; }
  c->Q = c->M ? (c->Q ? t1 : !t1) : (c->Q ? !t1 : t1);
  c->T = c->Q == c->M;
}
/* one instruction; returns 0 plain, 1 jump now, 2 jump after the slot; target in *t */
static int ex(cpu *c, u32 w, u32 pc, u32 *t) {
  u32 *R = c->R, *FR = c->FR; int n = w >> 8 & 15, m = w >> 4 & 15, d4 = w & 15; u32 d8 = w & 255, x, v;
#define BAD do { c->err = UNDECODABLE; c->erra = pc; return 0; } while (0)
  switch (w >> 12) {
  case 0:
    switch (w) { case 0x0009: return 0; case 0x000B: *t = c->pr; return 2; case 0x0008: c->T = 0; return 0; case 0x0018: c->T = 1; return 0;
      case 0x0028: c->mach = c->macl = 0; return 0; case 0x0048: c->S = 0; return 0; case 0x0058: c->S = 1; return 0; case 0x0019: c->M = c->Q = c->T = 0; return 0; case 0x001B: case 0x002B: BAD; }
    switch (d4) {
    case 4: wr(c, R[0] + R[n], 1, R[m]); return 0; case 5: wr(c, R[0] + R[n], 2, R[m]); return 0; case 6: wr(c, R[0] + R[n], 4, R[m]); return 0;
    case 7: c->macl = R[n] * R[m]; return 0;
    case 12: R[n] = sx8(rd(c, R[0] + R[m], 1)); return 0; case 13: R[n] = sx16(rd(c, R[0] + R[m], 2)); return 0; case 14: R[n] = rd(c, R[0] + R[m], 4); return 0;
    case 3: if (m == 0) { *t = pc + 4 + R[n]; c->pr = pc + 4; return 2; } if (m == 2) { *t = pc + 4 + R[n]; return 2; } BAD;
    case 10: switch (m) { case 0: R[n] = c->mach; return 0; case 1: R[n] = c->macl; return 0; case 2: R[n] = c->pr; return 0; case 5: R[n] = c->fpul; return 0; case 6: R[n] = c->fpscr; return 0; } BAD;
    case 2: switch (m) { case 0: R[n] = c->T | c->S << 1 | c->Q << 8 | c->M << 9 | 0xF0; return 0; case 1: R[n] = c->gbr; return 0; case 2: R[n] = c->vbr; return 0; } BAD;
    case 9: if (m == 2) { R[n] = c->T; return 0; } BAD; }
    BAD;
  case 1: wr(c, R[n] + d4 * 4, 4, R[m]); return 0;
  case 2:
    switch (d4) {
    case 0: wr(c, R[n], 1, R[m]); return 0; case 1: wr(c, R[n], 2, R[m]); return 0; case 2: wr(c, R[n], 4, R[m]); return 0;
    case 4: case 5: case 6: v = R[m]; R[n] -= 1 << (d4 - 4); wr(c, R[n], 1 << (d4 - 4), v); return 0;
    case 7: c->Q = R[n] >> 31; c->M = R[m] >> 31; c->T = c->Q ^ c->M; return 0;
    case 8: c->T = !(R[n] & R[m]); return 0; case 9: R[n] &= R[m]; return 0; case 10: R[n] ^= R[m]; return 0; case 11: R[n] |= R[m]; return 0;
    case 12: x = R[n] ^ R[m]; c->T = !(x & 255) || !(x >> 8 & 255) || !(x >> 16 & 255) || !(x >> 24); return 0;
    case 13: R[n] = R[m] << 16 | R[n] >> 16; return 0;
    case 14: c->macl = (R[n] & 0xFFFF) * (R[m] & 0xFFFF); return 0; case 15: c->macl = (u32)((s32)(s16)R[n] * (s32)(s16)R[m]); return 0; }
    BAD;
  case 3: {
    u32 a = R[n], b = R[m]; s64 r; u64 p;
    switch (d4) {
    case 0: c->T = a == b; return 0; case 2: c->T = a >= b; return 0; case 3: c->T = (s32)a >= (s32)b; return 0; case 4: div1(c, n, m); return 0;
    case 5: p = (u64)a * b; c->mach = p >> 32; c->macl = p; return 0; case 6: c->T = a > b; return 0; case 7: c->T = (s32)a > (s32)b; return 0;
    case 8: R[n] = a - b; return 0;
    case 10: r = (s64)a - b - c->T; c->T = r < 0; R[n] = r; return 0;
    case 11: r = (s64)(s32)a - (s32)b; c->T = r != (s32)r; R[n] = r; return 0;
    case 12: R[n] = a + b; return 0; case 13: r = (s64)(s32)a * (s32)b; c->mach = (u64)r >> 32; c->macl = r; return 0;
    case 14: p = (u64)a + b + c->T; c->T = p >> 32; R[n] = p; return 0;
    case 15: r = (s64)(s32)a + (s32)b; c->T = r != (s32)r; R[n] = r; return 0; }
    BAD; }
  case 4:
    x = R[n];
    switch (d8) {
    case 0x00: case 0x20: c->T = x >> 31; R[n] = x << 1; return 0; case 0x01: c->T = x & 1; R[n] = x >> 1; return 0;
    case 0x04: c->T = x >> 31; R[n] = x << 1 | c->T; return 0; case 0x05: c->T = x & 1; R[n] = x >> 1 | c->T << 31; return 0;
    case 0x08: R[n] = x << 2; return 0; case 0x09: R[n] = x >> 2; return 0; case 0x10: R[n] = x - 1; c->T = !R[n]; return 0;
    case 0x11: c->T = (s32)x >= 0; return 0; case 0x15: c->T = (s32)x > 0; return 0; case 0x18: R[n] = x << 8; return 0; case 0x19: R[n] = x >> 8; return 0;
    case 0x21: c->T = x & 1; R[n] = (u32)((s32)x >> 1); return 0;
    case 0x24: v = x >> 31; R[n] = x << 1 | c->T; c->T = v; return 0; case 0x25: v = x & 1; R[n] = x >> 1 | c->T << 31; c->T = v; return 0;
    case 0x28: R[n] = x << 16; return 0; case 0x29: R[n] = x >> 16; return 0;
#define PUSH(k, s) case k: v = s; R[n] = x - 4; wr(c, x - 4, 4, v); return 0;
    PUSH(0x02, c->mach) PUSH(0x12, c->macl) PUSH(0x22, c->pr) PUSH(0x52, c->fpul) PUSH(0x62, c->fpscr) PUSH(0x13, c->gbr) PUSH(0x23, c->vbr) PUSH(0x03, c->T | c->S << 1 | c->Q << 8 | c->M << 9 | 0xF0)
#define POP(k, d) case k: v = rd(c, x, 4); R[n] = x + 4; d = v; return 0;
    POP(0x06, c->mach) POP(0x16, c->macl) POP(0x26, c->pr) POP(0x56, c->fpul) POP(0x66, c->fpscr) POP(0x17, c->gbr)
    case 0x0A: c->mach = x; return 0; case 0x1A: c->macl = x; return 0; case 0x2A: c->pr = x; return 0; case 0x5A: c->fpul = x; return 0; case 0x6A: c->fpscr = x; return 0; case 0x1E: c->gbr = x; return 0;
    case 0x07: case 0x0E: c->err = SRWRITE; c->erra = pc; return 0;
    case 0x0B: *t = x; c->pr = pc + 4; return 2; case 0x2B: *t = x; return 2;
    case 0x1B: v = rd(c, x, 1); c->T = !v; wr(c, x, 1, v | 0x80); return 0; }
    BAD;
  case 5: R[n] = rd(c, R[m] + d4 * 4, 4); return 0;
  case 6:
    x = R[m];
    switch (d4) {
    case 0: R[n] = sx8(rd(c, x, 1)); return 0; case 1: R[n] = sx16(rd(c, x, 2)); return 0; case 2: R[n] = rd(c, x, 4); return 0; case 3: R[n] = x; return 0;
    case 4: v = sx8(rd(c, x, 1)); R[m] = x + 1; R[n] = v; return 0; case 5: v = sx16(rd(c, x, 2)); R[m] = x + 2; R[n] = v; return 0; case 6: v = rd(c, x, 4); R[m] = x + 4; R[n] = v; return 0;
    case 7: R[n] = ~x; return 0; case 8: R[n] = (x & 0xFFFF0000) | (x & 255) << 8 | (x >> 8 & 255); return 0; case 9: R[n] = x << 16 | x >> 16; return 0;
    case 10: { s64 r = -(s64)x - c->T; c->T = r < 0; R[n] = r; return 0; } case 11: R[n] = -x; return 0;
    case 12: R[n] = x & 255; return 0; case 13: R[n] = x & 0xFFFF; return 0; case 14: R[n] = sx8(x); return 0; case 15: R[n] = sx16(x); return 0; }
  case 7: R[n] += sx8(d8); return 0;
  case 8:
    switch (n) {
    case 0: wr(c, R[m] + d4, 1, R[0]); return 0; case 1: wr(c, R[m] + d4 * 2, 2, R[0]); return 0;
    case 4: R[0] = sx8(rd(c, R[m] + d4, 1)); return 0; case 5: R[0] = sx16(rd(c, R[m] + d4 * 2, 2)); return 0;
    case 8: c->T = R[0] == sx8(d8); return 0; }
    x = pc + 4 + sx8(d8) * 2;
    switch (n) { case 9: *t = x; return c->T ? 1 : 0; case 11: *t = x; return c->T ? 0 : 1; case 13: *t = c->T ? x : pc + 4; return 2; case 15: *t = c->T ? pc + 4 : x; return 2; }
    BAD;
  case 9: R[n] = sx16(rd(c, pc + 4 + d8 * 2, 2)); return 0;
  case 10: *t = pc + 4 + ((s32)(w << 20) >> 20) * 2; return 2;
  case 11: *t = pc + 4 + ((s32)(w << 20) >> 20) * 2; c->pr = pc + 4; return 2;
  case 12:
    switch (n) {
    case 0: wr(c, c->gbr + d8, 1, R[0]); return 0; case 1: wr(c, c->gbr + d8 * 2, 2, R[0]); return 0; case 2: wr(c, c->gbr + d8 * 4, 4, R[0]); return 0; case 3: BAD;
    case 4: R[0] = sx8(rd(c, c->gbr + d8, 1)); return 0; case 5: R[0] = sx16(rd(c, c->gbr + d8 * 2, 2)); return 0; case 6: R[0] = rd(c, c->gbr + d8 * 4, 4); return 0;
    case 7: R[0] = ((pc + 4) & ~3u) + d8 * 4; return 0; case 8: c->T = !(R[0] & d8); return 0; case 9: R[0] &= d8; return 0; case 10: R[0] ^= d8; return 0; case 11: R[0] |= d8; return 0; }
    x = c->gbr + R[0]; v = rd(c, x, 1);
    if (n == 12) c->T = !(v & d8); else wr(c, x, 1, n == 13 ? v & d8 : n == 14 ? v ^ d8 : v | d8);
    return 0;
  case 13: R[n] = rd(c, ((pc + 4) & ~3u) + d8 * 4, 4); return 0;
  case 14: R[n] = sx8(d8); return 0;
  case 15: {
    volatile float fn = F(FR[n]), fm = F(FR[m]);
    switch (d4) {
    case 0: FR[n] = B(fn + fm); return 0; case 1: FR[n] = B(fn - fm); return 0; case 2: FR[n] = B(fn * fm); return 0;
    case 3: if (fm == 0.0f) FR[n] = (fn == 0.0f || fn != fn) ? 0x7FBFFFFF : (0x7F800000u | ((FR[n] ^ FR[m]) & 0x80000000)); else FR[n] = B(fn / fm); return 0;
    case 4: c->T = fn == fm; return 0; case 5: c->T = fn > fm; return 0;
    case 6: FR[n] = rd(c, R[0] + R[m], 4); return 0; case 7: wr(c, R[0] + R[n], 4, FR[m]); return 0; case 8: FR[n] = rd(c, R[m], 4); return 0;
    case 9: FR[n] = rd(c, R[m], 4); R[m] += 4; return 0; case 10: wr(c, R[n], 4, FR[m]); return 0; case 11: R[n] -= 4; wr(c, R[n], 4, FR[m]); return 0;
    case 12: FR[n] = FR[m]; return 0;
    case 14: { volatile float f0 = F(FR[0]); FR[n] = B(__builtin_fmaf(f0, fm, fn)); return 0; }
    case 13:
      switch (m) { case 0: FR[n] = c->fpul; return 0; case 1: c->fpul = FR[n]; return 0; case 2: { volatile s32 i = (s32)c->fpul; FR[n] = i ? B((float)i) : 0; return 0; }
      case 3: c->fpul = fn != fn ? 0x80000000u : fn >= 2147483648.0f ? 0x7FFFFFFFu : fn < -2147483648.0f ? 0x80000000u : (u32)(s32)fn; return 0;
      case 4: FR[n] ^= 0x80000000; return 0; case 5: FR[n] &= 0x7FFFFFFF; return 0; case 8: FR[n] = 0; return 0; case 9: FR[n] = 0x3F800000; return 0; } }
    BAD; } }
  BAD;
}
static inline u32 fetch(cpu *c, u32 pc) { if (pc >= ROM_END || pc & 1) { c->err = FETCH; c->erra = pc; return 9; } return c->rom[pc] << 8 | c->rom[pc + 1]; }
/* clocks of one instruction; k = 1 jump taken without slot (3 clocks), 2 jump with slot (2 clocks, the slot counts by itself) */
static inline void clocks(cpu *c, u32 w, int k) {
  u32 h = w >> 12, l = w & 15, lo = 1, hi = 1;
  if (k == 1) lo = hi = 3; else if (k == 2) lo = hi = 2;
  else if (h == 15) { if (l == 3) lo = hi = 13; else hi = 2; }                        /* fdiv 13; other float: result one clock late */
  else if (h == 0 && l == 7) { lo = 2; hi = 4; }                                      /* mul.l */
  else if (l == 15 && (h == 0 || h == 4)) { lo = 3; hi = 4; }                         /* mac */
  else if (h == 5 || h == 9 || h == 13 || (h == 6 && l < 7 && l != 3) || (h == 0 && l > 11) || (h == 8 && (w >> 8 & 15) >= 4 && (w >> 8 & 15) < 8)) hi = 2;   /* load: used at once */
  else if (h == 2 && l > 13) hi = 3;                                                  /* muls, mulu */
  else if (h == 12 && (w >> 8 & 15) > 11) lo = hi = 3;                                /* logic on @(r0,gbr) */
  c->lo += lo; c->hi += hi;
}
/* run from entry until it returns; 0 = returned */
int run(cpu *c, u32 entry, u32 limit) {
  unsigned old = _mm_getcsr(); _mm_setcsr(0x1F80 | 0x6000 | 0x8040);     /* toward zero, flush denormals, no traps */
  c->R[15] = c->sp; c->pr = MAGIC; c->pc = entry; c->steps = 0; c->err = 0;
  while (c->pc != MAGIC) {
    if (c->pc < ROM_END && c->stub[c->pc >> 1]) {
      u8 s = c->stub[c->pc >> 1];
      if (s & 4 && c->nlog < 256) c->log[c->nlog++] = c->R[4];
      if (s & 3) { if (s & 2) c->R[0] = c->stubv[c->pc >> 1]; c->pc = c->pr; continue; }
    }
    if (c->steps >= limit) { c->err = LIMIT; c->erra = c->pc; break; }
    u32 pc = c->pc, t = 0, t2 = 0, w = fetch(c, pc); if (c->err) break;
    int k = ex(c, w, pc, &t); c->steps++; if (c->err) break;
    clocks(c, w, k);
    if (!k) { c->pc = pc + 2; continue; }
    if (k == 1) { c->pc = t; continue; }
    w = fetch(c, pc + 2); if (c->err) break;
    if (ex(c, w, pc + 2, &t2)) { c->err = SLOT; c->erra = pc + 2; }
    c->steps++; if (c->err) break;
    clocks(c, w, 0); c->pc = t;
  }
  _mm_setcsr(old); return c->err;
}
/* several functions one after the other; bad[i] = error of function i; returns all steps */
u64 run_list(cpu *c, const u32 *f, int n, u32 limit, u32 *bad) { u64 s = 0; for (int i = 0; i < n; i++) { u32 e = run(c, f[i], limit); if (e && !bad[i]) bad[i] = e; s += c->steps; } return s; }
/* the same with r4 set before every function: the crank lists hand on their step (0..23) or quarter (0..3) */
u64 run_list_r4(cpu *c, const u32 *f, int n, u32 limit, u32 *bad, u32 r4) { u64 s = 0; for (int i = 0; i < n; i++) { c->R[4] = r4; u32 e = run(c, f[i], limit); if (e && !bad[i]) bad[i] = e; s += c->steps; } return s; }
