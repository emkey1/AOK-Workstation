// amd64_live_regs -- every general register is live and just written when each
// of these instructions runs, and is read right after it. The ones the
// instruction does not write must come through unchanged.
//
// AOK's amd64 JIT keeps rax..rdi in host registers, and before a gadget that
// works on the guest's registers in memory it writes them back, and drops
// them only if the gadget changes one (jit/gen.c gen_amd64_sync_for_dst and
// gen_amd64_sync_for_regs). A wrong choice there shows as a stale or a
// clobbered register here. Passes on an AMD Ryzen and an Intel
// Core. rsp is left out. Bit n of the mask is a register
// the instruction may write, numbered as x86 encodes them (rax rcx rdx rbx
// rsp rbp rsi rdi r8..r15); rbx and r12 hold an address, rcx a small number.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

uint64_t lr_in[16], lr_out[16], lr_save[8];

#define EACH(X) X(rax, 0) X(rcx, 1) X(rdx, 2) X(rbx, 3) X(rbp, 5) X(rsi, 6) X(rdi, 7) \
    X(r8, 8) X(r9, 9) X(r10, 10) X(r11, 11) X(r12, 12) X(r13, 13) X(r14, 14) X(r15, 15)
#define LOAD(r, n) "movq lr_in+8*" #n "(%rip), %" #r "\n\t"
#define BUMP(r, n) "leaq 1(%" #r "), %" #r "\n\t"
#define STORE(r, n) "movq %" #r ", lr_out+8*" #n "(%rip)\n\t"

struct op { const char *name; unsigned writes; void (*fn)(void); };

#define R_(n) (1u << (n))
#define OPS(X) \
    X(0, 0, "movups %xmm1, (%rbx)") X(1, 0, "movups (%r12), %xmm1") X(2, 0, "movdqa %xmm1, 16(%rbx)") \
    X(3, 0, "movdqu 3(%rbx,%rcx), %xmm2") X(4, 0, "movsd %xmm1, (%r12)") X(5, 0, "movsd (%rbx), %xmm1") \
    X(6, 0, "movss 4(%r12,%rcx,2), %xmm3") X(7, 0, "movq %xmm1, 8(%rbx)") X(8, 0, "addsd (%rbx), %xmm1") \
    X(9, 0, "mulps (%r12), %xmm1") X(10, 0, "ucomiss (%rbx), %xmm1") X(11, 0, "cvtsi2sdq (%rbx), %xmm1") \
    X(12, 0, "cvtsi2sdq %rsi, %xmm1") X(13, R_(6), "cvttsd2si (%rbx), %rsi") X(14, R_(13), "cvttsd2si (%rbx), %r13") \
    X(15, R_(7), "cvttss2si %xmm4, %edi") X(16, R_(9), "cvttss2si %xmm4, %r9d") X(17, 0, "paddd (%rbx), %xmm1") \
    X(18, 0, "pshufb (%rbx), %xmm1") X(19, 0, "pmovzxbw (%r12), %xmm1") X(20, 0, "pinsrd $1, (%rbx), %xmm1") \
    X(21, 0, "pextrd $1, %xmm1, (%rbx)") X(22, R_(2), "crc32b (%rbx), %edx") X(23, R_(11), "crc32q (%rbx), %r11") \
    X(24, R_(5), "movq %xmm1, %rbp") X(25, R_(14), "movq %xmm1, %r14") X(26, 0, "movq %rdi, %xmm1") \
    X(27, R_(0), "pmovmskb %xmm1, %eax") X(28, R_(10), "pmovmskb %xmm1, %r10d") X(29, 0, "movq %mm1, (%rbx)") \
    X(30, 0, "paddw (%r12), %mm1") X(31, R_(6), "bsfq %rdi, %rsi") X(32, R_(9), "bsrl %edi, %r9d") \
    X(33, R_(9), "bsfq %r10, %r9") X(34, R_(2), "bsfl (%rbx), %edx") X(35, R_(13), "bsrq (%rbx), %r13") \
    X(36, 0, "btl %esi, %edi") X(37, 0, "btq $5, (%rbx)") X(38, 0, "btsl $3, (%r12)") \
    X(39, 0, "btrw $3, (%rbx)") X(40, R_(9), "movl %r8d, %r9d") X(41, R_(15), "movq %r8, %r15") \
    X(42, R_(9), "movw %r8w, %r9w") X(43, R_(6), "movw %r8w, %si") X(44, R_(9), "movw %di, %r9w") \
    X(45, R_(6), "shrb $3, %sil") X(46, R_(9), "shrb $3, %r9b") X(47, R_(0), "shlb $1, %ah") \
    X(48, R_(9), "shlb %cl, %r9b") X(49, R_(2), "sarb %cl, %dl") X(50, R_(9), "shrw $3, %r9w") \
    X(51, R_(7), "shlw $1, %di") X(52, R_(9), "sarw %cl, %r9w") X(53, R_(9), "shll %cl, %r9d") \
    X(54, R_(9), "shrq %cl, %r9") X(55, R_(9), "rolq %cl, %r9") X(56, R_(6), "rorl %cl, %esi") \
    X(57, R_(9), "roll $1, %r9d") X(58, R_(9), "rolq $13, %r9") X(59, R_(9), "sarq $13, %r9") \
    X(60, 0, "addl %esi, (%rbx)") X(61, 0, "subl %r9d, (%r12,%rcx,4)") X(62, 0, "addq %rdi, 8(%rbx)") \
    X(63, 0, "subq %r9, (%r12)") X(64, 0, "cmpw $7, (%rbx)") X(65, 0, "addw $7, (%r12)") \
    X(66, 0, "orw $7, (%rbx)") X(67, 0, "cmpw %si, (%rbx)") X(68, 0, "cmpw (%rbx), %si") \
    X(69, 0, "cmpl %r9d, (%r12)") X(70, 0, "addb %sil, (%rbx)") X(71, 0, "cmpb %ah, (%rbx)") \
    X(72, R_(6), "addb (%rbx), %sil") X(73, R_(9), "addb (%r12), %r9b") X(74, 0, "cmpb (%rbx), %dl") \
    X(75, 0, "testb $7, (%rbx)") X(76, 0, "testw $7, (%rbx)") X(77, 0, "testl $7, (%r12,%rcx)") \
    X(78, 0, "incw (%rbx)") X(79, 0, "decl (%r12)") X(80, 0, "addw %di, (%rbx)") X(81, R_(6), "addw (%rbx), %si") \
    X(82, R_(9), "orw (%rbx), %r9w") X(83, 0, "adcw $1, (%rbx)") X(84, 0, "lock addl %edx, (%rbx)") \
    X(85, 0, "shll %cl, (%rbx)") X(86, 0, "sarw $1, (%r12)") X(87, R_(6), "movsbw (%rbx), %si") \
    X(88, R_(9), "movzbw (%rbx), %r9w") X(89, R_(6), "addw $5, %si") X(90, R_(9), "xorw $5, %r9w") \
    X(91, 0, "movw $9, (%rbx,%rcx,2)") X(92, 0, "addl %esi, 8(%ebx)") X(93, 0, "movl %esi, 8(%ebx)") \
    X(94, R_(6), "movl 8(%ebx), %esi") X(95, R_(9), "movslq 8(%ebx), %r9") X(96, 0, "cmpl $5, 8(%ebx)") \
    X(97, 0, "movb $5, 8(%ebx)") X(98, 0, "cmpb $5, 8(%ebx)") X(99, R_(9), "movzbl 8(%ebx), %r9d")

#define FN(i, w, ins) \
    __asm__(".text\nlr_fn_" #i ":\n\t" \
            "movq %rbx, lr_save(%rip)\n\tmovq %rbp, lr_save+8(%rip)\n\tmovq %r12, lr_save+16(%rip)\n\t" \
            "movq %r13, lr_save+24(%rip)\n\tmovq %r14, lr_save+32(%rip)\n\tmovq %r15, lr_save+40(%rip)\n\t" \
            EACH(LOAD) EACH(BUMP) ins "\n\t" EACH(BUMP) EACH(STORE) \
            "movq lr_save(%rip), %rbx\n\tmovq lr_save+8(%rip), %rbp\n\tmovq lr_save+16(%rip), %r12\n\t" \
            "movq lr_save+24(%rip), %r13\n\tmovq lr_save+32(%rip), %r14\n\tmovq lr_save+40(%rip), %r15\n\t" \
            "emms\n\tret\n"); \
    void lr_fn_##i(void);
OPS(FN)

#define ROW(i, w, ins) {ins, w, lr_fn_##i},
static const struct op ops[] = {OPS(ROW)};

int main(void) {
    unsigned long checks = 0, bad = 0;
    // below 4 GB, for the instructions with a 32-bit address
    unsigned char *buf = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (buf == MAP_FAILED || (uintptr_t) buf + 4096 > 0xffffffffu) {
        printf("amd64_live_regs: FAIL (no memory below 4 GB)\n");
        return 1;
    }
    for (unsigned i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
        for (int k = 0; k < 3; k++) {
            for (int r = 0; r < 16; r++)
                lr_in[r] = 0x1122334455667788ull * (r + 1) + 0x0101010101010101ull * k;
            lr_in[1] = k;                               // rcx: 1 to 3 at the instruction
            lr_in[3] = (uint64_t) (uintptr_t) buf + 63;     // rbx, r12: aligned there
            lr_in[12] = (uint64_t) (uintptr_t) buf + 127;
            memset(buf, 0x11 * (k + 1), 256);
            ops[i].fn();
            for (int r = 0; r < 16; r++) {
                if (r == 4 || (ops[i].writes >> r & 1))
                    continue;
                checks++;
                if (lr_out[r] != lr_in[r] + 2 && bad++ < 40)
                    printf("FAIL %s: register %d is %#llx, want %#llx\n", ops[i].name, r,
                            (unsigned long long) lr_out[r], (unsigned long long) lr_in[r] + 2);
            }
        }
    }
    printf("amd64_live_regs: %s (%u instructions, %lu checks, %lu mismatches)\n", bad ? "FAIL" : "PASS",
            (unsigned) (sizeof(ops) / sizeof(ops[0])), checks, bad);
    return bad != 0;
}
