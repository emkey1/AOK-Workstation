// bpf(2): the programs that say which devices a cgroup may use (kernel/bpf.h).
//
// cgroup v2 has no file for this, where v1 had devices.allow. runc, crun and
// systemd write a short program that is given a device's kind, numbers and what
// is wanted of it, and answers 1 or 0, and attach it to the cgroup's directory.
// Without that no container starts: a runtime that cannot limit the devices of
// a container run by root does not run it.
//
// The language is all here but for what such a program has no use for: memory
// other than its argument, calls, maps, and loops. A program is looked over
// before it is taken, and says so with Linux's errors: it reads no register
// that was not set, nothing but its argument, and always comes to an end, since
// it can only jump forward.
//
// Programs for a cgroup's network traffic load too, and that is all they do: the
// library in runc 1.1 (Debian 13's) asks whether programs can be attached to a
// cgroup by loading one of those. One that reads its packet is not taken, and
// none is ever attached. systemd asks the same of outgoing traffic first and is
// told no there, so that it goes on saying IPAddressDeny= does nothing here.

#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "debug.h"
#include "fs/fd.h"
#include "fs/proc.h"
#include "fs/stat.h"
#include "kernel/bpf.h"
#include "kernel/calls.h"
#include "kernel/cgroup.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/task.h"
#include "util/list.h"

enum {
    BPF_PROG_LOAD_ = 5, BPF_PROG_ATTACH_ = 8, BPF_PROG_DETACH_ = 9, BPF_PROG_GET_NEXT_ID_ = 11,
    BPF_PROG_GET_FD_BY_ID_ = 13, BPF_OBJ_GET_INFO_BY_FD_ = 15, BPF_PROG_QUERY_ = 16,
};
#define BPF_PROG_TYPE_CGROUP_SKB_ 8
#define BPF_PROG_TYPE_CGROUP_DEVICE_ 15
#define BPF_CGROUP_INET_INGRESS_ 0      // attach types
#define BPF_CGROUP_INET_EGRESS_ 1
#define BPF_CGROUP_DEVICE_ 6
#define BPF_F_ALLOW_OVERRIDE_ 1u
#define BPF_F_ALLOW_MULTI_ 2u
#define BPF_F_REPLACE_ 4u
#define BPF_F_QUERY_EFFECTIVE_ 1u
// What does not change how a program is taken: BPF_F_STRICT_ALIGNMENT, and the
// two that ask for a harder check of it.
#define PROG_FLAGS_TAKEN (1u | 2u | 8u)
#define PROG_INSNS_MAX 65536
#define CGROUP_PROGS_MAX 64

struct bpf_insn_ {
    uint8_t code;
    uint8_t dst: 4, src: 4;
    int16_t off;
    int32_t imm;
};
_Static_assert(sizeof(struct bpf_insn_) == 8, "eBPF's encoding");

struct bpf_prog {
    atomic_uint refs;
    struct list all;                    // progs, in the order of their ids
    uint32_t id;
    uint32_t n;
    uint32_t uid;
    uint32_t type;
    uint64_t loaded_ns;                 // since boot
    char name[16];
    struct bpf_insn_ insns[];
};

struct cgroup_devices {
    unsigned flags, n;
    struct bpf_prog *progs[CGROUP_PROGS_MAX]; // references
};

// Both lists: every program there is, and each cgroup's. A leaf: a path is walked
// and a node opened with names_lock or a directory's held.
static lock_t progs_lock = LOCK_INITIALIZER;
static struct list progs = {&progs, &progs};
static uint32_t last_id;
static _Atomic int attached;            // programs, over all cgroups

static void prog_release_locked(struct bpf_prog *prog) {
    if (atomic_fetch_sub(&prog->refs, 1) != 1)
        return;
    list_remove(&prog->all);
    free(prog);
}

static void prog_release(struct bpf_prog *prog) {
    lock(&progs_lock, 0);
    prog_release_locked(prog);
    unlock(&progs_lock);
}

// Lists a program, with one reference: the caller's.
static void prog_add(struct bpf_prog *prog) {
    atomic_init(&prog->refs, 1);
    lock(&progs_lock, 0);
    prog->id = ++last_id;
    list_add_tail(&progs, &prog->all);
    unlock(&progs_lock);
}

// ---------------------------------------------------------------- the language

enum { CLASS_LD, CLASS_LDX, CLASS_ST, CLASS_STX, CLASS_ALU, CLASS_JMP, CLASS_JMP32, CLASS_ALU64 };
#define CLASS(code) ((code) & 7)
#define OP(code) ((code) >> 4)
#define BY_REG(code) (((code) & 8) != 0)
enum { ADD, SUB, MUL, DIV, OR, AND, LSH, RSH, NEG, MOD, XOR, MOV, ARSH };
enum { JA, JEQ, JGT, JGE, JSET, JNE, JSGT, JSGE, CALL, EXIT, JLT, JLE, JSLT, JSLE };
#define LD_IMM64 0x18
#define LDX_W 0x61
#define LDX_H 0x69
#define LDX_B 0x71

static uint64_t alu(unsigned op, bool wide, uint64_t a, uint64_t b) {
    unsigned bits = wide ? 63 : 31;
    if (!wide)
        a = (uint32_t) a, b = (uint32_t) b;
    uint64_t r = 0;
    switch (op) {
        case ADD: r = a + b; break;
        case SUB: r = a - b; break;
        case MUL: r = a * b; break;
        case DIV: r = b == 0 ? 0 : a / b; break;
        case MOD: r = b == 0 ? a : a % b; break;
        case OR: r = a | b; break;
        case AND: r = a & b; break;
        case XOR: r = a ^ b; break;
        case MOV: r = b; break;
        case NEG: r = 0 - a; break;
        case LSH: r = a << (b & bits); break;
        case RSH: r = a >> (b & bits); break;
        case ARSH: r = wide ? (uint64_t) ((int64_t) a >> (b & bits)) : (uint32_t) ((int32_t) a >> (b & bits)); break;
    }
    return wide ? r : (uint32_t) r;
}

static bool jumps(unsigned op, bool wide, uint64_t a, uint64_t b) {
    int64_t sa = (int64_t) a, sb = (int64_t) b;
    if (!wide)
        a = (uint32_t) a, b = (uint32_t) b, sa = (int32_t) a, sb = (int32_t) b;
    switch (op) {
        case JEQ: return a == b;
        case JNE: return a != b;
        case JGT: return a > b;
        case JGE: return a >= b;
        case JLT: return a < b;
        case JLE: return a <= b;
        case JSET: return (a & b) != 0;
        case JSGT: return sa > sb;
        case JSGE: return sa >= sb;
        case JSLT: return sa < sb;
        case JSLE: return sa <= sb;
    }
    return true; // JA
}

// The program's argument, struct bpf_cgroup_dev_ctx. The first word is two: the
// kind of device in the low half and what is wanted of it in the high one.
struct device_ctx { uint32_t access_type, major, minor; };

// Only of a program prog_check() took.
static bool prog_run(const struct bpf_prog *prog, const struct device_ctx *ctx) {
    uint64_t r[11] = {0};
    for (uint32_t at = 0; at < prog->n; at++) {
        const struct bpf_insn_ *i = &prog->insns[at];
        uint64_t by = BY_REG(i->code) ? r[i->src] : (uint64_t) (int64_t) i->imm;
        switch (CLASS(i->code)) {
            case CLASS_LD:
                r[i->dst] = (uint32_t) i->imm | (uint64_t) (uint32_t) i[1].imm << 32;
                at++;
                break;
            case CLASS_LDX: {
                uint32_t value = 0;
                memcpy(&value, (const char *) ctx + i->off, i->code == LDX_W ? 4 : i->code == LDX_H ? 2 : 1);
                r[i->dst] = value;
                break;
            }
            case CLASS_ALU: case CLASS_ALU64:
                r[i->dst] = alu(OP(i->code), CLASS(i->code) == CLASS_ALU64, r[i->dst], by);
                break;
            default:
                if (OP(i->code) == EXIT)
                    return r[0] != 0;
                if (jumps(OP(i->code), CLASS(i->code) == CLASS_JMP, r[i->dst], by))
                    at += (uint32_t) i->off;
        }
    }
    return false;
}

// ---------------------------------------------------------------- looking it over

struct verdict {
    char *text;
    size_t size, len;
};

static void __attribute__((format(printf, 2, 3))) say(struct verdict *v, const char *fmt, ...) {
    if (v->text == NULL || v->len + 1 >= v->size)
        return;
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(v->text + v->len, v->size - v->len, fmt, args);
    va_end(args);
    if (n > 0)
        v->len = v->len + (size_t) n < v->size ? v->len + (size_t) n : v->size - 1;
}

// What is known of the registers before an instruction. The argument is the only
// address there is, and only ever whole: it can be copied, and read through.
struct known {
    bool reached;
    enum { UNSET, NUMBER, CONSTANT, ARGUMENT } kind[11];
    uint64_t value[11];                 // a CONSTANT's
};

static void known_join(struct known *to, const struct known *from) {
    if (!to->reached) {
        *to = *from;
        return;
    }
    for (int i = 0; i < 11; i++) {
        bool number = (to->kind[i] == NUMBER || to->kind[i] == CONSTANT) &&
            (from->kind[i] == NUMBER || from->kind[i] == CONSTANT);
        if (to->kind[i] == from->kind[i] && (to->kind[i] != CONSTANT || to->value[i] == from->value[i]))
            continue;
        to->kind[i] = number ? NUMBER : UNSET;
    }
}

static int read_register(struct verdict *v, const struct known *k, unsigned reg) {
    if (reg > 10) {
        say(v, "R%u is invalid\n", reg);
        return _EINVAL;
    }
    if (k->kind[reg] == UNSET) {
        say(v, "R%u !read_ok\n", reg);
        return _EACCES;
    }
    return 0;
}

static int check_alu(struct verdict *v, const struct bpf_insn_ *i, struct known *k) {
    unsigned op = OP(i->code);
    bool wide = CLASS(i->code) == CLASS_ALU64, by_reg = BY_REG(i->code);
    if (op > ARSH || i->off != 0 || (by_reg ? i->imm != 0 : i->src != 0) || (op == NEG && (by_reg || i->imm != 0))) {
        say(v, "BPF_ALU uses reserved fields or an unknown opcode %02x\n", i->code);
        return _EINVAL;
    }
    if (!by_reg && (op == DIV || op == MOD) && i->imm == 0) {
        say(v, "div by zero\n");
        return _EINVAL;
    }
    if (!by_reg && (op == LSH || op == RSH || op == ARSH) && (i->imm < 0 || i->imm >= (wide ? 64 : 32))) {
        say(v, "invalid shift %d\n", i->imm);
        return _EINVAL;
    }
    if (i->dst > 9) {
        say(v, i->dst == 10 ? "frame pointer is read only\n" : "R%u is invalid\n", i->dst);
        return i->dst == 10 ? _EACCES : _EINVAL;
    }
    int err = by_reg ? read_register(v, k, i->src) : 0;
    if (err == 0 && op != MOV)
        err = read_register(v, k, i->dst);
    if (err < 0)
        return err;
    if (by_reg && k->kind[i->src] == ARGUMENT) {
        if (op != MOV || !wide) {
            say(v, "R%u pointer arithmetic prohibited\n", i->src);
            return _EACCES;
        }
        k->kind[i->dst] = ARGUMENT;
        return 0;
    }
    if (op != MOV && k->kind[i->dst] == ARGUMENT) {
        say(v, "R%u pointer arithmetic prohibited\n", i->dst);
        return _EACCES;
    }
    bool known = (!by_reg || k->kind[i->src] == CONSTANT) && (op == MOV || k->kind[i->dst] == CONSTANT);
    if (known)
        k->value[i->dst] = alu(op, wide, op == MOV ? 0 : k->value[i->dst],
                by_reg ? k->value[i->src] : (uint64_t) (int64_t) i->imm);
    k->kind[i->dst] = known ? CONSTANT : NUMBER;
    return 0;
}

static int check_load(struct verdict *v, const struct bpf_insn_ *i, struct known *k, size_t argument) {
    unsigned size = i->code == LDX_W ? 4 : i->code == LDX_H ? 2 : i->code == LDX_B ? 1 : 0;
    if (i->imm != 0 || i->dst > 9 || i->src > 10) {
        say(v, "BPF_LDX uses reserved fields\n");
        return _EINVAL;
    }
    int err = read_register(v, k, i->src);
    if (err < 0)
        return err;
    if (k->kind[i->src] != ARGUMENT) {
        say(v, "R%u invalid mem access 'scalar'\n", i->src);
        return _EACCES;
    }
    // Halves and bytes of the first word, and the others whole.
    if (size == 0 || i->off < 0 || i->off + size > argument || i->off % (int) size != 0 ||
            (i->off >= 4 && size != 4)) {
        say(v, "invalid bpf_context access off=%d size=%u\n", i->off, size == 0 ? 8 : size);
        return _EACCES;
    }
    k->kind[i->dst] = NUMBER;
    return 0;
}

// Linux's verifier for this much of the language. Every path is looked at once,
// where paths meet with what they agree on: enough, as nothing is ever jumped
// back to. 0, or an error with the reason in *v.
static int prog_check(struct verdict *v, const struct bpf_insn_ *insns, uint32_t n, uint32_t type) {
    struct known *before = calloc(n, sizeof(*before));
    if (before == NULL)
        return _ENOMEM;
    before[0].reached = true;
    before[0].kind[1] = ARGUMENT;
    int err = 0;
    uint32_t at = 0;
    for (; at < n && err == 0; at++) {
        const struct bpf_insn_ *i = &insns[at];
        struct known k = before[at];
        unsigned class = CLASS(i->code), op = OP(i->code);
        if (!k.reached) {
            say(v, "unreachable insn %u\n", at);
            err = _EINVAL;
            break;
        }
        uint32_t next = at + 1;
        int64_t target = -1;
        if (class == CLASS_ALU || class == CLASS_ALU64) {
            err = check_alu(v, i, &k);
        } else if (class == CLASS_LDX) {
            err = check_load(v, i, &k, type == BPF_PROG_TYPE_CGROUP_DEVICE_ ? sizeof(struct device_ctx) : 0);
        } else if (i->code == LD_IMM64) {
            if (next >= n || insns[next].code != 0 || insns[next].dst != 0 || insns[next].src != 0 ||
                    insns[next].off != 0 || i->off != 0 || i->src != 0 || i->dst > 9) {
                say(v, "invalid bpf_ld_imm64 insn\n");
                err = _EINVAL;
                break;
            }
            k.kind[i->dst] = CONSTANT;
            k.value[i->dst] = (uint32_t) i->imm | (uint64_t) (uint32_t) insns[next].imm << 32;
            before[next].reached = true;
            next++;
            at++;
        } else if (class == CLASS_JMP && op == EXIT) {
            if (i->code != 0x95 || i->imm != 0 || i->src != 0 || i->dst != 0 || i->off != 0) {
                say(v, "BPF_EXIT uses reserved fields\n");
                err = _EINVAL;
            } else if ((err = read_register(v, &k, 0)) == 0 &&
                    (k.kind[0] == ARGUMENT || (k.kind[0] == CONSTANT && k.value[0] > 1))) {
                say(v, "At program exit the register R0 should have been in [0, 1]\n");
                err = _EINVAL;
            }
            continue;
        } else if ((class == CLASS_JMP || class == CLASS_JMP32) && op <= JSLE && op != CALL &&
                (op != JA || i->code == 0x05) && op != EXIT) {
            if (op == JA ? i->imm != 0 || i->src != 0 || i->dst != 0 : BY_REG(i->code) ? i->imm != 0 : i->src != 0) {
                say(v, "BPF_JMP uses reserved fields\n");
                err = _EINVAL;
                break;
            }
            if (op != JA && ((err = read_register(v, &k, i->dst)) < 0 ||
                        (BY_REG(i->code) && (err = read_register(v, &k, i->src)) < 0)))
                break;
            if (op != JA && (k.kind[i->dst] == ARGUMENT || (BY_REG(i->code) && k.kind[i->src] == ARGUMENT))) {
                say(v, "R%u pointer comparison prohibited\n", i->dst);
                err = _EACCES;
                break;
            }
            target = (int64_t) at + 1 + i->off;
            if (target < 0 || target >= n) {
                say(v, "jump out of range from insn %u to %lld\n", at, (long long) target);
                err = _EINVAL;
                break;
            }
            if (target <= at) {
                say(v, "back-edge from insn %u to %lld (AOK-Workstation takes no loops)\n", at, (long long) target);
                err = _EINVAL;
                break;
            }
        } else if (class == CLASS_ST || class == CLASS_STX) {
            say(v, "invalid write from insn %u: AOK-Workstation gives these programs no memory\n", at);
            err = _EACCES;
        } else {
            say(v, "unknown opcode %02x\n", i->code);
            err = _EINVAL;
        }
        if (err < 0)
            break;
        if (target >= 0)
            known_join(&before[target], &k);
        if (class != CLASS_JMP || op != JA) {
            if (next >= n) {
                say(v, "last insn is not an exit or jmp\n");
                err = _EINVAL;
                break;
            }
            known_join(&before[next], &k);
        }
    }
    free(before);
    if (err == 0)
        say(v, "processed %u insns (limit %u)\n", n, PROG_INSNS_MAX);
    return err;
}

// ---------------------------------------------------------------- descriptors

static ssize_t prog_fd_read(struct fd *UNUSED(fd), void *UNUSED(buf), size_t UNUSED(size)) {
    return _EINVAL;
}
static ssize_t prog_fd_write(struct fd *UNUSED(fd), const void *UNUSED(buf), size_t UNUSED(size)) {
    return _EINVAL;
}
static int prog_fd_close(struct fd *fd) {
    if (fd->data != NULL)
        prog_release(fd->data);
    fd->data = NULL;
    return 0;
}
static void prog_fd_show(struct fd *fd, struct proc_data *buf) {
    const struct bpf_prog *prog = fd->data;
    proc_printf(buf, "prog_type:\t%u\nprog_jited:\t0\nprog_tag:\t%016x\nmemlock:\t%zu\nprog_id:\t%u\n",
            prog->type, 0, (sizeof(*prog) + prog->n * sizeof(prog->insns[0]) + 4095) & ~(size_t) 4095,
            prog->id);
}
static const struct fd_ops prog_fd_ops = {
    .name = "bpf-prog",
    .anon_inode_class = "bpf-prog",
    .read = prog_fd_read,
    .write = prog_fd_write,
    .close = prog_fd_close,
    .show_fdinfo = prog_fd_show,
};

// Takes the caller's reference to the program, whatever happens.
static fd_t prog_fd_new(struct bpf_prog *prog) {
    struct fd *fd = adhoc_fd_create(&prog_fd_ops);
    if (fd == NULL) {
        prog_release(prog);
        return _ENOMEM;
    }
    fd->data = prog;
    fd->flags = O_RDWR_;
    return f_install(fd, O_CLOEXEC_);
}

// The program behind a descriptor, a reference; EBADF, or EINVAL for another
// kind of file.
static struct bpf_prog *prog_get(fd_t f) {
    struct fd *fd = f_get_retain(f);
    if (fd == NULL)
        return ERR_PTR(_EBADF);
    struct bpf_prog *prog = fd->ops == &prog_fd_ops ? fd->data : ERR_PTR(_EINVAL);
    if (!IS_ERR(prog))
        atomic_fetch_add(&prog->refs, 1);
    fd_close(fd);
    return prog;
}

static struct cgroup *cgroup_get(fd_t f) {
    struct fd *fd = f_get_retain(f);
    if (fd == NULL)
        return ERR_PTR(_EBADF);
    struct cgroup *cg = cgroup2_fd_cgroup(fd);
    fd_close(fd);
    return cg == NULL ? ERR_PTR(_EBADF) : cg;
}

// ---------------------------------------------------------------- the calls

// The members the calls here have, in the places Linux's union bpf_attr has them.
union bpf_attr_ {
    struct {
        uint32_t type, n;
        uint64_t insns, license;
        uint32_t log_level, log_size;
        uint64_t log;
        uint32_t kern_version, flags;
        char name[16];
        uint32_t ifindex, attach_type;
        uint32_t btf_fd, func_info_size;
        uint64_t func_info;
        uint32_t n_func_info, line_info_size;
        uint64_t line_info;
        uint32_t n_line_info, attach_btf_id, attach_prog_fd, n_core_relo;
        uint64_t fd_array, core_relos;
        uint32_t core_relo_size, log_true_size;
    } load;
    struct { uint32_t target, prog, type, flags, replace; } attach;
    struct { uint32_t target, type, flags, attach_flags; uint64_t ids; uint32_t n, pad; uint64_t prog_flags; } query;
    struct { uint32_t id, next, flags; } id;
    struct { uint32_t fd, len; uint64_t info; } info;
    char bytes[152];
};
// Linux's CHECK_ATTR: nothing in what a call does not have.
#define ATTR_ENDS(attr, last) attr_ends(attr, offsetof(union bpf_attr_, last) + sizeof((attr)->last))
static bool attr_ends(const union bpf_attr_ *attr, size_t end) {
    for (; end < sizeof(*attr); end++)
        if (attr->bytes[end] != 0)
            return false;
    return true;
}

static int_t prog_load(const union bpf_attr_ *attr) {
    if (attr->load.flags & ~PROG_FLAGS_TAKEN)
        return _EINVAL;
    size_t len = strnlen(attr->load.name, sizeof(attr->load.name));
    if (len == sizeof(attr->load.name))
        return _EINVAL;
    for (size_t i = 0; i < sizeof(attr->load.name); i++) {
        char c = attr->load.name[i];
        bool fine = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.';
        if (i < len ? !fine : c != 0)
            return _EINVAL;
    }
    // Read as Linux reads it, cut short if it is long, and asked nothing of.
    char license[128];
    if (user_read_path(attr->load.license, license, sizeof(license)) == _EFAULT)
        return _EFAULT;
    if (attr->load.n == 0 || attr->load.n > PROG_INSNS_MAX)
        return _E2BIG;
    if (attr->load.type != BPF_PROG_TYPE_CGROUP_DEVICE_ && (attr->load.type != BPF_PROG_TYPE_CGROUP_SKB_ ||
                attr->load.attach_type > BPF_CGROUP_INET_EGRESS_))
        return _EINVAL;
    if (!current_capable(CAP_BPF_) && !current_capable(CAP_SYS_ADMIN_))
        return _EPERM;
    if (!current_capable(CAP_NET_ADMIN_) && !current_capable(CAP_SYS_ADMIN_))
        return _EPERM;
    if (attr->load.log_level > 7 || (attr->load.log_level != 0) != (attr->load.log != 0) ||
            (attr->load.log != 0) != (attr->load.log_size != 0))
        return _EINVAL;

    struct bpf_prog *prog = calloc(1, sizeof(*prog) + attr->load.n * sizeof(prog->insns[0]));
    if (prog == NULL)
        return _ENOMEM;
    if (user_read(attr->load.insns, prog->insns, attr->load.n * sizeof(prog->insns[0]))) {
        free(prog);
        return _EFAULT;
    }
    char text[1024] = "";
    struct verdict verdict = {.text = attr->load.log != 0 ? text : NULL,
        .size = attr->load.log_size < sizeof(text) ? attr->load.log_size : sizeof(text)};
    int err = prog_check(&verdict, prog->insns, attr->load.n, attr->load.type);
    if (attr->load.log != 0 && user_write(attr->load.log, text, verdict.len + 1))
        err = _EFAULT;
    if (err < 0) {
        free(prog);
        return err;
    }
    prog->n = attr->load.n;
    prog->type = attr->load.type;
    prog->uid = current->uid;
    memcpy(prog->name, attr->load.name, sizeof(prog->name));
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    prog->loaded_ns = (uint64_t) now.tv_sec * 1000000000 + (uint64_t) now.tv_nsec;
    prog_add(prog);
    return prog_fd_new(prog);
}

// Whether a cgroup below may have programs of its own (hierarchy_allows_attach):
// not under one that was attached to be the only one.
static bool above_allows(struct cgroup *cg) {
    while ((cg = cgroup_parent(cg)) != NULL) {
        const struct cgroup_devices *d = *cgroup_devices_slot(cg);
        if (d == NULL)
            continue;
        if (d->flags & BPF_F_ALLOW_MULTI_)
            return true;
        return (d->flags & BPF_F_ALLOW_OVERRIDE_) != 0;
    }
    return true;
}

// Takes `prog`'s reference if it succeeds.
static int attach_locked(struct cgroup *cg, struct bpf_prog *prog, struct bpf_prog *replace, unsigned flags) {
    struct cgroup_devices **slot = cgroup_devices_slot(cg), *d = *slot;
    unsigned kind = flags & (BPF_F_ALLOW_OVERRIDE_ | BPF_F_ALLOW_MULTI_);
    if (cgroup_is_dead(cg))
        return _ENOENT;
    if (!above_allows(cg) || (d != NULL && d->flags != kind))
        return _EPERM;
    if (d != NULL && d->n >= CGROUP_PROGS_MAX)
        return _E2BIG;
    unsigned at = d == NULL ? 0 : d->n;
    if (!(kind & BPF_F_ALLOW_MULTI_)) {
        at = 0;                         // there is one, and this is it
    } else {
        for (unsigned i = 0; d != NULL && i < d->n; i++)
            if (d->progs[i] == prog && prog != replace)
                return _EINVAL;
        if (replace != NULL) {
            for (at = 0; d != NULL && at < d->n && d->progs[at] != replace; at++)
                ;
            if (d == NULL || at == d->n)
                return _ENOENT;
        }
    }
    if (d == NULL) {
        d = calloc(1, sizeof(*d));
        if (d == NULL)
            return _ENOMEM;
        d->flags = kind;
        *slot = d;
    }
    if (at < d->n) {
        prog_release_locked(d->progs[at]);
    } else {
        d->n++;
        atomic_fetch_add(&attached, 1);
    }
    d->progs[at] = prog;
    return 0;
}

static int_t prog_attach(const union bpf_attr_ *attr) {
    unsigned flags = attr->attach.flags;
    bool traffic = attr->attach.type == BPF_CGROUP_INET_INGRESS_;
    if (!ATTR_ENDS(attr, attach.replace) || (attr->attach.type != BPF_CGROUP_DEVICE_ && !traffic) ||
            (flags & ~(BPF_F_ALLOW_OVERRIDE_ | BPF_F_ALLOW_MULTI_ | BPF_F_REPLACE_)))
        return _EINVAL;
    struct bpf_prog *prog = prog_get((fd_t) attr->attach.prog), *replace = NULL;
    if (IS_ERR(prog))
        return PTR_ERR(prog);
    if (prog->type != (traffic ? BPF_PROG_TYPE_CGROUP_SKB_ : BPF_PROG_TYPE_CGROUP_DEVICE_)) {
        prog_release(prog);
        return _EINVAL;
    }
    int err = 0;
    struct cgroup *cg = cgroup_get((fd_t) attr->attach.target);
    if (IS_ERR(cg)) {
        err = PTR_ERR(cg);
        cg = NULL;
    } else if (traffic) {
        err = _EOPNOTSUPP;              // no packet would ever be shown to it
    } else if ((flags & BPF_F_ALLOW_MULTI_) && (flags & BPF_F_REPLACE_)) {
        replace = prog_get((fd_t) attr->attach.replace);
        if (IS_ERR(replace)) {
            err = PTR_ERR(replace);
            replace = NULL;
        }
    }
    if (err == 0 && (((flags & BPF_F_ALLOW_OVERRIDE_) && (flags & BPF_F_ALLOW_MULTI_)) ||
                ((flags & BPF_F_REPLACE_) && !(flags & BPF_F_ALLOW_MULTI_))))
        err = _EINVAL;
    lock(&progs_lock, 0);
    if (err == 0)
        err = attach_locked(cg, prog, replace, flags);
    if (err < 0)
        prog_release_locked(prog);
    if (replace != NULL)
        prog_release_locked(replace);
    unlock(&progs_lock);
    cgroup_release(cg);
    return err;
}

static int_t prog_detach(const union bpf_attr_ *attr) {
    if (!ATTR_ENDS(attr, attach.type) || attr->attach.type != BPF_CGROUP_DEVICE_)
        return _EINVAL;
    struct cgroup *cg = cgroup_get((fd_t) attr->attach.target);
    if (IS_ERR(cg))
        return PTR_ERR(cg);
    struct bpf_prog *prog = prog_get((fd_t) attr->attach.prog);
    if (IS_ERR(prog))
        prog = NULL;
    int err = 0;
    lock(&progs_lock, 0);
    struct cgroup_devices **slot = cgroup_devices_slot(cg), *d = *slot;
    unsigned at = 0;
    if (d != NULL && (d->flags & BPF_F_ALLOW_MULTI_)) {
        if (prog == NULL)
            err = _EINVAL;
        while (at < d->n && d->progs[at] != prog)
            at++;
    }
    if (err == 0 && (d == NULL || at == d->n))
        err = _ENOENT;
    if (err == 0) {
        prog_release_locked(d->progs[at]);
        atomic_fetch_sub(&attached, 1);
        d->n--;
        memmove(&d->progs[at], &d->progs[at + 1], (d->n - at) * sizeof(d->progs[0]));
        if (d->n == 0) {
            free(d);
            *slot = NULL;
        }
    }
    if (prog != NULL)
        prog_release_locked(prog);
    unlock(&progs_lock);
    cgroup_release(cg);
    return err;
}

// The programs a task in `cg` is held to: that cgroup's, and those above, where
// more than one may be or there is none nearer. The most of them there can be is
// what is counted; `ids` has room for `room`. progs_lock held.
static unsigned effective_locked(struct cgroup *cg, uint32_t *ids, unsigned room, const struct device_ctx *ctx, bool *refused) {
    unsigned n = 0;
    for (; cg != NULL; cg = cgroup_parent(cg)) {
        const struct cgroup_devices *d = *cgroup_devices_slot(cg);
        if (d == NULL || (n != 0 && !(d->flags & BPF_F_ALLOW_MULTI_)))
            continue;
        for (unsigned i = 0; i < d->n; i++, n++) {
            if (n < room)
                ids[n] = d->progs[i]->id;
            if (ctx != NULL && !prog_run(d->progs[i], ctx))
                *refused = true;
        }
    }
    return n;
}

static int_t prog_query(const union bpf_attr_ *attr, guest_addr_t uattr) {
    if (!current_capable(CAP_NET_ADMIN_))
        return _EPERM;
    if (!ATTR_ENDS(attr, query.prog_flags) || (attr->query.flags & ~BPF_F_QUERY_EFFECTIVE_) ||
            attr->query.type != BPF_CGROUP_DEVICE_)
        return _EINVAL;
    bool effective = (attr->query.flags & BPF_F_QUERY_EFFECTIVE_) != 0;
    if (effective && attr->query.prog_flags != 0)
        return _EINVAL;
    struct cgroup *cg = cgroup_get((fd_t) attr->query.target);
    if (IS_ERR(cg))
        return PTR_ERR(cg);
    uint32_t ids[CGROUP_PROGS_MAX * 4];
    unsigned n = 0;
    uint32_t flags = 0;
    lock(&progs_lock, 0);
    const struct cgroup_devices *d = *cgroup_devices_slot(cg);
    if (effective) {
        n = effective_locked(cg, ids, array_size(ids), NULL, NULL);
    } else if (d != NULL) {
        flags = d->flags;
        for (n = 0; n < d->n; n++)
            ids[n] = d->progs[n]->id;
    }
    unlock(&progs_lock);
    cgroup_release(cg);
    uint32_t count = n;
    if (user_put(uattr + offsetof(union bpf_attr_, query.attach_flags), flags) ||
            user_put(uattr + offsetof(union bpf_attr_, query.n), count))
        return _EFAULT;
    if (attr->query.n == 0 || attr->query.ids == 0 || n == 0)
        return 0;
    int err = 0;
    if (attr->query.n < n) {
        n = attr->query.n;
        err = _ENOSPC;
    }
    if (n > array_size(ids))
        n = array_size(ids);
    if (user_write(attr->query.ids, ids, n * sizeof(ids[0])))
        return _EFAULT;
    for (unsigned i = 0; attr->query.prog_flags != 0 && i < n; i++)
        if (user_put(attr->query.prog_flags + i * sizeof(flags), flags))
            return _EFAULT;
    return err;
}

static int_t prog_next_id(const union bpf_attr_ *attr, guest_addr_t uattr) {
    if (!ATTR_ENDS(attr, id.next) || attr->id.id >= INT32_MAX)
        return _EINVAL;
    if (!current_capable(CAP_SYS_ADMIN_))
        return _EPERM;
    uint32_t next = 0;
    struct bpf_prog *prog;
    lock(&progs_lock, 0);
    list_for_each_entry(&progs, prog, all)
        if (next == 0 && prog->id > attr->id.id)
            next = prog->id;
    unlock(&progs_lock);
    if (next == 0)
        return _ENOENT;
    return user_put(uattr + offsetof(union bpf_attr_, id.next), next) ? _EFAULT : 0;
}

static int_t prog_by_id(const union bpf_attr_ *attr) {
    if (!ATTR_ENDS(attr, id.id))
        return _EINVAL;
    if (!current_capable(CAP_SYS_ADMIN_))
        return _EPERM;
    struct bpf_prog *prog, *found = NULL;
    lock(&progs_lock, 0);
    list_for_each_entry(&progs, prog, all)
        if (prog->id == attr->id.id)
            found = prog;
    if (found != NULL)
        atomic_fetch_add(&found->refs, 1);
    unlock(&progs_lock);
    return found == NULL ? _ENOENT : prog_fd_new(found);
}

static int_t prog_info(const union bpf_attr_ *attr, guest_addr_t uattr) {
    if (!ATTR_ENDS(attr, info.info))
        return _EINVAL;
    struct bpf_prog *prog = prog_get((fd_t) attr->info.fd);
    if (IS_ERR(prog))
        return PTR_ERR(prog);
    // struct bpf_prog_info, to the end of what is said here.
    struct {
        uint32_t type, id;
        uint8_t tag[8];                 // Linux's is a hash of the program
        uint32_t jited_len, xlated_len;
        uint64_t jited, xlated;
        uint64_t loaded_ns;
        uint32_t uid, n_maps;
        uint64_t maps;
        char name[16];
        uint32_t ifindex, gpl;
        uint64_t rest[18];
    } info;
    _Static_assert(sizeof(info) == 232, "Linux 6.18's");
    int err = user_read_struct(attr->info.info, &info, sizeof(info), 0, attr->info.len);
    if (err == 0) {
        uint32_t room = info.xlated_len, len = attr->info.len < sizeof(info) ? attr->info.len : sizeof(info);
        guest_addr_t xlated = info.xlated;
        memset(&info, 0, sizeof(info));
        info.type = prog->type;
        info.id = prog->id;
        info.xlated_len = prog->n * sizeof(prog->insns[0]);
        info.xlated = xlated;
        info.loaded_ns = prog->loaded_ns;
        info.uid = prog->uid;
        memcpy(info.name, prog->name, sizeof(info.name));
        if (room > info.xlated_len)
            room = info.xlated_len;
        if ((xlated != 0 && room != 0 && user_write(xlated, prog->insns, room)) ||
                user_write(attr->info.info, &info, len) ||
                user_put(uattr + offsetof(union bpf_attr_, info.len), len))
            err = _EFAULT;
    }
    prog_release(prog);
    return err;
}

int_t sys_bpf_guest(dword_t cmd, guest_addr_t uattr, dword_t size) {
    STRACE("bpf(%u, %#llx, %u)", cmd, (unsigned long long) uattr, size);
    union bpf_attr_ attr;
    int err = user_read_struct(uattr, &attr, sizeof(attr), 0, size);
    if (err < 0)
        return err;
    switch (cmd) {
        case BPF_PROG_LOAD_: return prog_load(&attr);
        case BPF_PROG_ATTACH_: return prog_attach(&attr);
        case BPF_PROG_DETACH_: return prog_detach(&attr);
        case BPF_PROG_QUERY_: return prog_query(&attr, uattr);
        case BPF_PROG_GET_NEXT_ID_: return prog_next_id(&attr, uattr);
        case BPF_PROG_GET_FD_BY_ID_: return prog_by_id(&attr);
        case BPF_OBJ_GET_INFO_BY_FD_: return prog_info(&attr, uattr);
    }
    return _EINVAL;
}

int_t sys_bpf(dword_t cmd, addr_t attr, dword_t size) {
    return sys_bpf_guest(cmd, attr, size);
}

// ---------------------------------------------------------------- asking them

int cgroup_device_check(bool block, dev_t_ dev, unsigned access) {
    if (atomic_load_explicit(&attached, memory_order_relaxed) == 0 || current == NULL)
        return 0;
    const struct device_ctx ctx = {access << 16 | (block ? 1 : 2), dev_major(dev), dev_minor(dev)};
    struct cgroup *cg = cgroup_of_current();
    bool refused = false;
    lock(&progs_lock, 0);
    effective_locked(cg, NULL, 0, &ctx, &refused);
    unlock(&progs_lock);
    cgroup_release(cg);
    return refused ? _EPERM : 0;
}

void cgroup_devices_drop(struct cgroup *cg) {
    lock(&progs_lock, 0);
    struct cgroup_devices **slot = cgroup_devices_slot(cg), *d = *slot;
    *slot = NULL;
    for (unsigned i = 0; d != NULL && i < d->n; i++) {
        prog_release_locked(d->progs[i]);
        atomic_fetch_sub(&attached, 1);
    }
    unlock(&progs_lock);
    free(d);
}

// ---------------------------------------------------------------- a saved session

struct saved_prog {
    uint32_t flags;                     // the cgroup's, in each
    uint32_t n;                         // the instructions follow
    uint32_t id;
    uint32_t uid;
    uint32_t type;
    char name[16];
};

static size_t prog_saved_size(const struct bpf_prog *prog) {
    return sizeof(struct saved_prog) + prog->n * sizeof(prog->insns[0]);
}

static char *prog_save(char *at, const struct bpf_prog *prog, unsigned flags) {
    struct saved_prog head = {.flags = flags, .n = prog->n, .id = prog->id, .uid = prog->uid, .type = prog->type};
    memcpy(head.name, prog->name, sizeof(head.name));
    memcpy(at, &head, sizeof(head));
    memcpy(at + sizeof(head), prog->insns, prog->n * sizeof(prog->insns[0]));
    return at + prog_saved_size(prog);
}

// The program at the front of what is left, a reference: the one an earlier part of
// the same session brought back, or made now with the id it had.
static struct bpf_prog *prog_restore(const char **data, size_t *size, unsigned *flags) {
    struct saved_prog head;
    if (*size < sizeof(head))
        return ERR_PTR(_EINVAL);
    memcpy(&head, *data, sizeof(head));
    *data += sizeof(head);
    *size -= sizeof(head);
    if (head.n == 0 || head.n > PROG_INSNS_MAX || head.n > *size / sizeof(struct bpf_insn_) || head.id == 0)
        return ERR_PTR(_EINVAL);
    size_t text = head.n * sizeof(struct bpf_insn_);
    struct bpf_prog *prog = calloc(1, sizeof(*prog) + text);
    if (prog == NULL)
        return ERR_PTR(_ENOMEM);
    memcpy(prog->insns, *data, text);
    *data += text;
    *size -= text;
    *flags = head.flags;
    struct verdict quiet = {0};
    if (prog_check(&quiet, prog->insns, head.n, head.type) < 0) {
        free(prog);
        return ERR_PTR(_EINVAL);
    }
    prog->n = head.n;
    prog->id = head.id;
    prog->uid = head.uid;
    prog->type = head.type;
    memcpy(prog->name, head.name, sizeof(prog->name));
    prog->name[sizeof(prog->name) - 1] = '\0';
    atomic_init(&prog->refs, 1);
    lock(&progs_lock, 0);
    struct bpf_prog *other, *before = NULL;
    list_for_each_entry(&progs, other, all) {
        if (other->id == prog->id && other->type == prog->type && other->n == prog->n && memcmp(other->insns, prog->insns, text) == 0) {
            atomic_fetch_add(&other->refs, 1);
            unlock(&progs_lock);
            free(prog);
            return other;
        }
        if (before == NULL && other->id >= prog->id)
            before = other;
    }
    if (before != NULL && before->id == prog->id) {
        prog->id = ++last_id;           // (somebody else's by now)
        before = NULL;
    }
    if (before != NULL)
        list_add_before(&before->all, &prog->all);
    else
        list_add_tail(&progs, &prog->all);
    if (last_id < prog->id)
        last_id = prog->id;
    unlock(&progs_lock);
    return prog;
}

int cgroup_devices_save(struct cgroup *cg, char **data, size_t *size) {
    *data = NULL;
    *size = 0;
    int err = 0;
    lock(&progs_lock, 0);
    const struct cgroup_devices *d = *cgroup_devices_slot(cg);
    size_t total = 0;
    for (unsigned i = 0; d != NULL && i < d->n; i++)
        total += prog_saved_size(d->progs[i]);
    char *at = total == 0 ? NULL : malloc(total);
    if (total != 0 && at == NULL)
        err = _ENOMEM;
    if (at != NULL) {
        *data = at;
        *size = total;
        for (unsigned i = 0; i < d->n; i++)
            at = prog_save(at, d->progs[i], d->flags);
    }
    unlock(&progs_lock);
    return err;
}

int cgroup_devices_restore(struct cgroup *cg, const char *data, size_t size) {
    cgroup_devices_drop(cg);
    while (size != 0) {
        unsigned flags;
        struct bpf_prog *prog = prog_restore(&data, &size, &flags);
        if (IS_ERR(prog))
            return PTR_ERR(prog);
        lock(&progs_lock, 0);
        struct cgroup_devices **slot = cgroup_devices_slot(cg);
        if (*slot == NULL)
            *slot = calloc(1, sizeof(**slot));
        bool room = *slot != NULL && (*slot)->n < CGROUP_PROGS_MAX;
        if (room) {
            (*slot)->flags = flags;
            (*slot)->progs[(*slot)->n++] = prog;
            atomic_fetch_add(&attached, 1);
        } else {
            prog_release_locked(prog);
        }
        unlock(&progs_lock);
        if (!room)
            return _ENOMEM;
    }
    return 0;
}

bool bpf_prog_fd_is(struct fd *fd) {
    return fd->ops == &prog_fd_ops;
}

void *bpf_prog_ckpt_describe(struct fd *fd, size_t *len) {
    const struct bpf_prog *prog = fd->data;
    *len = prog_saved_size(prog);
    char *data = malloc(*len);
    if (data != NULL)
        prog_save(data, prog, 0);
    return data;
}

struct fd *bpf_prog_ckpt_new(const void *block, size_t len) {
    const char *data = block;
    unsigned flags;
    struct bpf_prog *prog = prog_restore(&data, &len, &flags);
    if (IS_ERR(prog))
        return ERR_PTR(PTR_ERR(prog));
    struct fd *fd = adhoc_fd_create(&prog_fd_ops);
    if (fd == NULL) {
        prog_release(prog);
        return ERR_PTR(_ENOMEM);
    }
    fd->data = prog;
    return fd;
}
