#include <string.h>
#include "kernel/user_ns.h"
#include "kernel/pid_ns.h"
#include "kernel/calls.h"
#include "kernel/seccomp.h"
#include "jit/jit.h"

#define PRCTL_SET_PDEATHSIG_ 1
#define PRCTL_GET_PDEATHSIG_ 2
#define PRCTL_GET_DUMPABLE_ 3
#define PRCTL_SET_DUMPABLE_ 4
#define PRCTL_GET_KEEPCAPS_ 7
#define PRCTL_SET_KEEPCAPS_ 8
#define PRCTL_SET_NAME_ 15
#define PRCTL_GET_NAME_ 16
#define PRCTL_GET_SECCOMP_ 21
#define PRCTL_SET_SECCOMP_ 22
#define PRCTL_CAPBSET_READ_ 23
#define PRCTL_CAPBSET_DROP_ 24
#define PRCTL_GET_SECUREBITS_ 27
#define PRCTL_SCHED_CORE_ 62
#define PRCTL_SET_SECUREBITS_ 28
#define PRCTL_GET_TIMING_ 13
#define PRCTL_SET_TIMING_ 14
#define PRCTL_SET_TIMERSLACK_ 29
#define PRCTL_GET_TID_ADDRESS_ 40
#define PRCTL_SET_THP_DISABLE_ 41
#define PRCTL_GET_THP_DISABLE_ 42
#define PRCTL_GET_TIMERSLACK_ 30
#define PRCTL_GET_TSC_ 25
#define PRCTL_SET_TSC_ 26
#define PRCTL_TSC_ENABLE_ 1
#define PRCTL_SET_IO_FLUSHER_ 57
#define PRCTL_GET_IO_FLUSHER_ 58
#define PRCTL_SET_MDWE_ 65
#define PRCTL_GET_MDWE_ 66
#define PRCTL_SET_MM_ 35
#define PRCTL_SET_CHILD_SUBREAPER_ 36
#define PRCTL_GET_CHILD_SUBREAPER_ 37
#define PRCTL_SET_NO_NEW_PRIVS_ 38
#define PRCTL_GET_NO_NEW_PRIVS_ 39
#define PRCTL_CAP_AMBIENT_ 47

#define PRCTL_CAP_AMBIENT_IS_SET_ 1
#define PRCTL_CAP_AMBIENT_RAISE_ 2
#define PRCTL_CAP_AMBIENT_LOWER_ 3
#define PRCTL_CAP_AMBIENT_CLEAR_ALL_ 4

#define PRCTL_SET_MM_ARG_START_ 8
#define PRCTL_SET_MM_ARG_END_ 9
#define PRCTL_SET_MM_ENV_START_ 10
#define PRCTL_SET_MM_ENV_END_ 11
#define PRCTL_SET_MM_AUXV_ 12
#define PRCTL_SET_MM_MAP_ 14
#define PRCTL_SET_MM_MAP_SIZE_ 15
// vm.mmap_min_addr, as fs/proc/sys.c reports it and emu/memory.c enforces it.
#define PRCTL_MMAP_MIN_ADDR_ 65536

#define PRCTL_DEFAULT_TIMERSLACK_NS_ 50000


#define ARCH_SET_GS_ 0x1001
#define ARCH_SET_FS_ 0x1002
#define ARCH_GET_FS_ 0x1003
#define ARCH_GET_GS_ 0x1004
#define ARCH_GET_CPUID_ 0x1011
#define ARCH_SET_CPUID_ 0x1012
// Linux's TASK_SIZE_MAX under 4-level paging: the 47-bit user half less its
// top page. ARCH_SET_FS and ARCH_SET_GS refuse a base at or above it (EPERM).
#define AMD64_TASK_SIZE_MAX_ ((((qword_t) 1) << 47) - PAGE_SIZE)

// Linux's cap_valid: a capability this kernel has, which is what
// /proc/sys/kernel/cap_last_cap says. libcap finds the number by probing
// PR_CAPBSET_READ upward until EINVAL when it cannot read that file, so the two
// must agree -- answering 0 for every bit up to 63 claimed 64 capabilities.
static bool prctl_cap_valid(uint_t cap) {
    return cap <= CAP_LAST_CAP_;
}

static bool prctl_cap_test(const dword_t caps[2], uint_t cap) {
    if (!prctl_cap_valid(cap))
        return false;
    return (caps[cap / 32] & (1u << (cap % 32))) != 0;
}

// riscv64 V control, as Linux's riscv_v_vstate_ctrl_*: off (1), on (2) or
// the default (0, which is on: abi.riscv_v_default_allow's usual 1)
#define RV_V_CTRL_OFF 1
#define RV_V_CTRL_ON 2
#define RV_V_CTRL_INHERIT (1 << 4)
#define RV_V_CTRL_MASK 0x1f
static dword_t riscv64_v_ctrl_get(struct task *task) {
    dword_t c = task->riscv64_v_ctrl;
    if ((c & 3) == 0)
        c |= RV_V_CTRL_ON;
    return c & RV_V_CTRL_MASK;
}
static int_t riscv64_v_ctrl_set(struct task *task, uint_t arg) {
    if (arg & ~RV_V_CTRL_MASK)
        return _EINVAL;
    dword_t cur = riscv64_v_ctrl_get(task) & 3, want = arg & 3, next = (arg >> 2) & 3;
    if (want == 3 || next == 3)
        return _EINVAL;
    if (want == RV_V_CTRL_OFF && cur != RV_V_CTRL_OFF)
        return _EPERM; // Linux will not turn V off under a running program
    if (want == RV_V_CTRL_ON && cur == RV_V_CTRL_OFF) {
        // on again: blocks translated while it was off trap every vector
        // instruction (gen_riscv64_vector), so drop them
        struct jit *jit = task->mem != NULL ? task->mem->mmu.jit : NULL;
        if (jit != NULL)
            jit_invalidate_all(jit);
        cur = RV_V_CTRL_ON;
    }
    task->riscv64_v_ctrl = cur | next << 2 | (arg & RV_V_CTRL_INHERIT);
    return 0;
}
// at exec: the next setting (or the default) becomes the current one, and
// is forgotten unless inherited
void riscv64_v_ctrl_exec(struct task *task) {
    dword_t c = task->riscv64_v_ctrl, next = (c >> 2) & 3, inherit = c & RV_V_CTRL_INHERIT;
    dword_t cur = next == 0 ? RV_V_CTRL_ON : next;
    task->riscv64_v_ctrl = cur | (inherit ? next << 2 : 0) | inherit;
}

uint64_t task_timer_slack(const struct task *task) {
    return task->timer_slack != 0 ? task->timer_slack : PRCTL_DEFAULT_TIMERSLACK_NS_;
}
void task_set_timer_slack(struct task *task, uint64_t slack) {
    task->timer_slack = slack != 0 ? slack : task->default_timer_slack;
}

// Nothing to hang up: a login starts on a terminal nobody else has. But only
// who could is told that it was done.
int_t sys_vhangup(void) {
    return current_capable(CAP_SYS_TTY_CONFIG_) ? 0 : _EPERM;
}

int_t sys_prctl_guest(dword_t option, qword_t arg2, qword_t arg3, qword_t arg4, qword_t arg5) {
    switch (option) {
        case PRCTL_SET_PDEATHSIG_:
            // Linux's valid_signal(): 0 clears it, 1 to 64 are signals, and
            // anything else is EINVAL. It was stored unchecked, and do_exit
            // now sends it -- a number past the last signal would index past
            // every table the send reads.
            if (arg2 >= NUM_SIGS)
                return _EINVAL;
            current->pdeath_signal = (dword_t) arg2;
            return 0;
        case PRCTL_GET_PDEATHSIG_:
            if (user_put((guest_addr_t) arg2, current->pdeath_signal))
                return _EFAULT;
            return 0;
        case PRCTL_GET_DUMPABLE_:
            return atomic_load(&current->group->undumpable) ? 0 : 1;
        case PRCTL_SET_DUMPABLE_:
            // SUID_DUMP_DISABLE or SUID_DUMP_USER; SUID_DUMP_ROOT (2) is a
            // sysctl's setting, never prctl's. It was accepted and forgotten,
            // so ssh-agent and sshd, which set 0 to keep their keys from
            // being read out by the user's other processes, were readable
            // through /proc/<pid>/mem and ptrace all along.
            if (arg2 > 1)
                return _EINVAL;
            atomic_store(&current->group->undumpable, arg2 == 0);
            return 0;
        case PRCTL_GET_KEEPCAPS_:
            return current->keepcaps ? 1 : 0;
        case PRCTL_SET_KEEPCAPS_:
            if (arg2 > 1)
                return _EINVAL;
            if (current->securebits & SECBIT_KEEP_CAPS_LOCKED_)
                return _EPERM;
            current->keepcaps = arg2 != 0;
            return 0;
        case PRCTL_GET_NAME_: {
            char name[16] = {};
            lock(&current->general_lock, 0);
            strncpy(name, current->comm, sizeof(name) - 1);
            unlock(&current->general_lock);
            if (user_write((guest_addr_t) arg2, name, sizeof(name)))
                return _EFAULT;
            return 0;
        }
        case PRCTL_GET_SECCOMP_:
            return seccomp_prctl_get();
        case PRCTL_SET_SECCOMP_:
            // Real now (kernel/seccomp.c). This used to answer 0 and do
            // nothing, so every sandbox that asked -- OpenSSH's pre-auth
            // child, apt's methods, man-db's helpers -- believed it was
            // confined and was not.
            return seccomp_prctl_set(arg2, (guest_addr_t) arg3);
        case PRCTL_SET_NAME_: {
            char name[16];
            if (user_read_string((guest_addr_t) arg2, name, sizeof(name) - 1)) {
                // user_read_string fails both on a fault AND on a string that
                // does not fit. Linux TRUNCATES here rather than failing -- the
                // comm field is 16 bytes and prctl(2) says so -- and AOK was
                // dropping the update with EFAULT for any name of 15+ chars,
                // which is an ordinary length for a thread name. Retry as a
                // fixed-size read: if those 15 bytes are readable the name was
                // merely long; if they are not, this is a real fault.
                if (user_read((guest_addr_t) arg2, name, sizeof(name) - 1))
                    return _EFAULT;
            }
            name[sizeof(name) - 1] = '\0';
            STRACE("prctl(PRCTL_SET_NAME, \"%s\")", name);
            lock(&current->general_lock, 0);
            strncpy(current->comm, name, sizeof(current->comm));
            unlock(&current->general_lock);
            return 0;
        }
        case PRCTL_CAPBSET_READ_:
            if (!prctl_cap_valid(arg2))
                return _EINVAL;
            return prctl_cap_test(current->cap_bounding, arg2) ? 1 : 0;
        case PRCTL_CAPBSET_DROP_:
            // A real bounding set now (struct task's cap_bounding), which exec
            // consults: a capability dropped here cannot come back from a
            // file's capabilities, or from root's re-grant at exec -- which is
            // what systemd's CapabilityBoundingSet=, pam_cap and capsh --drop
            // mean by it. Accepted-and-forgotten used to be the least bad
            // answer, because EINVAL aborted every such spawn ("Failed to drop
            // capabilities" for systemd-logind); now it does what it says.
            // CAP_SETPCAP first, then the number: Linux's cap_prctl_drop.
            if (!ns_capable(current_user_ns(), CAP_SETPCAP_))
                return _EPERM;
            if (!prctl_cap_valid(arg2))
                return _EINVAL;
            current->cap_bounding[arg2 / 32] &= ~(1u << (arg2 % 32));
            return 0;
        // Model exactly the SECBIT_KEEP_CAPS bit (1 << 4), mapping it onto
        // the same task->keepcaps flag PR_SET_KEEPCAPS uses -- on Linux the
        // two are literally the same bit. systemd's enforce_user() (every
        // service with User= plus AmbientCapabilities=/SecureBits=) arms
        // keep-caps ONLY via PR_SET_SECUREBITS before its setresuid;
        // accepting the call while dropping the bit meant the uid change
        // wiped the permitted set and the follow-up capset ("Failed to keep
        // CAP_SYS_ADMIN") EPERM'd, killing systemd-resolved at step USER.
        //
        // The other bits were accepted and dropped, from anyone. They are
        // what a sandbox sets to take uid 0's special treatment away --
        // NOROOT so that exec gives root no capabilities, NO_SETUID_FIXUP,
        // NO_CAP_AMBIENT_RAISE, and the locks that make each permanent -- and
        // a call that succeeds has to mean it. Now Linux's cap_task_prctl:
        // EPERM for a bit that is not one, for changing a locked bit or
        // clearing a lock, and without CAP_SETPCAP; the bits are kept, read
        // back, and acted on (exec_setid_plan, cap_emulate_setxuid, the
        // ambient raise below). Measured on 6.12 (tests/manual/
        // securebits_rules.c).
        case PRCTL_GET_SECUREBITS_:
            return current->securebits | (current->keepcaps ? SECBIT_KEEP_CAPS_ : 0);
        case PRCTL_SET_SECUREBITS_: {
            dword_t old = current->securebits | (current->keepcaps ? SECBIT_KEEP_CAPS_ : 0);
            if ((((old & SECBITS_LOCKS_) >> 1) & (old ^ arg2)) != 0 ||
                    (old & SECBITS_LOCKS_ & ~arg2) != 0 ||
                    (arg2 & ~(dword_t) SECBITS_ALL_) != 0 ||
                    !ns_capable(current_user_ns(), CAP_SETPCAP_))
                return _EPERM;
            current->keepcaps = (arg2 & SECBIT_KEEP_CAPS_) != 0;
            current->securebits = (unsigned char) (arg2 & ~(dword_t) SECBIT_KEEP_CAPS_);
            return 0;
        }
        case PRCTL_SCHED_CORE_:
            // Who may share a core with whom: ENODEV where no core runs two
            // threads, whatever is asked (6.18 on such a machine).
            return _ENODEV;
        case PRCTL_SET_TIMERSLACK_:
            // (Linux reads it as a signed long, and anything not above 0 is the
            // default.)
            task_set_timer_slack(current, (sqword_t) arg2 > 0 ? arg2 : 0);
            return 0;
        case PRCTL_GET_TIMERSLACK_: {
            uint64_t slack = task_timer_slack(current);
            return slack > INT32_MAX ? INT32_MAX : (int_t) slack;
        }
        // How CPU time is measured: only the one way.
        case PRCTL_GET_TIMING_:
            return 0;
        case PRCTL_SET_TIMING_:
            return arg2 == 0 ? 0 : _EINVAL;
        case PRCTL_SET_THP_DISABLE_:
            if (arg3 != 0 || arg4 != 0 || arg5 != 0)
                return _EINVAL;
            atomic_store(&current->group->thp_disabled, arg2 != 0);
            return 0;
        case PRCTL_GET_THP_DISABLE_:
            if (arg2 != 0 || arg3 != 0 || arg4 != 0 || arg5 != 0)
                return _EINVAL;
            return atomic_load(&current->group->thp_disabled);
        // Reading the cycle counter is allowed, and cannot be forbidden here.
        case PRCTL_GET_TSC_: {
            if (current->abi == GUEST_ABI_RISCV64 || current->abi == GUEST_ABI_PPC64)
                return _EINVAL;
            dword_t enabled = PRCTL_TSC_ENABLE_;
            return user_put((guest_addr_t) arg2, enabled) ? _EFAULT : 0;
        }
        case PRCTL_SET_TSC_:
            if (current->abi == GUEST_ABI_RISCV64 || current->abi == GUEST_ABI_PPC64)
                return _EINVAL;
            return arg2 == PRCTL_TSC_ENABLE_ ? 0 : _EINVAL;
        case PRCTL_SET_IO_FLUSHER_:
        case PRCTL_GET_IO_FLUSHER_:
            if (!current_capable(CAP_SYS_RESOURCE_))
                return _EPERM;
            if (arg3 != 0 || arg4 != 0 || arg5 != 0 || (option == PRCTL_GET_IO_FLUSHER_ ? arg2 != 0 : arg2 > 1))
                return _EINVAL;
            if (option == PRCTL_GET_IO_FLUSHER_)
                return current->io_flusher;
            current->io_flusher = arg2 != 0;
            return 0;
        case PRCTL_GET_MDWE_:
            if (arg2 != 0 || arg3 != 0 || arg4 != 0 || arg5 != 0)
                return _EINVAL;
            return (int_t) atomic_load(&current->mm->mdwe);
        case PRCTL_SET_MDWE_: {
            if (arg3 != 0 || arg4 != 0 || arg5 != 0 ||
                    (arg2 & ~(qword_t) (MDWE_REFUSE_EXEC_GAIN | MDWE_NO_INHERIT)) != 0 ||
                    arg2 == MDWE_NO_INHERIT)
                return _EINVAL;
            // Once said it stays said.
            unsigned before = 0;
            if (atomic_compare_exchange_strong(&current->mm->mdwe, &before, (unsigned) arg2) || before == arg2)
                return 0;
            return _EPERM;
        }
        case PRCTL_GET_TID_ADDRESS_: {
            guest_addr_t address = current->clear_tid;
            dword_t address32 = (dword_t) address;
            if (task_is_64bit(current) ? user_put((guest_addr_t) arg2, address) : user_put((guest_addr_t) arg2, address32))
                return _EFAULT;
            return 0;
        }
        case PRCTL_SET_MM_: {
            // kernel/sys.c's prctl_set_mm(), for the four fields AOK keeps
            // (the ranges /proc/<pid>/cmdline and environ read). Its argument
            // check comes BEFORE the capability check, so a stray arg4 or arg5
            // is EINVAL even unprivileged -- measured on 6.12.
            if (arg5 != 0 || (arg4 != 0 && arg2 != PRCTL_SET_MM_AUXV_ &&
                              arg2 != PRCTL_SET_MM_MAP_ && arg2 != PRCTL_SET_MM_MAP_SIZE_))
                return _EINVAL;
            if (!current_capable(CAP_SYS_RESOURCE_))
                return _EPERM;
            qword_t addr_max = guest_abi_user_addr_max(current->abi);
            if (arg3 >= addr_max || arg3 < PRCTL_MMAP_MIN_ADDR_)
                return _EINVAL;
            lock(&current->general_lock, 0);
            if (current->mm == NULL) {
                unlock(&current->general_lock);
                return _EINVAL;
            }
            guest_addr_t range[4] = {
                current->mm->argv_start, current->mm->argv_end,
                current->mm->env_start, current->mm->env_end,
            };
            switch (arg2) {
                case PRCTL_SET_MM_ARG_START_: range[0] = (guest_addr_t) arg3; break;
                case PRCTL_SET_MM_ARG_END_: range[1] = (guest_addr_t) arg3; break;
                case PRCTL_SET_MM_ENV_START_: range[2] = (guest_addr_t) arg3; break;
                case PRCTL_SET_MM_ENV_END_: range[3] = (guest_addr_t) arg3; break;
                default:
                    unlock(&current->general_lock);
                    return _EINVAL;
            }
            // validate_prctl_map_addr(): every field inside the address space,
            // and each start at or below its end with the new value in place --
            // which is why a caller moving a range upward has to set the end
            // first (systemd's rename_process() does exactly that dance). A
            // range was accepted inverted, and the /proc readers then saw an
            // arg_end below arg_start. Not modelled: the EFAULT for an address
            // with no mapping at or above it.
            bool valid = range[0] <= range[1] && range[2] <= range[3];
            for (int i = 0; i < 4; i++)
                if (range[i] >= addr_max || range[i] < PRCTL_MMAP_MIN_ADDR_)
                    valid = false;
            if (!valid) {
                unlock(&current->general_lock);
                return _EINVAL;
            }
            current->mm->argv_start = range[0];
            current->mm->argv_end = range[1];
            current->mm->env_start = range[2];
            current->mm->env_end = range[3];
            unlock(&current->general_lock);
            return 0;
        }
        case PRCTL_SET_CHILD_SUBREAPER_:
            if (arg2 > 1)
                return _EINVAL;
            // Was accepted and discarded, which is the worst of both: a
            // service manager set it, believed it, and then lost every
            // orphaned grandchild to init.
            lock(&current->group->lock, 0);
            current->group->child_subreaper = arg2 != 0;
            unlock(&current->group->lock);
            return 0;
        case PRCTL_GET_CHILD_SUBREAPER_: {
            lock(&current->group->lock, 0);
            dword_t value = current->group->child_subreaper ? 1 : 0;
            unlock(&current->group->lock);
            if (user_write((guest_addr_t) arg2, &value, sizeof(value)))
                return _EFAULT;
            return 0;
        }
        // Kept, and honoured by exec (exec_setid_plan). It was accepted and
        // forgotten, so GET said 0 to a sandbox that had just set it, and a
        // setuid-root binary run from inside one still made root. Linux's
        // argument rules, measured on 6.12: SET takes exactly (1, 0, 0, 0) --
        // a 0 is EINVAL too, there being no way to clear it -- and GET takes
        // (0, 0, 0, 0). Per thread: one created before the SET does not have
        // it, one created after does, and so do a fork and an exec.
        case PRCTL_SET_NO_NEW_PRIVS_:
            STRACE("prctl(PR_SET_NO_NEW_PRIVS, %#llx)", (unsigned long long) arg2);
            if (arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0)
                return _EINVAL;
            current->no_new_privs = true;
            return 0;
        case PRCTL_GET_NO_NEW_PRIVS_:
            if (arg2 != 0 || arg3 != 0 || arg4 != 0 || arg5 != 0)
                return _EINVAL;
            return current->no_new_privs ? 1 : 0;
        // A real ambient set (kernel/task.h cap_ambient), not a no-op:
        // ambient bits survive the root-to-nonroot uid transition into
        // permitted+effective (kernel/getset.c cap_emulate_setxuid), which
        // is what lets systemd's AmbientCapabilities= services (e.g.
        // systemd-resolved with CAP_NET_RAW/CAP_NET_BIND_SERVICE, plus the
        // CAP_SYS_ADMIN systemd itself raises for post-setuid seccomp
        // setup) re-assert those caps with capset after enforce_user's
        // setuid -- capset's permitted-subset check EPERM'd otherwise
        // ("Failed to keep CAP_SYS_ADMIN", exit 217/USER).
        case PRCTL_CAP_AMBIENT_:
            if ((arg4 | arg5) != 0 || (arg2 == PRCTL_CAP_AMBIENT_CLEAR_ALL_ && arg3 != 0))
                return _EINVAL;
            switch (arg2) {
                case PRCTL_CAP_AMBIENT_IS_SET_:
                    if (!prctl_cap_valid((uint_t) arg3))
                        return _EINVAL;
                    return prctl_cap_test(current->cap_ambient, (uint_t) arg3) ? 1 : 0;
                case PRCTL_CAP_AMBIENT_RAISE_:
                    if (!prctl_cap_valid((uint_t) arg3))
                        return _EINVAL;
                    // Linux requires the cap in both permitted and
                    // inheritable to raise it into the ambient set.
                    if (!prctl_cap_test(current->cap_permitted, (uint_t) arg3) ||
                            !prctl_cap_test(current->cap_inheritable, (uint_t) arg3) ||
                            (current->securebits & SECBIT_NO_CAP_AMBIENT_RAISE_))
                        return _EPERM;
                    current->cap_ambient[arg3 / 32] |= 1u << (arg3 % 32);
                    return 0;
                case PRCTL_CAP_AMBIENT_LOWER_:
                    if (!prctl_cap_valid((uint_t) arg3))
                        return _EINVAL;
                    current->cap_ambient[arg3 / 32] &= ~(1u << (arg3 % 32));
                    return 0;
                case PRCTL_CAP_AMBIENT_CLEAR_ALL_:
                    current->cap_ambient[0] = current->cap_ambient[1] = 0;
                    return 0;
                default:
                    return _EINVAL;
            }
        // powerpc's own: unaligned-access fixups, the FP exception mode and
        // the endianness. Each GET writes an unsigned int at arg2. Only what
        // is true here is accepted: AOK fixes up every unaligned access, and
        // the guest is little-endian. The FP exception modes are Linux's on a
        // CPU without SPE, and all but "disabled" are precise.
        case 5: case 6: case 11: case 12: case 19: case 20: {
            if (current->abi != GUEST_ABI_PPC64)
                return _EINVAL;
            if (option == 5 || option == 11 || option == 19) {
                dword_t value = option == 19 ? 1 /* PR_ENDIAN_LITTLE */ :
                    option == 11 ? current->cpu.ppc64_fpexc : 0;
                return user_put(arg2, value) ? _EFAULT : 0;
            }
            if (option == 6) // PR_SET_UNALIGN: 0, or PR_UNALIGN_NOPRINT
                return arg2 <= 1 ? 0 : _EINVAL;
            if (option == 12) { // PR_SET_FPEXC: PR_FP_EXC_DISABLED to _PRECISE
                if (arg2 > 3)
                    return _EINVAL;
                current->cpu.ppc64_fpexc = (byte_t) arg2;
                return 0;
            }
            return arg2 == 1 ? 0 : _EINVAL; // PR_SET_ENDIAN: PR_ENDIAN_LITTLE
        }
        case 69: // PR_RISCV_V_SET_CONTROL
        case 70: // PR_RISCV_V_GET_CONTROL
            if (current->abi != GUEST_ABI_RISCV64)
                return _EINVAL;
            return option == 70 ? (int_t) riscv64_v_ctrl_get(current) : riscv64_v_ctrl_set(current, arg2);
        default:
            STRACE("prctl(%#x)", option);
            return _EINVAL;
    }
}

int_t sys_prctl(dword_t option, uint_t arg2, uint_t arg3, uint_t arg4, uint_t arg5) {
    return sys_prctl_guest(option, arg2, arg3, arg4, arg5);
}

int_t sys_arch_prctl_guest(int_t code, guest_addr_t addr) {
    STRACE("arch_prctl(%#x, %#llx)", code, (unsigned long long) addr);
    // Whether CPUID may be used, on a CPU that cannot be told to refuse it (one
    // without cpuid_fault in /proc/cpuinfo): it may.
    if (code == ARCH_GET_CPUID_)
        return 1;
    if (code == ARCH_SET_CPUID_)
        return _ENODEV;
    if (!task_is_64bit(current))
        return _EINVAL;

    switch (code) {
        case ARCH_SET_FS_:
            // Linux writes the base and leaves the FS selector 0, whatever
            // `mov Sreg, r/m` had loaded.
            if (addr >= AMD64_TASK_SIZE_MAX_)
                return _EPERM;
            current->cpu.tls_ptr = addr;
            current->cpu.amd64_sreg[AMD64_SREG_FS] = 0;
            return 0;
        case ARCH_GET_FS_: {
            qword_t fs_base = current->cpu.tls_ptr;
            if (user_put(addr, fs_base))
                return _EFAULT;
            return 0;
        }
        case ARCH_SET_GS_:
            // The same for GS, whose base a 65 prefix adds.
            if (addr >= AMD64_TASK_SIZE_MAX_)
                return _EPERM;
            current->cpu.amd64_gs_base = addr;
            current->cpu.amd64_sreg[AMD64_SREG_GS] = 0;
            return 0;
        case ARCH_GET_GS_: {
            qword_t gs_base = current->cpu.amd64_gs_base;
            if (user_put(addr, gs_base))
                return _EFAULT;
            return 0;
        }
        default:
            return _EINVAL;
    }
}

int_t sys_arch_prctl(int_t code, addr_t addr) {
    return sys_arch_prctl_guest(code, addr);
}

#define REBOOT_MAGIC1 0xfee1dead
#define REBOOT_MAGIC2 672274793
#define REBOOT_MAGIC2A 85072278
#define REBOOT_MAGIC2B 369367448
#define REBOOT_MAGIC2C 537993216

#define REBOOT_CMD_CAD_OFF 0
#define REBOOT_CMD_CAD_ON 0x89abcdef
#define REBOOT_CMD_RESTART 0x01234567
#define REBOOT_CMD_HALT 0xcdef0123
#define REBOOT_CMD_POWER_OFF 0x4321fedc
#define REBOOT_CMD_RESTART2 0xa1b2c3d4

int_t sys_reboot(int_t magic, int_t magic2, int_t cmd) {
    STRACE("reboot(%#x, %d, %d)", magic, magic2, cmd);
    // Over the user namespace the caller's pid namespace belongs to: from in a
    // pid namespace it is that namespace this stops.
    struct pid_namespace *pid_ns = current_pid_ns();
    if (!ns_capable(pid_ns != NULL ? pid_ns->user_ns : NULL, CAP_SYS_BOOT_))
        return _EPERM;
    if (magic != (int) REBOOT_MAGIC1 ||
            (magic2 != REBOOT_MAGIC2 &&
             magic2 != REBOOT_MAGIC2A &&
             magic2 != REBOOT_MAGIC2B &&
             magic2 != REBOOT_MAGIC2C))
        return _EINVAL;

    switch ((uint32_t) cmd) {
        case REBOOT_CMD_CAD_ON:
        case REBOOT_CMD_CAD_OFF:
            return 0;
        // AOK cannot restart a machine, so a restart halts it like the other
        // two: the CLI exits and the app says the system has halted. These
        // used to fail with EPERM, and then the machine stopped only if init
        // gave up and exited, which busybox init does and sysvinit and
        // systemd never do (see halt_machine). From inside a child pid
        // namespace they stop that namespace instead, as on Linux.
        case REBOOT_CMD_RESTART:
        case REBOOT_CMD_RESTART2:
        case REBOOT_CMD_HALT:
        case REBOOT_CMD_POWER_OFF: {
            struct pid_namespace *ns = current_pid_ns();
            if (ns != NULL)
                reboot_pid_ns(ns);
            halt_machine(0);
            return 0;
        }
        default:
            return _EPERM;
    }
}
