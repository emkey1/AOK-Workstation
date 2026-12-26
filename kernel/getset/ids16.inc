// Part of kernel/getset.c, which #includes it here: i386's first user and group
// calls, whose ids are 16 bits wide.
//
// Libcs moved to the 32-bit calls (199 to 216) in Linux 2.4, but the old numbers
// are still in the kernel and an old static program still uses them. An id that
// does not fit is shown as 65534, and 65535 is "leave it alone" as -1 is to the
// 32-bit calls. Measured on Linux 6.12: tests/manual/x86/i386_old_calls.c.

static uid_t_ id_from16(dword_t id) {
    word_t id16 = (word_t) id;
    return id16 == (word_t) -1 ? (uid_t_) -1 : id16;
}

word_t id_to16(uid_t_ id) {
    return id > UINT16_MAX ? USER_NS_OVERFLOW_ID : (word_t) id;
}

dword_t sys_getuid16(void) { return id_to16(sys_getuid32()); }
dword_t sys_geteuid16(void) { return id_to16(sys_geteuid32()); }
dword_t sys_getgid16(void) { return id_to16(sys_getgid32()); }
dword_t sys_getegid16(void) { return id_to16(sys_getegid32()); }

int_t sys_setuid16(dword_t uid) { return sys_setuid(id_from16(uid)); }
int_t sys_setgid16(dword_t gid) { return sys_setgid(id_from16(gid)); }
int_t sys_setreuid16(dword_t ruid, dword_t euid) {
    return sys_setreuid(id_from16(ruid), id_from16(euid));
}
int_t sys_setregid16(dword_t rgid, dword_t egid) {
    return sys_setregid(id_from16(rgid), id_from16(egid));
}
dword_t sys_setresuid16(dword_t ruid, dword_t euid, dword_t suid) {
    return sys_setresuid(id_from16(ruid), id_from16(euid), id_from16(suid));
}
dword_t sys_setresgid16(dword_t rgid, dword_t egid, dword_t sgid) {
    return sys_setresgid(id_from16(rgid), id_from16(egid), id_from16(sgid));
}
// (The old id these answer with is the whole one.)
uid_t_ sys_setfsuid16(dword_t uid) { return sys_setfsuid(id_from16(uid)); }
uid_t_ sys_setfsgid16(dword_t gid) { return sys_setfsgid(id_from16(gid)); }

static int_t put_ids16(const addr_t addrs[3], const uid_t_ ids[3]) {
    for (int i = 0; i < 3; i++) {
        word_t id16 = id_to16(ids[i]);
        if (user_put(addrs[i], id16))
            return _EFAULT;
    }
    return 0;
}

int_t sys_getresuid16(addr_t ruid_addr, addr_t euid_addr, addr_t suid_addr) {
    STRACE("getresuid16(%#x, %#x, %#x)", ruid_addr, euid_addr, suid_addr);
    return put_ids16((addr_t[]) {ruid_addr, euid_addr, suid_addr},
            (uid_t_[]) {current_uid_shown(current->uid), current_uid_shown(current->euid),
                current_uid_shown(current->suid)});
}

int_t sys_getresgid16(addr_t rgid_addr, addr_t egid_addr, addr_t sgid_addr) {
    STRACE("getresgid16(%#x, %#x, %#x)", rgid_addr, egid_addr, sgid_addr);
    return put_ids16((addr_t[]) {rgid_addr, egid_addr, sgid_addr},
            (uid_t_[]) {current_gid_shown(current->gid), current_gid_shown(current->egid),
                current_gid_shown(current->sgid)});
}

int_t sys_getgroups16(dword_t size, addr_t list) {
    STRACE("getgroups16(%d, %#x)", size, list);
    if ((int_t) size < 0)
        return _EINVAL;
    if (size == 0)
        return current->ngroups;
    if (size < current->ngroups)
        return _EINVAL;
    for (unsigned i = 0; i < current->ngroups; i++) {
        word_t id16 = id_to16(current_gid_shown(current->groups[i]));
        if (user_put(list + i * sizeof(id16), id16))
            return _EFAULT;
    }
    return current->ngroups;
}

int_t sys_setgroups16(dword_t size, addr_t list) {
    STRACE("setgroups16(%d, %#x)", size, list);
    int err = setgroups_check(size);
    if (err < 0)
        return err;
    uid_t_ *groups = NULL;
    if (size != 0 && (groups = malloc((size_t) size * sizeof(uid_t_))) == NULL)
        return _ENOMEM;
    for (unsigned i = 0; i < size; i++) {
        word_t id16;
        if (user_get(list + i * sizeof(id16), id16)) {
            free(groups);
            return _EFAULT;
        }
        groups[i] = id_from16(id16);
    }
    return setgroups_take(size, groups);
}

dword_t sys_chown16(addr_t path_addr, dword_t owner, dword_t group) {
    return sys_chown32(path_addr, id_from16(owner), id_from16(group));
}
dword_t sys_lchown16(addr_t path_addr, dword_t owner, dword_t group) {
    return sys_lchown(path_addr, id_from16(owner), id_from16(group));
}
dword_t sys_fchown16(fd_t f, dword_t owner, dword_t group) {
    return sys_fchown32(f, id_from16(owner), id_from16(group));
}
