// The controllers AOK advertised without files: pids, cpu, io, memory.high,
// memory.low, memory.min, and the PSI pressure files including /proc/pressure.
// Values cpu.max/io.max cannot enforce are reported but never claimed to act.
#include "cgroup_common.h"

int main(void) {
    if (!cgroup_setup("cgroup_controllers"))
        return 0;
    const char *expect[] = {
        "me/pids.max", "me/pids.current", "me/pids.events",
        "me/memory.high", "me/memory.low", "me/memory.min", "me/memory.pressure",
        "me/cpu.max", "me/cpu.weight", "me/cpu.weight.nice", "me/cpu.stat", "me/cpu.pressure",
        "me/io.max", "me/io.weight", "me/io.stat", "me/io.pressure",
        "memory.max", "memory.current", "memory.stat", "memory.pressure",
        "pids.max", "cpu.max", "io.max",
        "/proc/pressure/cpu", "/proc/pressure/memory", "/proc/pressure/io",
        NULL,
    };
    for (unsigned i = 0; expect[i] != NULL; i++) {
        const char *path = expect[i][0] == '/' ? expect[i] : in_base(expect[i]);
        check(access(path, F_OK) == 0, "%s exists", expect[i]);
    }
    reads("me/memory.high", "max\n");
    puts_to("me/memory.high", "16M", 0);
    reads("me/memory.high", "16777216\n");
    puts_to("me/memory.high", "max", 0);
    reads("me/memory.low", "0\n");
    puts_to("me/memory.low", "1M", 0);
    puts_to("me/memory.min", "512K", 0);
    check(strstr(get("me/memory.stat"), "inactive_file 0") != NULL, "memory.stat has the full key set");
    check(strstr(get("me/memory.pressure"), "some avg10=") != NULL, "memory.pressure has a some line");
    check(strstr(get("me/memory.pressure"), "full avg10=") != NULL, "memory.pressure has a full line");
    check(strstr(get("me/cpu.pressure"), "some avg10=") != NULL, "cpu.pressure has a some line");
    check(strstr(get("me/cpu.pressure"), "full ") == NULL, "cpu.pressure has no full line");

    reads("me/cpu.max", "max 100000\n");
    puts_to("me/cpu.max", "50000 100000", 0);
    reads("me/cpu.max", "50000 100000\n");
    puts_to("me/cpu.max", "50000 999", EINVAL);
    reads("me/cpu.weight", "100\n");
    puts_to("me/cpu.weight", "1000", 0);
    check(atol(get("me/cpu.weight.nice")) < 0, "cpu.weight.nice tracks cpu.weight");
    check(strstr(get("me/cpu.stat"), "usage_usec ") != NULL, "cpu.stat has usage_usec");
    reads("me/io.weight", "100\n");
    puts_to("me/io.weight", "500", 0);
    puts_to("me/io.max", "8:0 rbps=1048576", 0);
    check(strstr(get("me/io.max"), "8:0 rbps=1048576") != NULL, "io.max round-trips");
    puts_to("me/io.max", "garbage", EINVAL);

    cgroup_teardown();
    return failures_total != 0;
}
