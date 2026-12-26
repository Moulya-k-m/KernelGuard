
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

/* Process execution event */
struct exec_event {
    u32 pid;
    u32 uid;
    char comm[TASK_COMM_LEN];
    char filename[256];
};

/* IPv4 connection event */
struct network_event {
    u32 pid;
    u32 uid;
    char comm[TASK_COMM_LEN];
    u32 daddr;
    u16 dport;
};

/* Minimal userspace sockaddr_in layout */
struct user_sockaddr_in {
    u16 family;
    u16 port;
    u32 addr;
    u8 zero[8];
};

BPF_PERF_OUTPUT(events);
BPF_PERF_OUTPUT(network_events);

/* PID filter: 0 monitors all processes */
BPF_ARRAY(config, u32, 1);

/* Process execution monitoring */
TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct exec_event event = {};

    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.uid = (u32)bpf_get_current_uid_gid();

    u32 zero = 0;
    u32 *target_pid = config.lookup(&zero);

    if (target_pid && *target_pid != 0 &&
        event.pid != *target_pid) {
        return 0;
    }

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    bpf_probe_read_user_str(
        &event.filename,
        sizeof(event.filename),
        args->filename
    );

    events.perf_submit(args, &event, sizeof(event));

    return 0;
}

/* IPv4 connection monitoring */
TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    struct network_event event = {};
    struct user_sockaddr_in address = {};

    if (!args->uservaddr)
        return 0;

    if (args->addrlen < sizeof(address))
        return 0;

    if (bpf_probe_read_user(
        &address,
        sizeof(address),
        args->uservaddr
    ) < 0) {
        return 0;
    }

    /* AF_INET = 2 */
    if (address.family != 2)
        return 0;

    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.uid = (u32)bpf_get_current_uid_gid();

    u32 zero = 0;
    u32 *target_pid = config.lookup(&zero);

    if (target_pid && *target_pid != 0 &&
        event.pid != *target_pid) {
        return 0;
    }

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    event.daddr = address.addr;
    event.dport = bpf_ntohs(address.port);

    network_events.perf_submit(
        args,
        &event,
        sizeof(event)
    );

    return 0;
}
