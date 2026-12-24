#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <net/sock.h>

/* Process execution event */
struct exec_event {
    u32 pid;
    u32 uid;
    char comm[TASK_COMM_LEN];
    char filename[256];
};

/* Network connection event */
struct network_event {
    u32 pid;
    u32 uid;
    char comm[TASK_COMM_LEN];
    u32 daddr;
    u16 dport;
};

BPF_PERF_OUTPUT(events);
BPF_PERF_OUTPUT(network_events);

/* PID filter: 0 means monitor all processes */
BPF_ARRAY(config, u32, 1);

/* Existing process execution monitoring */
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

/* Outgoing IPv4 TCP connection monitoring */
int kprobe__tcp_v4_connect(struct pt_regs *ctx) {
    struct network_event event = {};

    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);

    if (!sk)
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

    bpf_probe_read_kernel(
        &event.daddr,
        sizeof(event.daddr),
        &sk->__sk_common.skc_daddr
    );

    u16 destination_port = 0;

    bpf_probe_read_kernel(
        &destination_port,
        sizeof(destination_port),
        &sk->__sk_common.skc_dport
    );

    event.dport = bpf_ntohs(destination_port);

    network_events.perf_submit(
        ctx,
        &event,
        sizeof(event)
    );

    return 0;
}
