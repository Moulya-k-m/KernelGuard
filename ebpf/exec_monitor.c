#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct exec_event {
    u32 pid;
    u32 uid;
    char comm[TASK_COMM_LEN];
    char filename[256];
};

BPF_PERF_OUTPUT(events);

/* PID filter: 0 means monitor all processes */
BPF_ARRAY(config, u32, 1);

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
