#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

SEC("lsm/file_open")
int BPF_PROG(file_guard, struct file *file, int ret)
{
    if (ret != 0)
        return ret;

    char path[256] = {};
    const char blocked[] = "/tmp/kg_blocked.txt";

    long len = bpf_d_path((struct path *)&file->f_path, path, sizeof(path));

    if (len < 0)
        return 0;

    if (len == sizeof(blocked) &&
        __builtin_memcmp(path, blocked, sizeof(blocked)) == 0)
        return -13;

    return 0;
}
