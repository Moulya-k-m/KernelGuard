#include <stdio.h>
#include <unistd.h>
#include <bpf/libbpf.h>

int main(void)
{
    struct bpf_object *obj = bpf_object__open_file("file_guard.bpf.o", NULL);
    if (libbpf_get_error(obj)) {
        fprintf(stderr, "Open failed\n");
        return 1;
    }

    if (bpf_object__load(obj)) {
        fprintf(stderr, "Load failed\n");
        return 1;
    }

    struct bpf_program *prog =
        bpf_object__find_program_by_name(obj, "file_guard");

    struct bpf_link *link = bpf_program__attach_lsm(prog);
    if (libbpf_get_error(link)) {
        fprintf(stderr, "LSM attach failed\n");
        return 1;
    }

    printf("LSM attached. Press Ctrl+C to stop.\n");
    while (1)
        pause();
}
