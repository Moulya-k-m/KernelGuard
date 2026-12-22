import argparse
import ctypes
import os
import sys

try:
    from bcc import BPF
except ImportError:
    print("Error: BCC is not installed.")
    print("Install python3-bpfcc to run this monitor.")
    sys.exit(1)


class ExecEvent(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint),
        ("uid", ctypes.c_uint),
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 256),
    ]


def main():
    parser = argparse.ArgumentParser(
        description="KernelGuard process execution monitor"
    )
    parser.add_argument(
        "--pid", type=int, default=0,
        help="Monitor a specific PID (0 monitors all processes)"
    )
    args = parser.parse_args()

    if args.pid < 0:
        parser.error("PID cannot be negative")

    source = os.path.join(
        os.path.dirname(__file__),
        "ebpf",
        "exec_monitor.c"
    )

    print("[KernelGuard] Loading eBPF monitor...")

    bpf = BPF(src_file=source)

    bpf["config"][ctypes.c_int(0)] = ctypes.c_uint(args.pid)

    def handle_event(cpu, data, size):
        event = bpf["events"].event(data)

        comm = event.comm.decode(errors="replace")
        filename = event.filename.decode(errors="replace")

        print(
            f"PID: {event.pid:<8} "
            f"UID: {event.uid:<6} "
            f"COMMAND: {comm:<16} "
            f"FILE: {filename}"
        )

    bpf["events"].open_perf_buffer(handle_event)

    mode = "ALL PROCESSES" if args.pid == 0 else f"PID {args.pid}"

    print(f"[KernelGuard] Monitoring: {mode}")
    print("[KernelGuard] Press Ctrl+C to stop.\n")

    try:
        while True:
            bpf.perf_buffer_poll()
    except KeyboardInterrupt:
        print("\n[KernelGuard] Monitoring stopped.")


if __name__ == "__main__":
    main()
