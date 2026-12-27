
import argparse
import ctypes
import os
import socket
import struct
import sys


class ExecEvent(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint),
        ("uid", ctypes.c_uint),
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 256),
    ]


class NetworkEvent(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint),
        ("uid", ctypes.c_uint),
        ("comm", ctypes.c_char * 16),
        ("daddr", ctypes.c_uint),
        ("dport", ctypes.c_ushort),
    ]


class FileEvent(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint),
        ("uid", ctypes.c_uint),
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 256),
        ("bytes_requested", ctypes.c_uint64),
    ]


def decode_field(value):
    """Safely decode a null-terminated event field."""
    if isinstance(value, bytes):
        return value.split(b"\0", 1)[0].decode(
            "utf-8", errors="replace"
        )
    return str(value)


def format_event(event):
    """Format a process execution event."""
    comm = decode_field(event.comm)
    filename = decode_field(event.filename)

    return (
        f"PID: {event.pid:<8} "
        f"UID: {event.uid:<6} "
        f"COMMAND: {comm:<16} "
        f"FILE: {filename}"
    )


def format_network_event(event):
    """Format an outgoing IPv4 connection event."""
    comm = decode_field(event.comm)

    ip_address = socket.inet_ntop(
        socket.AF_INET,
        struct.pack("=I", event.daddr)
    )

    return (
        f"[NETWORK] PID: {event.pid:<8} "
        f"UID: {event.uid:<6} "
        f"COMMAND: {comm:<16} "
        f"DESTINATION: {ip_address}:{event.dport}"
    )


def format_file_event(event):
    """Format a file-write event."""
    comm = decode_field(event.comm)
    filename = decode_field(event.filename)

    return (
        f"[FILE WRITE] PID: {event.pid:<8} "
        f"UID: {event.uid:<6} "
        f"COMMAND: {comm:<16} "
        f"FILE: {filename:<30} "
        f"BYTES: {event.bytes_requested}"
    )


def parse_pid(value):
    """Accept zero or positive process IDs."""
    try:
        pid = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "PID must be an integer"
        )

    if pid < 0:
        raise argparse.ArgumentTypeError(
            "PID cannot be negative"
        )

    return pid


def get_source_path():
    return os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "ebpf",
        "exec_monitor.c"
    )


def main():
    parser = argparse.ArgumentParser(
        description="KernelGuard runtime security monitor"
    )

    parser.add_argument(
        "--pid",
        type=parse_pid,
        default=0,
        help="Monitor a specific PID (0 monitors all processes)"
    )

    args = parser.parse_args()
    source = get_source_path()

    if not os.path.isfile(source):
        print(f"[ERROR] eBPF source file not found: {source}")
        return 1

    try:
        from bcc import BPF
    except ImportError:
        print("[ERROR] BCC is not installed.")
        print("Install python3-bpfcc to run the monitor.")
        return 1

    print("[KernelGuard] Loading eBPF monitor...")

    try:
        bpf = BPF(src_file=source)
        bpf.attach_kprobe(
    event="vfs_write",
    fn_name="trace_vfs_write"
)

        bpf["config"][ctypes.c_int(0)] = ctypes.c_uint(args.pid)

        def handle_exec_event(cpu, data, size):
            try:
                event = bpf["events"].event(data)
                print(format_event(event))
            except Exception as error:
                print(f"[ERROR] Execution event: {error}")

        def handle_network_event(cpu, data, size):
            try:
                event = bpf["network_events"].event(data)
                print(format_network_event(event))
            except Exception as error:
                print(f"[ERROR] Network event: {error}")

        def handle_file_event(cpu, data, size):
            try:
                event = bpf["file_events"].event(data)
                print(format_file_event(event))
            except Exception as error:
                print(f"[ERROR] File event: {error}")

        bpf["events"].open_perf_buffer(handle_exec_event)
        bpf["network_events"].open_perf_buffer(
            handle_network_event
        )
        bpf["file_events"].open_perf_buffer(
            handle_file_event
        )

    except Exception as error:
        print(f"[ERROR] Failed to initialize eBPF monitor: {error}")
        return 1

    mode = "ALL PROCESSES" if args.pid == 0 else f"PID {args.pid}"

    print(f"[KernelGuard] Monitoring: {mode}")
    print("[KernelGuard] Process execution monitoring: ENABLED")
    print("[KernelGuard] IPv4 connection monitoring: ENABLED")
    print("[KernelGuard] File write monitoring: ENABLED")
    print("[KernelGuard] Press Ctrl+C to stop.\n")

    try:
        while True:
            bpf.perf_buffer_poll()

    except KeyboardInterrupt:
        print("\n[KernelGuard] Monitoring stopped.")

    except Exception as error:
        print(f"\n[ERROR] Monitoring failed: {error}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
