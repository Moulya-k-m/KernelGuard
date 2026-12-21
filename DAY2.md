# KernelGuard - Day 2

## Objective
Develop the initial eBPF-based process execution monitoring component.

## Implementation
- Created the eBPF source directory.
- Defined a structured process execution event.
- Added a tracepoint for the execve system call.
- Captured process ID and user ID.
- Captured process command name and executed filename.
- Configured a BPF perf event output channel for event reporting.

## Next Steps
- Integrate the eBPF program with Python BCC.
- Load and validate the program on Linux.
- Test execution event collection.
- Implement PID-based filtering.
