# Day 5 - Network Connection Monitoring

## Objective
Extend KernelGuard to monitor outgoing IPv4 socket connection attempts alongside process execution events.

## Implementation

### 1. eBPF Network Monitoring
- Added a network event structure containing PID, UID, process name, destination IPv4 address, and destination port.
- Implemented monitoring using the `sys_enter_connect` syscall tracepoint.
- Captured IPv4 socket connection attempts by reading the user-space socket address.
- Reused the existing PID filter for network events.
- Added a separate BPF perf event output for network events.

### 2. Python Integration
- Added a matching NetworkEvent ctypes structure.
- Implemented IPv4 address and destination port formatting.
- Registered separate handlers for process execution and network events.
- Preserved existing process execution monitoring.

### 3. Testing and Verification
- Verified Python syntax using `python3 -m py_compile monitor.py`.
- Verified eBPF compilation and loading through BCC.
- Confirmed that process execution events were captured.
- Tested live network monitoring using `curl https://example.com`.
- Successfully captured IPv4 connection events, including DNS and HTTPS destinations.
- Verified code formatting using `git diff --check`.

## Environment
- Ubuntu running under WSL2.
- BCC 0.35.0.
- Clang 21.1.8.
- WSL2 Linux kernel 6.18.58.1.

## Current Limitations
- Network monitoring currently handles IPv4 socket connection attempts only.
- The connect syscall event does not guarantee that the connection was successfully established.
- The implementation does not inspect packet payloads or monitor incoming traffic.

## Result
KernelGuard now supports live eBPF-based process execution monitoring and IPv4 socket connection-attempt monitoring, with Python-based event handling and PID filtering.
