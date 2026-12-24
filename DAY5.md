# Day 5 - Network Connection Monitoring

## Objective
Extend KernelGuard to monitor outgoing IPv4 TCP connection attempts alongside process execution events.

## Implementation

### 1. eBPF Network Monitoring
- Added a network event structure containing PID, UID, process name, destination IPv4 address, and destination port.
- Added a kprobe on `tcp_v4_connect` to observe outgoing IPv4 TCP connection attempts.
- Reused the existing PID filter for network events.
- Added a separate BPF perf event output for network events.

### 2. Python Integration
- Added a matching NetworkEvent ctypes structure.
- Implemented IPv4 address and port formatting.
- Registered separate handlers for process and network events.
- Preserved existing process execution monitoring.

### 3. Testing
- Added tests for network event structure and formatting.
- Verified existing PID validation and process event functionality.
- Python compilation completed successfully.
- All 12 unit tests passed.

## Environment Limitation
Live eBPF compilation and kernel loading were not verified because BCC and the required compiler tools were unavailable in the development environment.

## Result
KernelGuard now includes implementation support for process execution monitoring and outgoing IPv4 TCP connection-attempt monitoring.
