# KernelGuard - Day 3

## Objective
Integrate eBPF process execution monitoring with a Python BCC controller.

## Implementation

### Python BCC Controller
- Created monitor.py.
- Loads the eBPF program using BCC.
- Receives events through a perf event buffer.
- Displays process execution information.

### Process Monitoring
Captures:
- Process ID
- User ID
- Command name
- Executable filename

### PID Filtering
- Added a BPF array configuration map.
- PID 0 monitors all processes.
- A specified PID filters events for that process.

## Usage
- All processes: sudo python3 monitor.py
- Specific process: sudo python3 monitor.py --pid 1234

## Validation
- Python syntax validation: pending.
- BCC compilation: pending.
- Kernel attachment: pending.
- Live event testing: pending.

## Outcome
Implemented the Python controller and configurable PID filtering.
Runtime validation requires a compatible Linux BCC environment.
