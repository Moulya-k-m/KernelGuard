# KernelGuard

### eBPF-Powered Runtime Security Sandbox

KernelGuard is a Linux-based runtime security sandbox designed to monitor and protect untrusted Python programs using **eBPF (Extended Berkeley Packet Filter)** technology.

Unlike traditional Python-level sandboxing, KernelGuard uses Linux kernel-level monitoring to detect suspicious system calls and prevent unauthorized operations.

### Key Features
- Kernel-level system call monitoring using eBPF.
- Process-specific monitoring using PID filtering.
- Network connection monitoring.
- File access and write activity tracking.
- Policy-based security enforcement.
- Command-line interface for secure script execution.

### Technology Stack
- Python
- C
- Linux eBPF
- BCC (BPF Compiler Collection)
- Linux cgroups
- JSON
- Rich and argparse

### Objective
To develop a lightweight and efficient runtime security tool that detects and blocks potentially malicious activities performed by untrusted Python processes.

### Platform
Linux (Ubuntu recommended)

### Project Status
🚧 **Under Development**

### License
MIT License
