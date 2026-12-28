# Day 7 - KernelGuard Security Policy Engine

## Overview

Day 7 introduces a configurable security policy engine to KernelGuard.

The policy engine evaluates process execution, IPv4 network connections, and file-write events against predefined security rules.

## Features Implemented

- Configurable security policies using JSON.
- Process execution policy evaluation.
- Network destination port policy evaluation.
- Sensitive file path policy evaluation.
- Large file-write detection.
- ALLOW and DENY policy decisions.
- Integration with the existing eBPF monitoring controller.
- Automated policy unit tests.

## Architecture

1. eBPF monitors kernel events.
2. Events are forwarded to the Python monitoring controller.
3. The policy engine evaluates each event.
4. A matching security rule determines the decision.
5. The controller reports the decision and matching rule.

## Security Policies

| Event | Policy |
|---|---|
| Process | Block configured untrusted executable |
| Network | Block configured destination port |
| File | Deny configured sensitive paths |
| File | Deny writes exceeding configured size |

## Testing

Policy engine tests cover:

- Allowed and denied process events.
- Allowed and denied network events.
- Sensitive file path detection.
- Large write detection.
- Unsupported event handling.

## Important Limitation

The current implementation performs userspace policy evaluation and reports ALLOW/DENY decisions.

It does not yet enforce these decisions at the kernel level or prevent the corresponding operations.

## Technologies

- Python
- eBPF
- BCC
- Linux kernel tracing
- JSON
- unittest
