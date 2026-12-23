# KernelGuard - Day 4

## Objective

Improve the reliability, modularity and testability of the
Python-based eBPF process execution monitoring controller.

## 1. Controller Improvements

Updated monitor.py with:

- Lazy BCC imports to allow Python-side testing without BCC.
- Dedicated event decoding functionality.
- Reusable execution event formatting.
- Improved PID argument validation.
- eBPF source file existence validation.
- Error handling for BPF initialization.
- Error handling for event processing.
- Graceful handling of keyboard interruption.

## 2. Execution Event Processing

The controller processes execution events containing:

- Process ID (PID)
- User ID (UID)
- Command name
- Executable filename

Event fields are decoded safely, including invalid UTF-8 data.

## 3. PID Validation

Implemented validation for process identifiers.

- PID 0: Monitor all processes.
- Positive PID: Monitor the specified process.
- Negative PID: Rejected.
- Non-numeric PID: Rejected.

## 4. Automated Testing

Created tests/test_monitor.py using Python unittest.

Validated:

- Event field decoding.
- Empty event fields.
- Invalid UTF-8 handling.
- Event formatting.
- Valid PID handling.
- Zero PID handling.
- Negative PID rejection.
- Invalid PID rejection.
- eBPF source path resolution.
- eBPF source file existence.

## 5. Test Results

Command:

python3 -m unittest discover -s tests -v

Result:

10 tests passed.
0 failures.
0 errors.

Python syntax validation:

python3 -m py_compile monitor.py tests/test_monitor.py

Result: Passed.

## 6. Environment Limitations

The current WSL environment does not have:

- Clang
- bpftool
- Python BCC

Therefore, BCC compilation, kernel attachment and live
eBPF event monitoring have not yet been validated.

The missing BCC dependency is handled gracefully by the
Python controller.

## 7. Outcome

Improved the Python monitoring controller and established
an automated test suite for independent validation.

Kernel-level runtime validation remains pending until a
compatible BCC and eBPF development environment is available.
