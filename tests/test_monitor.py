
import unittest
import ctypes
import os

from monitor import (
    ExecEvent,
    NetworkEvent,
    decode_field,
    format_event,
    format_network_event,
    parse_pid,
    get_source_path,
)


class TestKernelGuardMonitor(unittest.TestCase):

    # Existing execution monitoring tests

    def test_decode_field(self):
        self.assertEqual(
            decode_field(b"python\0"),
            "python"
        )

    def test_decode_empty_field(self):
        self.assertEqual(
            decode_field(b"\0"),
            ""
        )

    def test_decode_invalid_utf8(self):
        result = decode_field(b"\xff")
        self.assertIsInstance(result, str)

    def test_parse_valid_pid(self):
        self.assertEqual(parse_pid("1234"), 1234)

    def test_parse_zero_pid(self):
        self.assertEqual(parse_pid("0"), 0)

    def test_parse_negative_pid(self):
        with self.assertRaises(Exception):
            parse_pid("-5")

    def test_parse_invalid_pid(self):
        with self.assertRaises(Exception):
            parse_pid("abc")

    def test_format_event(self):
        event = ExecEvent()
        event.pid = 1234
        event.uid = 1000
        event.comm = b"python"
        event.filename = b"/usr/bin/python"

        result = format_event(event)

        self.assertIn("1234", result)
        self.assertIn("1000", result)
        self.assertIn("python", result)
        self.assertIn("/usr/bin/python", result)

    def test_source_path(self):
        source = get_source_path()

        self.assertTrue(
            source.endswith(
                os.path.join("ebpf", "exec_monitor.c")
            )
        )

    def test_source_file_exists(self):
        self.assertTrue(
            os.path.isfile(get_source_path())
        )

    # New Day 5 network monitoring tests

    def test_network_event_structure(self):
        event = NetworkEvent()

        self.assertEqual(
            ctypes.sizeof(event),
            32
        )

    def test_format_network_event(self):
        event = NetworkEvent()

        event.pid = 1234
        event.uid = 1000
        event.comm = b"python"

        event.daddr = int.from_bytes(
            b"\x7f\x00\x00\x01",
            byteorder="little"
        )

        event.dport = 8080

        result = format_network_event(event)

        self.assertIn("1234", result)
        self.assertIn("1000", result)
        self.assertIn("python", result)
        self.assertIn("127.0.0.1:8080", result)


if __name__ == "__main__":
    unittest.main()
