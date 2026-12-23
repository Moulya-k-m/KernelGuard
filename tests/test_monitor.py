import unittest
import ctypes

from monitor import (
    ExecEvent,
    decode_field,
    format_event,
    parse_pid,
    get_source_path,
)
import os


class TestKernelGuardMonitor(unittest.TestCase):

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


if __name__ == "__main__":
    unittest.main()
