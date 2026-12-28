
import unittest
from policy import PolicyEngine


class TestPolicyEngine(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.engine = PolicyEngine()

    def test_block_untrusted_process(self):
        result = self.engine.evaluate(
            "process", {"filename": "/tmp/untrusted.py"}
        )
        self.assertEqual(result["action"], "DENY")

    def test_allow_trusted_process(self):
        result = self.engine.evaluate(
            "process", {"filename": "/usr/bin/python3"}
        )
        self.assertEqual(result["action"], "ALLOW")

    def test_block_restricted_port(self):
        result = self.engine.evaluate(
            "network", {"destination_port": 4444}
        )
        self.assertEqual(result["action"], "DENY")

    def test_allow_normal_port(self):
        result = self.engine.evaluate(
            "network", {"destination_port": 8080}
        )
        self.assertEqual(result["action"], "ALLOW")

    def test_block_sensitive_file(self):
        result = self.engine.evaluate(
            "file", {"path_prefix": "/etc/"}
        )
        self.assertEqual(result["action"], "DENY")

    def test_block_large_write(self):
        result = self.engine.evaluate(
            "file", {"max_bytes": 2000000}
        )
        self.assertEqual(result["action"], "DENY")

    def test_allow_small_write(self):
        result = self.engine.evaluate(
            "file", {"max_bytes": 512}
        )
        self.assertEqual(result["action"], "ALLOW")

    def test_unknown_event(self):
        with self.assertRaises(ValueError):
            self.engine.evaluate("unknown", {})


if __name__ == "__main__":
    unittest.main()
