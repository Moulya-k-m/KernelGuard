
import json
import os


class PolicyEngine:

    def __init__(self, policy_file="policies.json"):
        self.policy_file = policy_file
        self.policies = self.load_policies()

    def load_policies(self):
        if not os.path.isfile(self.policy_file):
            raise FileNotFoundError(
                f"Policy file not found: {self.policy_file}"
            )

        with open(self.policy_file, "r", encoding="utf-8") as file:
            policies = json.load(file)

        if policies.get("default_action") not in ("ALLOW", "DENY"):
            raise ValueError("Invalid default action")

        if not isinstance(policies.get("rules"), list):
            raise ValueError("Rules must be a list")

        for rule in policies["rules"]:
            if rule.get("action") not in ("ALLOW", "DENY"):
                raise ValueError("Invalid rule action")

            if rule.get("event") not in ("process", "network", "file"):
                raise ValueError("Invalid event type")

            if not isinstance(rule.get("conditions"), dict):
                raise ValueError("Rule conditions must be an object")

        return policies

    def evaluate(self, event_type, event):
        if event_type not in ("process", "network", "file"):
            raise ValueError("Unsupported event type")

        for rule in self.policies["rules"]:
            if rule["event"] != event_type:
                continue

            if self.matches(rule["conditions"], event):
                return {
                    "action": rule["action"],
                    "rule": rule.get("name", "Unnamed rule"),
                    "event": event_type
                }

        return {
            "action": self.policies["default_action"],
            "rule": "Default policy",
            "event": event_type
        }

    @staticmethod
    def matches(conditions, event):
        for key, expected in conditions.items():
            actual = event.get(key)

            if key == "path_prefix":
                if not isinstance(actual, str):
                    return False
                if not actual.startswith(expected):
                    return False

            elif key == "destination_port":
                if actual != expected:
                    return False

            elif key == "max_bytes":
                if not isinstance(actual, (int, float)):
                    return False
                if actual <= expected:
                    return False

            elif actual != expected:
                return False

        return True
