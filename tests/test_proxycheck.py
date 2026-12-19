import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import proxycheck  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = proxycheck.main(argv)
    return code, buf.getvalue()


def rules(path):
    with open(path, "r", encoding="utf-8") as fh:
        return [f["rule"] for f in proxycheck.analyse(fh.read())]


class Examples(unittest.TestCase):
    def test_vulnerable_example_reports_all_four_mistakes(self):
        got = set(rules(os.path.join(ROOT, "examples/vulnerable/Vault.sol")))
        self.assertIn("initializer-unguarded", got)
        self.assertIn("implementation-initialisable", got)
        self.assertIn("upgrade-single-key", got)
        self.assertIn("storage-gap-missing", got)

    def test_fixed_example_is_clean(self):
        self.assertEqual(rules(os.path.join(ROOT, "examples/fixed/Vault.sol")), [])

    def test_strict_fails_on_vulnerable_and_passes_on_fixed(self):
        self.assertEqual(run(["--strict", os.path.join(ROOT, "examples/vulnerable")])[0], 1)
        self.assertEqual(run(["--strict", os.path.join(ROOT, "examples/fixed")])[0], 0)

    def test_json_is_parseable(self):
        code, out = run(["--json", os.path.join(ROOT, "examples/vulnerable")])
        data = json.loads(out)
        self.assertGreaterEqual(data["high"], 2)
        self.assertTrue(all("file" in f for f in data["findings"]))


class Rules(unittest.TestCase):
    def test_guarded_initializer_is_not_reported(self):
        src = """
        contract V is Initializable, UUPSUpgradeable {
            address public owner;
            uint256[50] private __gap;
            constructor() { _disableInitializers(); }
            function initialize(address o) external initializer { owner = o; }
            function _authorizeUpgrade(address) internal override onlyOwner {}
        }
        """
        rules_found = [f["rule"] for f in proxycheck.analyse(src)]
        self.assertNotIn("initializer-unguarded", rules_found)
        self.assertNotIn("implementation-initialisable", rules_found)

    def test_single_key_upgrade_not_reported_when_a_delay_is_named(self):
        src = """
        contract V is Initializable, UUPSUpgradeable {
            address public owner;
            uint256 public upgradeDelay;
            uint256[48] private __gap;
            constructor() { _disableInitializers(); }
            function initialize(address o) external initializer { owner = o; }
            function _authorizeUpgrade(address) internal override onlyOwner {
                require(block.timestamp >= upgradeDelay, "delay");
            }
        }
        """
        self.assertNotIn("upgrade-single-key", [f["rule"] for f in proxycheck.analyse(src)])

    def test_public_upgrade_to_without_access_control_is_high(self):
        src = """
        contract V is Initializable {
            address public owner;
            uint256[50] private __gap;
            function upgradeTo(address impl) external { owner = impl; }
        }
        """
        found = proxycheck.analyse(src)
        self.assertTrue(any(f["rule"] == "upgrade-unauthenticated" and f["severity"] == "HIGH" for f in found), found)

    def test_commented_out_initializer_is_ignored(self):
        src = """
        contract V {
            // function initialize(address o) external { owner = o; }
            function real() external {}
        }
        """
        self.assertEqual(proxycheck.analyse(src), [])

    def test_non_upgradeable_contract_is_not_reported(self):
        src = """
        contract Plain {
            uint256 public total;
            function add() external { total += 1; }
        }
        """
        self.assertEqual(proxycheck.analyse(src), [])


if __name__ == "__main__":
    unittest.main()
