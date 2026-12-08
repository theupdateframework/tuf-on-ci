"""Tests for tuf_on_ci_sign.delegate interactive rotation input."""

import unittest

import click
from click.testing import CliRunner

from tuf_on_ci_sign._signer_repository import OfflineConfig
from tuf_on_ci_sign.delegate import _get_offline_input


class TestOfflineRotateInput(unittest.TestCase):
    def _invoke(
        self,
        config: OfflineConfig,
        active_signers: list[str] | None,
        user_input: str,
    ):
        result_box: dict[str, object] = {}

        @click.command()
        def cmd():
            new_cfg, online_key, rotate = _get_offline_input(
                "root", config, active_signers
            )
            result_box["config"] = new_cfg
            result_box["online_key"] = online_key
            result_box["rotate"] = rotate

        res = CliRunner().invoke(cmd, input=user_input)
        return res, result_box

    def test_rotate_hidden_without_active_signers(self):
        cfg = OfflineConfig(["@alice"], 1, 365, 60)
        res, box = self._invoke(cfg, None, "\n")
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertNotIn("Rotate signer keys", res.output)
        self.assertEqual(box["rotate"], [])

    def test_rotate_all_by_default(self):
        cfg = OfflineConfig(["@alice", "@bob"], 2, 365, 60)
        res, box = self._invoke(cfg, ["@alice", "@bob"], "3\n\n\n")
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("3. Rotate signer keys: none", res.output)
        self.assertIn("3. Rotate signer keys: [@alice, @bob]", res.output)
        self.assertEqual(box["rotate"], ["@alice", "@bob"])

    def test_rotate_subset_and_clear_with_none(self):
        cfg = OfflineConfig(["@alice", "@bob"], 2, 365, 60)
        res, box = self._invoke(cfg, ["@alice", "@bob"], "3\nbob\n3\nnone\n\n")
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("3. Rotate signer keys: [@bob]", res.output)
        self.assertEqual(box["rotate"], [])

    def test_removing_signer_drops_from_rotate(self):
        cfg = OfflineConfig(["@alice", "@bob"], 2, 365, 60)
        res, box = self._invoke(cfg, ["@alice", "@bob"], "3\n\n1\n@alice\n\n")
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertEqual(box["rotate"], ["@alice"])

    def test_rejects_signer_without_active_key(self):
        cfg = OfflineConfig(["@alice", "@invited"], 2, 365, 60)
        res, box = self._invoke(cfg, ["@alice"], "3\n@invited\n@alice\n\n")
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("@invited does not have a key to rotate", res.output)
        self.assertEqual(box["rotate"], ["@alice"])


if __name__ == "__main__":
    unittest.main()
