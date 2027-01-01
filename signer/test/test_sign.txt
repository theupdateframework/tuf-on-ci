"""Tests for tuf_on_ci_sign.sign."""

import unittest
from unittest import mock

from click.testing import CliRunner

from tuf_on_ci_sign._signer_repository import SignerState
from tuf_on_ci_sign.sign import sign


class TestSignGitCommit(unittest.TestCase):
    @mock.patch("tuf_on_ci_sign.sign.signing_event")
    @mock.patch("tuf_on_ci_sign.sign.User")
    @mock.patch("tuf_on_ci_sign.sign.application_update_reminder")
    @mock.patch("tuf_on_ci_sign._common.subprocess.run")
    def test_commit_does_not_capture_output(
        self,
        mock_run,
        _mock_reminder,
        mock_user_cls,
        mock_signing_event,
    ):
        mock_run.side_effect = lambda cmd, **_kwargs: mock.MagicMock(
            stdout="/repo\n" if cmd == ["git", "rev-parse", "--show-toplevel"] else ""
        )
        mock_user_cls.return_value = mock.MagicMock()
        mock_user_cls.return_value.name = "@alice"

        repo = mock.MagicMock()
        repo.state = SignerState.SIGNATURE_NEEDED
        repo.unsigned = ["root"]
        repo.status.return_value = "root status"
        repo.waiting_for_invites.return_value = {}
        mock_signing_event.return_value.__enter__.return_value = repo

        res = CliRunner().invoke(sign, ["--no-push", "sign/event"])
        self.assertEqual(res.exit_code, 0, res.output)

        commit_calls = [
            c for c in mock_run.call_args_list if c.args[0][:2] == ["git", "commit"]
        ]
        self.assertEqual(len(commit_calls), 1)
        self.assertEqual(
            commit_calls[0].args[0],
            ["git", "commit", "-m", "Signature from @alice", "--signoff"],
        )
        self.assertFalse(commit_calls[0].kwargs.get("capture_output", False))
        self.assertTrue(commit_calls[0].kwargs.get("check"))


if __name__ == "__main__":
    unittest.main()
