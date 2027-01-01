import os
import unittest
from tempfile import TemporaryDirectory
from unittest import mock

from click.testing import CliRunner

from tuf_on_ci_sign.import_repo import _find_roles, import_repo


class TestFindRoles(unittest.TestCase):
    """Test the role list that repository import builds from a metadata dir"""

    def _metadata_dir(self, *paths: str) -> str:
        temp_dir = TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        for path in paths:
            full_path = os.path.join(temp_dir.name, path)
            os.makedirs(os.path.dirname(full_path), exist_ok=True)
            with open(full_path, "w") as f:
                f.write("{}")

        return temp_dir.name

    def test_delegated_roles_are_found(self):
        metadata_dir = self._metadata_dir(
            "root.json",
            "timestamp.json",
            "snapshot.json",
            "targets.json",
            "role1.json",
        )

        self.assertEqual(_find_roles(metadata_dir), ["root", "targets", "role1"])

    def test_root_history_is_not_a_role(self):
        """Versioned root copies live in metadata/, but they are not roles"""
        metadata_dir = self._metadata_dir(
            "root.json",
            "timestamp.json",
            "snapshot.json",
            "targets.json",
            "root_history/1.root.json",
            "root_history/2.root.json",
        )

        self.assertEqual(_find_roles(metadata_dir), ["root", "targets"])


class TestImportRepoGitCommit(unittest.TestCase):
    @mock.patch("tuf_on_ci_sign.import_repo._find_roles", return_value=[])
    @mock.patch("tuf_on_ci_sign.import_repo.signing_event")
    @mock.patch("tuf_on_ci_sign.import_repo.User")
    @mock.patch("tuf_on_ci_sign._common.subprocess.run")
    def test_commits_do_not_capture_output(
        self,
        mock_run,
        mock_user_cls,
        mock_signing_event,
        _mock_find_roles,
    ):
        mock_run.side_effect = lambda cmd, **_kwargs: mock.MagicMock(
            stdout="/repo\n" if cmd == ["git", "rev-parse", "--show-toplevel"] else ""
        )
        mock_user_cls.return_value = mock.MagicMock()
        mock_user_cls.return_value.name = "@alice"

        repo = mock.MagicMock()
        repo.unsigned = ["root"]
        repo.status.return_value = "root status"
        mock_signing_event.return_value.__enter__.return_value = repo

        res = CliRunner().invoke(import_repo, ["--no-push", "sign/import"])
        self.assertEqual(res.exit_code, 0, res.output)

        commit_calls = [
            c for c in mock_run.call_args_list if c.args[0][:2] == ["git", "commit"]
        ]
        self.assertEqual(len(commit_calls), 2)
        self.assertEqual(
            commit_calls[0].args[0],
            ["git", "commit", "-m", "Repo import by @alice", "--signoff"],
        )
        self.assertEqual(
            commit_calls[1].args[0],
            ["git", "commit", "-m", "Signed by @alice", "--signoff"],
        )
        for call in commit_calls:
            self.assertFalse(call.kwargs.get("capture_output", False))
            self.assertTrue(call.kwargs.get("check"))


if __name__ == "__main__":
    unittest.main()
