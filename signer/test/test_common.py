"""Tests for tuf_on_ci_sign._common"""

import os
import unittest
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import mock

import click
from click.testing import CliRunner
from keylet import TKeyNotInFirmwareModeError, TKeyUnexpectedAppError
from securesystemslib.signer import SSlibKey

from tuf_on_ci_sign._common import (
    _parse_piv_slot,
    get_repo_name,
    get_signing_key_input,
    git,
    signing_event,
)

REPO = "theupdateframework/tuf-on-ci"


class TestGetRepoName(unittest.TestCase):
    """Test parsing 'owner/repo' out of a git remote URL"""

    def setUp(self):
        tempdir = TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tempdir.name)
        git(["init", "--quiet", "."])

    def _with_remote(self, url: str) -> str:
        git(["remote", "add", "origin", url])
        return get_repo_name("origin")

    def test_https_url(self):
        url = f"https://github.com/{REPO}.git"
        self.assertEqual(self._with_remote(url), REPO)

    def test_https_url_without_git_suffix(self):
        # git clone of an https URL stores it verbatim, without a ".git" suffix
        url = f"https://github.com/{REPO}"
        self.assertEqual(self._with_remote(url), REPO)

    def test_ssh_url(self):
        url = f"git@github.com:{REPO}.git"
        self.assertEqual(self._with_remote(url), REPO)

    def test_ssh_url_without_git_suffix(self):
        url = f"git@github.com:{REPO}"
        self.assertEqual(self._with_remote(url), REPO)


class TestPivSlotPrompt(unittest.TestCase):
    """Test YubiKey PIV slot parsing and interactive selection."""

    def test_parse_piv_slot_valid(self):
        self.assertEqual(_parse_piv_slot("9c"), 2)
        self.assertEqual(_parse_piv_slot(" 9C "), 2)
        self.assertEqual(_parse_piv_slot("82"), 5)
        self.assertEqual(_parse_piv_slot("95"), 24)

    def test_parse_piv_slot_invalid(self):
        for bad in ("", "1", "81", "96", "9a", "9b", "9d", "9e", "9f", "f9", "xyz"):
            with self.assertRaises(click.BadParameter):
                _parse_piv_slot(bad)

    @mock.patch("tuf_on_ci_sign._common.HSMSigner.import_")
    def test_get_signing_key_input_default_slot(self, mock_import):
        fake_key = SSlibKey("id", "ecdsa", "ecdsa-sha2-nistp256", {"public": "pk"})
        mock_import.return_value = ("hsm:2", fake_key)

        @click.command()
        def cmd():
            key, uri = get_signing_key_input()
            click.echo(f"{uri}:{key.keyid}")

        result = CliRunner().invoke(cmd, input="2\n\n\n")
        self.assertEqual(result.exit_code, 0, result.output)
        mock_import.assert_called_once_with(hsm_keyid=2)
        self.assertIn("hsm:2:id", result.output)

    @mock.patch("tuf_on_ci_sign._common.HSMSigner.import_")
    def test_get_signing_key_input_custom_slot(self, mock_import):
        fake_key = SSlibKey("id", "ecdsa", "ecdsa-sha2-nistp384", {"public": "pk"})
        mock_import.return_value = ("hsm:5", fake_key)

        @click.command()
        def cmd():
            key, uri = get_signing_key_input()
            click.echo(f"{uri}:{key.keyid}")

        result = CliRunner().invoke(cmd, input="2\n\n82\n")
        self.assertEqual(result.exit_code, 0, result.output)
        mock_import.assert_called_once_with(hsm_keyid=5)
        self.assertIn("hsm:5:id", result.output)

    @mock.patch("tuf_on_ci_sign._common.TKeySigner.import_")
    def test_get_signing_key_input_tkey_replug_hint(self, mock_import):
        @click.command()
        def cmd():
            get_signing_key_input()

        for exc in (
            TKeyUnexpectedAppError("unknown app"),
            TKeyNotInFirmwareModeError("not in firmware mode"),
        ):
            mock_import.side_effect = exc
            result = CliRunner().invoke(cmd, input="3\n\n\n")
            self.assertNotEqual(result.exit_code, 0)
            self.assertIn("unplug and re-insert your TKey", result.output)

    @mock.patch("tuf_on_ci_sign._common.TKeySigner.import_")
    def test_get_signing_key_input_tkey_no_passphrase_skips_confirm(self, mock_import):
        fake_key = SSlibKey("id", "ml-dsa", "ml-dsa-44/1", {"public": "pk"})
        mock_import.return_value = ("tkey:?digest=7c75714", fake_key)

        @click.command()
        def cmd():
            key, uri = get_signing_key_input()
            click.echo(f"{uri}:{key.keyid}")

        result = CliRunner().invoke(cmd, input="3\n\n\n\n")
        self.assertEqual(result.exit_code, 0, result.output)
        mock_import.assert_called_once_with(passphrase=None)
        self.assertNotIn("Confirm TKey passphrase", result.output)
        self.assertIn("tkey:?digest=7c75714:id", result.output)

    @mock.patch("tuf_on_ci_sign._common.TKeySigner.import_")
    def test_get_signing_key_input_tkey_passphrase_confirmation(self, mock_import):
        fake_key = SSlibKey("id", "ml-dsa", "ml-dsa-44/1", {"public": "pk"})
        mock_import.return_value = ("tkey:?digest=7c75714&passphrase=true", fake_key)

        @click.command()
        def cmd():
            key, uri = get_signing_key_input()
            click.echo(f"{uri}:{key.keyid}")

        # First attempt mismatches, second attempt matches, final Enter after replug
        result = CliRunner().invoke(cmd, input="3\n\nsecret\ntypo\nsecret\nsecret\n\n")
        self.assertEqual(result.exit_code, 0, result.output)
        mock_import.assert_called_once_with(passphrase="secret")  # noqa: S106
        self.assertIn("Passphrases do not match", result.output)
        self.assertIn("tkey:?digest=7c75714&passphrase=true:id", result.output)


class TestSigningEventWorkingTree(unittest.TestCase):
    """Test dirty-metadata guard and failure rollback in signing_event()."""

    def _make_git_repos(self, *, with_metadata: bool = True) -> tuple[str, object]:
        tempdir = TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        self.addCleanup(os.chdir, os.getcwd())

        remote = os.path.join(tempdir.name, "remote.git")
        work = os.path.join(tempdir.name, "work")
        git(["init", "--quiet", "--bare", "--initial-branch=main", remote])
        git(["clone", "--quiet", remote, work])
        os.chdir(work)
        git(["config", "user.name", "Test"])
        git(["config", "user.email", "test@example.com"])
        git(["config", "commit.gpgsign", "false"])

        with open("README.md", "w") as f:
            f.write("test\n")
        if with_metadata:
            os.makedirs("metadata", exist_ok=True)
            with open("metadata/root.json", "w") as f:
                f.write('{"signed": {"_type": "root"}, "signatures": []}')
        git(["add", "."])
        git(["commit", "--quiet", "-m", "init"])
        git(["push", "--quiet", "origin", "main"])

        if with_metadata:
            # Create a signing event branch that only adds .signing-event-state
            # (leaving metadata/root.json identical to main)
            git(["checkout", "--quiet", "-b", "sign/test"])
            with open("metadata/.signing-event-state", "w") as f:
                f.write('{"invites": {"@bob": ["root"]}}')
            git(["add", "metadata/.signing-event-state"])
            git(["commit", "--quiet", "-m", "invite"])
            git(["push", "--quiet", "origin", "sign/test"])
            git(["checkout", "--quiet", "main"])

        # Untracked config file outside metadata/ must always be allowed
        with open(".tuf-on-ci-sign.ini", "w") as f:
            f.write("[settings]\n")

        user = SimpleNamespace(
            name="@bob",
            pull_remote="origin",
            push_remote="origin",
            pykcs11lib="/nonexistent",
        )
        return work, user

    def test_refuses_dirty_tracked_metadata(self):
        _, user = self._make_git_repos()
        with open("metadata/root.json", "w") as f:
            f.write("dirty")

        with (
            self.assertRaises(click.ClickException) as ctx,
            signing_event("sign/test", user),  # type: ignore[arg-type]
        ):
            pass
        self.assertIn("metadata/", str(ctx.exception))

    def test_refuses_untracked_metadata_file(self):
        _, user = self._make_git_repos()
        os.makedirs("metadata/root_history", exist_ok=True)
        with open("metadata/root_history/2.root.json", "w") as f:
            f.write("{}")

        with (
            self.assertRaises(click.ClickException) as ctx,
            signing_event("sign/test", user),  # type: ignore[arg-type]
        ):
            pass
        self.assertIn("metadata/", str(ctx.exception))

    @mock.patch("tuf_on_ci_sign._common.SignerRepository")
    def test_rollback_on_failure_cleans_metadata(self, _mock_repo):
        _, user = self._make_git_repos()
        with open("metadata/root.json") as f:
            orig_root = f.read()

        with (
            self.assertRaises(RuntimeError),
            signing_event("sign/test", user),  # type: ignore[arg-type]
        ):
            with open("metadata/root.json", "w") as f:
                f.write("modified-during-failed-run")
            os.makedirs("metadata/root_history", exist_ok=True)
            with open("metadata/root_history/2.root.json", "w") as f:
                f.write("untracked-root-history")
            os.remove("metadata/.signing-event-state")
            raise RuntimeError("simulated signing crash")

        # Back on main with clean metadata/ and preserved .tuf-on-ci-sign.ini
        self.assertEqual(git(["branch", "--show-current"]), "main")
        self.assertEqual(git(["status", "--porcelain", "--", "metadata"]), "")
        with open("metadata/root.json") as f:
            self.assertEqual(f.read(), orig_root)
        self.assertFalse(os.path.exists("metadata/root_history/2.root.json"))
        self.assertTrue(os.path.exists(".tuf-on-ci-sign.ini"))

    @mock.patch("tuf_on_ci_sign._common.SignerRepository")
    def test_rollback_on_keyboard_interrupt_in_uninitialized_repo(self, _mock_repo):
        _, user = self._make_git_repos(with_metadata=False)

        with (
            self.assertRaises(KeyboardInterrupt),
            signing_event("sign/init", user),  # type: ignore[arg-type]
        ):
            os.makedirs("metadata/root_history", exist_ok=True)
            with open("metadata/root.json", "w") as f:
                f.write("{}")
            git(["add", "metadata"])
            raise KeyboardInterrupt

        self.assertEqual(git(["branch", "--show-current"]), "main")
        self.assertEqual(git(["status", "--porcelain", "--", "metadata"]), "")
        self.assertFalse(os.path.exists("metadata"))
        self.assertTrue(os.path.exists(".tuf-on-ci-sign.ini"))

    @mock.patch("tuf_on_ci_sign._common.SignerRepository")
    def test_uncommitted_metadata_cleaned_on_normal_exit(self, _mock_repo):
        _, user = self._make_git_repos()
        with open("metadata/root.json") as f:
            orig_root = f.read()

        with (
            signing_event("sign/test", user),  # type: ignore[arg-type]
            open("metadata/root.json", "w") as f,
        ):
            f.write("uncommitted-partial-edit")

        self.assertEqual(git(["branch", "--show-current"]), "main")
        self.assertEqual(git(["status", "--porcelain", "--", "metadata"]), "")
        with open("metadata/root.json") as f:
            self.assertEqual(f.read(), orig_root)


if __name__ == "__main__":
    unittest.main()
