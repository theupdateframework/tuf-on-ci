"""Tests for tuf_on_ci_sign._common"""

import os
import unittest
from tempfile import TemporaryDirectory
from unittest import mock

import click
from click.testing import CliRunner
from securesystemslib.signer import SSlibKey

from tuf_on_ci_sign._common import (
    _parse_piv_slot,
    get_repo_name,
    get_signing_key_input,
    git,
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
        self.assertEqual(_parse_piv_slot("9a"), 1)
        self.assertEqual(_parse_piv_slot("9C"), 2)
        self.assertEqual(_parse_piv_slot(" 9d "), 3)
        self.assertEqual(_parse_piv_slot("9e"), 4)
        self.assertEqual(_parse_piv_slot("82"), 5)
        self.assertEqual(_parse_piv_slot("95"), 24)

    def test_parse_piv_slot_invalid(self):
        for bad in ("", "1", "81", "96", "9b", "9f", "f9", "xyz"):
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
        mock_import.return_value = ("hsm:1", fake_key)

        @click.command()
        def cmd():
            key, uri = get_signing_key_input()
            click.echo(f"{uri}:{key.keyid}")

        result = CliRunner().invoke(cmd, input="2\n\n9a\n")
        self.assertEqual(result.exit_code, 0, result.output)
        mock_import.assert_called_once_with(hsm_keyid=1)
        self.assertIn("hsm:1:id", result.output)


if __name__ == "__main__":
    unittest.main()
