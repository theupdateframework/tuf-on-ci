"""Tests for tuf_on_ci_sign._common"""

import os
import unittest
from tempfile import TemporaryDirectory
from unittest import mock

import click
from click.testing import CliRunner
from securesystemslib.signer import SSlibKey

from tuf_on_ci_sign._common import (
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


class TestHsmKeySelection(unittest.TestCase):
    """Test YubiKey key discovery, filtering, and interactive selection."""

    @staticmethod
    def _invoke_input(
        user_input: str,
        rotated_keys: dict[str, list[SSlibKey]] | None = None,
    ):
        @click.command()
        def cmd():
            key, uri = get_signing_key_input(
                rotated_keys=rotated_keys,  # type: ignore[arg-type]
            )
            click.echo(f"{uri}:{key.keyid}")

        return CliRunner().invoke(cmd, input=user_input)

    @mock.patch("tuf_on_ci_sign._common.HSMSigner.import_all")
    def test_single_key_default_selection(self, mock_import_all):
        fake_key = SSlibKey("id1", "ecdsa", "ecdsa-sha2-nistp256", {"public": "pk1"})
        mock_import_all.return_value = [
            ("hsm:2?label=YubiKey+PIV+%2311111111", fake_key)
        ]

        result = self._invoke_input("2\n\n\n")
        self.assertEqual(result.exit_code, 0, result.output)
        mock_import_all.assert_called_once_with()
        self.assertIn(
            "YubiKey PIV #11111111, slot 9c (ecdsa-sha2-nistp256)", result.output
        )
        self.assertIn("hsm:2?label=YubiKey+PIV+%2311111111:id1", result.output)

    @mock.patch("tuf_on_ci_sign._common.HSMSigner.import_all")
    def test_multi_token_selection_and_piv_filtering(self, mock_import_all):
        auth_key = SSlibKey("auth", "ecdsa", "ecdsa-sha2-nistp256", {"public": "pka"})
        key1 = SSlibKey("id1", "ecdsa", "ecdsa-sha2-nistp384", {"public": "pk1"})
        key2 = SSlibKey("id2", "ecdsa", "ecdsa-sha2-nistp384", {"public": "pk2"})
        key3 = SSlibKey("id3", "ecdsa", "ecdsa-sha2-nistp256", {"public": "pk3"})
        mock_import_all.return_value = [
            ("hsm:1?label=YubiKey+PIV+%2311111111", auth_key),  # slot 9a (skipped)
            ("hsm:2?label=YubiKey+PIV+%2311111111", key1),  # slot 9c
            ("hsm:3?label=YubiKey+PIV+%2322222222", auth_key),  # slot 9d (skipped)
            ("hsm:4?label=YubiKey+PIV+%2322222222", auth_key),  # slot 9e (skipped)
            ("hsm:2?label=YubiKey+PIV+%2322222222", key2),  # slot 9c
            ("hsm:5?label=YubiKey+PIV+%2322222222", key3),  # slot 82
        ]

        result = self._invoke_input("2\n\n3\n")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertNotIn("keyid 1", result.output)
        self.assertNotIn("keyid 3", result.output)
        self.assertNotIn("keyid 4", result.output)
        self.assertIn(
            "1. YubiKey PIV #11111111, slot 9c (ecdsa-sha2-nistp384)", result.output
        )
        self.assertIn(
            "2. YubiKey PIV #22222222, slot 9c (ecdsa-sha2-nistp384)", result.output
        )
        self.assertIn(
            "3. YubiKey PIV #22222222, slot 82 (ecdsa-sha2-nistp256)", result.output
        )
        self.assertIn("hsm:5?label=YubiKey+PIV+%2322222222:id3", result.output)

    @mock.patch("tuf_on_ci_sign._common.HSMSigner.import_all")
    def test_retries_when_no_token_or_no_usable_slot(self, mock_import_all):
        auth_key = SSlibKey("auth", "ecdsa", "ecdsa-sha2-nistp256", {"public": "pka"})
        good_key = SSlibKey("id2", "ecdsa", "ecdsa-sha2-nistp384", {"public": "pk2"})
        mock_import_all.side_effect = [
            [],
            [("hsm:1?label=YubiKey+PIV+%2311111111", auth_key)],
            [("hsm:2?label=YubiKey+PIV+%2322222222", good_key)],
        ]

        # 2 (yubikey), Enter (no token), Enter (only 9a), Enter (found), Enter (1)
        result = self._invoke_input("2\n\n\n\n\n")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(mock_import_all.call_count, 3)
        self.assertIn("No usable PIV signing keys", result.output)
        self.assertIn("YubiKey PIV #11111111", result.output)
        self.assertIn("hsm:2?label=YubiKey+PIV+%2322222222:id2", result.output)

    @mock.patch("tuf_on_ci_sign._common.HSMSigner.import_all")
    def test_fatal_pykcs11lib_error_aborts(self, mock_import_all):
        mock_import_all.side_effect = ValueError(
            "PYKCS11LIB environment variable must be set"
        )
        result = self._invoke_input("2\n\n")
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("PYKCS11LIB", result.output)

    @mock.patch("tuf_on_ci_sign._common.HSMSigner.import_all")
    def test_rotation_annotates_existing_key_and_defaults_to_new(self, mock_import_all):
        old_key = SSlibKey("old", "ecdsa", "ecdsa-sha2-nistp384", {"public": "pk-old"})
        new_key = SSlibKey("new", "ecdsa", "ecdsa-sha2-nistp384", {"public": "pk-new"})
        mock_import_all.return_value = [
            ("hsm:2?label=YubiKey+PIV+%2311111111", old_key),
            ("hsm:2?label=YubiKey+PIV+%2322222222", new_key),
        ]

        # Pressing Enter accepts default (2, skipping the existing root key)
        result = self._invoke_input("2\n\n\n", rotated_keys={"root": [old_key]})
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("[existing root key]", result.output)
        self.assertIn("hsm:2?label=YubiKey+PIV+%2322222222:new", result.output)

    @mock.patch("tuf_on_ci_sign._common.HSMSigner.import_all")
    def test_rotation_same_key_guardrail(self, mock_import_all):
        old_key = SSlibKey("old", "ecdsa", "ecdsa-sha2-nistp384", {"public": "pk-old"})
        new_key = SSlibKey("new", "ecdsa", "ecdsa-sha2-nistp384", {"public": "pk-new"})
        mock_import_all.return_value = [
            ("hsm:2?label=YubiKey+PIV+%2311111111", old_key),
            ("hsm:2?label=YubiKey+PIV+%2322222222", new_key),
        ]

        # Pick 1 (old key) -> decline warning ('n') -> re-select 2 (new key)
        result = self._invoke_input(
            "2\n\n1\nn\n2\n\n2\n", rotated_keys={"root": [old_key]}
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("identical to your existing key for root", result.output)
        self.assertIn("hsm:2?label=YubiKey+PIV+%2322222222:new", result.output)

        # Pick 1 (old key) -> confirm warning ('y')
        result_yes = self._invoke_input("2\n\n1\ny\n", rotated_keys={"root": [old_key]})
        self.assertEqual(result_yes.exit_code, 0, result_yes.output)
        self.assertIn("hsm:2?label=YubiKey+PIV+%2311111111:old", result_yes.output)


if __name__ == "__main__":
    unittest.main()
