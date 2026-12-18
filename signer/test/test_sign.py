"""Tests for tuf_on_ci_sign.sign"""

import unittest
from contextlib import contextmanager
from unittest import mock

from click.testing import CliRunner
from securesystemslib.signer import SSlibKey

from tuf_on_ci_sign._signer_repository import SignerState, set_key_field
from tuf_on_ci_sign.sign import sign


class TestSignKeyUriSaving(unittest.TestCase):
    """Test that sign() only persists key URIs for tagged keys."""

    def _run_sign(self, *, tag_key: bool) -> tuple[SSlibKey, mock.MagicMock]:
        key = SSlibKey("raw-keyid", "ml-dsa", "ml-dsa-44/1", {"public": "pub"})
        uri = "tkey:?digest=7c75714&passphrase=true"

        repo = mock.MagicMock()
        repo.state = SignerState.INVITED
        repo.invites = ["root"]
        repo.unsigned = set()
        repo.waiting_for_invites.return_value = {}
        repo.get_role_config.return_value = object()

        def fake_set_role_config(_rolename, _cfg, signing_key):
            if tag_key:
                set_key_field(signing_key, "keyowner", "@bob")

        repo.set_role_config.side_effect = fake_set_role_config

        @contextmanager
        def fake_signing_event(_event_name, _user):
            yield repo

        user = mock.MagicMock()
        user.name = "@bob"

        with (
            mock.patch("tuf_on_ci_sign.sign.application_update_reminder"),
            mock.patch(
                "tuf_on_ci_sign.sign.git_expect", return_value="/nonexistent/repo"
            ),
            mock.patch("tuf_on_ci_sign.sign.User", return_value=user),
            mock.patch(
                "tuf_on_ci_sign.sign.signing_event", side_effect=fake_signing_event
            ),
            mock.patch(
                "tuf_on_ci_sign.sign.get_signing_key_input", return_value=(key, uri)
            ),
        ):
            result = CliRunner().invoke(sign, ["--no-push", "sign/test"])

        self.assertEqual(result.exit_code, 0, result.output)
        return key, user

    def test_does_not_save_untagged_keyid(self):
        _, user = self._run_sign(tag_key=False)
        user.save_signing_key_uri.assert_not_called()

    def test_saves_tagged_keyid(self):
        key, user = self._run_sign(tag_key=True)
        user.save_signing_key_uri.assert_called_once_with(
            key.keyid, "tkey:?digest=7c75714&passphrase=true"
        )
        self.assertNotEqual(key.keyid, "raw-keyid")


if __name__ == "__main__":
    unittest.main()
