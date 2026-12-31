import os
import shutil
import subprocess
import unittest
from copy import deepcopy
from tempfile import TemporaryDirectory
from unittest import mock

from click.testing import CliRunner
from securesystemslib.formats import encode_canonical
from securesystemslib.hash import digest
from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import DelegatedRole, Delegations, Metadata, Root, Targets

from tuf_on_ci._repository import TAG_ONLINE_URI, CIRepository, _keyid_matches_content
from tuf_on_ci.signing_event import (
    _find_changed_target_roles,
    _push_signing_event,
    online_sign_targets,
)


class TestKeyidMatchesContent(unittest.TestCase):
    def setUp(self):
        root = Metadata[Root].from_file("test/test_repo1/root.json")
        # An existing key from the test repo. Its stored keyid does not
        # match thecontent hash.
        self.non_matching_key = next(iter(root.signed.keys.values()))

        self.matching_key = deepcopy(self.non_matching_key)
        hasher = digest("sha256")
        hasher.update(encode_canonical(self.matching_key.to_dict()).encode())
        self.matching_key.keyid = hasher.hexdigest()

    def test_matching_keyid_matches(self):
        self.assertTrue(_keyid_matches_content(self.matching_key))

    def test_non_matching_keyid_does_not_match(self):
        self.assertFalse(_keyid_matches_content(self.non_matching_key))

    def test_env_var_bypasses_check(self):
        with mock.patch.dict(os.environ, {"TUF_ON_CI_NO_VERIFY_KID": "1"}):
            self.assertTrue(_keyid_matches_content(self.matching_key))
            self.assertTrue(_keyid_matches_content(self.non_matching_key))

    def test_empty_env_var_does_not_bypass(self):
        with mock.patch.dict(os.environ, {"TUF_ON_CI_NO_VERIFY_KID": ""}):
            self.assertFalse(_keyid_matches_content(self.non_matching_key))


class TestCIRepository(unittest.TestCase):
    def test_non_existing_repo(self):
        repo = CIRepository("no_such_file")
        self.assertRaises(ValueError, repo.open, "root")

    def test_signing_expiry_days_root(self):
        repo = CIRepository("test/test_repo1")

        signing_days, expiry_days = repo.signing_expiry_period("root")
        self.assertEqual(signing_days, 60)
        self.assertEqual(expiry_days, 365)

    def test_signing_expiry_days_targets(self):
        repo = CIRepository("test/test_repo1")

        signing_days, expiry_days = repo.signing_expiry_period("targets")
        self.assertEqual(signing_days, 40)
        self.assertEqual(expiry_days, 123)

    def test_signing_expiry_days_role(self):
        repo = CIRepository("test/test_repo2")

        signing_days, expiry_days = repo.signing_expiry_period("timestamp")
        self.assertEqual(signing_days, 6)
        self.assertEqual(expiry_days, 40)

    def test_default_signing_days(self):
        repo = CIRepository("test/test_repo1")

        signing_days, expiry_days = repo.signing_expiry_period("timestamp")
        self.assertEqual(signing_days, 2)
        self.assertEqual(expiry_days, 4)

    # def test_bump_expires_expired(self):
    #     repo = CIRepository("test/test_repo1")
    #     ver = repo.bump_expiring("timestamp")
    #     self.assertEqual(ver, 2)

    def test_target_loading(self):
        repo_path = "test/test_repo3"
        good_meta = os.path.join(repo_path, "good/metadata")
        with TemporaryDirectory("_tuf_on_ci") as temp_dir:
            temp_meta = os.path.join(temp_dir, "metadata")
            temp_targets = os.path.join(temp_dir, "targets")
            os.makedirs(temp_targets)
            os.makedirs(temp_meta)
            src_targets = os.path.join(repo_path, "src_targets")
            shutil.copytree(good_meta, temp_meta, dirs_exist_ok=True)
            repo = CIRepository(temp_meta, good_meta)
            targets = repo.targets("targets")

            # no targets exist on disk yet, only in metadata
            self.assertIn("tfile1.txt", targets.targets)

            # updating removes them because they're not on disk
            repo.update_targets("targets")
            targets = repo.targets("targets")
            self.assertNotIn("tfile1.txt", targets.targets)

            # adding these files and updating adds them to targets
            shutil.copy(os.path.join(src_targets, "tfile1.txt"), temp_targets)
            repo.update_targets("targets")
            targets = repo.targets("targets")
            self.assertIn("tfile1.txt", targets.targets)
            self.assertEqual(len(targets.targets), 1)

            # targets does not support multiple levels right now
            shutil.copytree(
                os.path.join(src_targets, "other_dir"),
                os.path.join(temp_targets, "other_dir"),
            )
            # on update, it should be in targets
            repo.update_targets("targets")
            targets = repo.targets("targets")
            self.assertNotIn("other_dir/otherfile.txt", targets.targets)
            self.assertEqual(len(targets.targets), 1)

            # nothing in myrole until some files are added
            repo.update_targets("myrole")
            targets = repo.targets("myrole")
            self.assertEqual(len(targets.targets), 0)

            shutil.copytree(
                os.path.join(src_targets, "myrole"),
                os.path.join(temp_targets, "myrole"),
            )
            repo.update_targets("myrole")
            targets = repo.targets("myrole")
            self.assertEqual(len(targets.targets), 4)
            self.assertIn("myrole/file0.txt", targets.targets)
            self.assertIn("myrole/dir1/dir2/dir3/file3.txt", targets.targets)
            self.assertNotIn("myrole/dir1/dir2/dir3/dir4/file4.txt", targets.targets)

            # existing roles without deep paths are honored (deeper targets are ignored)
            shutil.copytree(
                os.path.join(src_targets, "oldrole"),
                os.path.join(temp_targets, "oldrole"),
            )
            repo.update_targets("oldrole")
            targets = repo.targets("oldrole")
            self.assertEqual(len(targets.targets), 1)
            self.assertIn("oldrole/file0.txt", targets.targets)
            self.assertNotIn("oldrole/dir1/file1.txt", targets.targets)

            # changed roles are detected properly
            roles = _find_changed_target_roles(repo, temp_targets, "targets")
            self.assertSetEqual(
                roles, {"myrole", "targets", "oldrole"}, "unexpect roles found"
            )

    def test_mldsa_key_metadata_deserialization(self):
        """Test that repo can deserialize metadata containing ML-DSA keys."""
        from securesystemslib.signer import SSlibKey

        root = Root()
        mldsa_key = SSlibKey(
            "mldsa_key_id",
            "ml-dsa",
            "ml-dsa-44/1",
            {"public": "some_pub_bytes"},
        )
        root.add_key(mldsa_key, "root")
        md = Metadata(root)
        md_bytes = md.to_bytes()
        reloaded_md = Metadata[Root].from_bytes(md_bytes)
        self.assertIn("mldsa_key_id", reloaded_md.signed.keys)
        self.assertEqual(reloaded_md.signed.keys["mldsa_key_id"].keytype, "ml-dsa")
        self.assertEqual(reloaded_md.signed.keys["mldsa_key_id"].scheme, "ml-dsa-44/1")


class TestPushSigningEvent(unittest.TestCase):
    @staticmethod
    def _push_failure(stderr: str) -> subprocess.CalledProcessError:
        # git push writes nothing on stdout when it fails
        return subprocess.CalledProcessError(1, ["git", "push"], "", stderr)

    def test_remote_ahead_is_skipped(self):
        stderr = (
            "error: failed to push some refs to 'https://example.com/repo'\n"
            "hint: Updates were rejected because the remote contains work that "
            "you do not\nhint: have locally.\n"
        )
        with mock.patch(
            "tuf_on_ci.signing_event._git", side_effect=self._push_failure(stderr)
        ):
            _push_signing_event("sign/targets-v2")

    def test_other_push_failure_is_raised(self):
        stderr = (
            "fatal: could not read Username for 'https://example.com': "
            "No such device or address\n"
        )
        with (
            mock.patch(
                "tuf_on_ci.signing_event._git", side_effect=self._push_failure(stderr)
            ),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            _push_signing_event("sign/targets-v2")


class TestOnlineSignTargets(unittest.TestCase):
    """Test hardening of online_sign_targets and CIRepository.sign() (#919)."""

    @staticmethod
    def _make_online_key(uri: str):
        signer = CryptoSigner.generate_ed25519()
        key = deepcopy(signer.public_key)
        key.unrecognized_fields[TAG_ONLINE_URI] = uri
        return CryptoSigner(signer._private_key, key), key

    def _setup_dirs(self) -> tuple[str, str]:
        prev_dir = TemporaryDirectory()
        cur_dir = TemporaryDirectory()
        self.addCleanup(prev_dir.cleanup)
        self.addCleanup(cur_dir.cleanup)
        return prev_dir.name, cur_dir.name

    def test_sign_uses_known_good_online_uri_for_targets_and_delegations(self):
        """sign() ignores attacker-injected URIs on the branch and uses prev_dir."""
        prev_dir, cur_dir = self._setup_dirs()
        good_targets_signer, good_targets_key = self._make_online_key(
            "good-kms:targets"
        )
        _, evil_targets_key = self._make_online_key("evil-kms:targets")
        good_del_signer, good_del_key = self._make_online_key("good-kms:role1")
        _, evil_del_key = self._make_online_key("evil-kms:role1")

        # Known-good root and targets delegate to the trusted online keys
        good_root = Root()
        good_root.add_key(good_targets_key, "targets")
        Metadata(good_root).to_file(os.path.join(prev_dir, "root.json"))

        good_targets = Targets(
            delegations=Delegations(
                keys={good_del_key.keyid: good_del_key},
                roles={
                    "role1": DelegatedRole(
                        "role1", [good_del_key.keyid], 1, True, ["role1/*"]
                    )
                },
            )
        )
        Metadata(good_targets).to_file(os.path.join(prev_dir, "targets.json"))

        # Untrusted branch replaces URIs in root.json and targets.json
        evil_root = Root()
        evil_root.add_key(evil_targets_key, "targets")
        Metadata(evil_root).to_file(os.path.join(cur_dir, "root.json"))

        evil_targets = Targets(
            delegations=Delegations(
                keys={evil_del_key.keyid: evil_del_key},
                roles={
                    "role1": DelegatedRole(
                        "role1", [evil_del_key.keyid], 1, True, ["role1/*"]
                    ),
                    "branchonly": DelegatedRole(
                        "branchonly", [evil_del_key.keyid], 1, True, ["branchonly/*"]
                    ),
                },
            )
        )
        Metadata(evil_targets).to_file(os.path.join(cur_dir, "targets.json"))
        Metadata(Targets()).to_file(os.path.join(cur_dir, "role1.json"))
        Metadata(Targets()).to_file(os.path.join(cur_dir, "branchonly.json"))

        repo = CIRepository(cur_dir, prev_dir)
        seen_uris: list[str] = []

        def fake_from_priv_key_uri(uri: str, _public_key):
            seen_uris.append(uri)
            if uri == "good-kms:targets":
                return good_targets_signer
            if uri == "good-kms:role1":
                return good_del_signer
            raise AssertionError(f"Unexpected untrusted URI used: {uri}")

        with mock.patch(
            "tuf_on_ci._repository.Signer.from_priv_key_uri",
            side_effect=fake_from_priv_key_uri,
        ):
            self.assertTrue(repo.sign("targets"))
            self.assertTrue(repo.sign("role1"))
            # Role only delegated on the unsigned branch must not be signed
            self.assertFalse(repo.sign("branchonly"))

        self.assertEqual(seen_uris, ["good-kms:targets", "good-kms:role1"])
        # Verify signatures were created with the known-good keys
        signed_targets = Metadata.from_file(os.path.join(cur_dir, "targets.json"))
        good_root.verify_delegate(
            "targets", signed_targets.signed_bytes, signed_targets.signatures
        )
        signed_role1 = Metadata.from_file(os.path.join(cur_dir, "role1.json"))
        good_targets.verify_delegate(
            "role1", signed_role1.signed_bytes, signed_role1.signatures
        )

    def test_sign_rejects_non_targets_metadata_and_missing_prev_dir(self):
        """sign() rejects non-Targets payloads, non-targets roles, and prev_dir=None."""
        prev_dir, cur_dir = self._setup_dirs()
        _, good_key = self._make_online_key("good-kms:role1")

        good_targets = Targets(
            delegations=Delegations(
                keys={good_key.keyid: good_key},
                roles={
                    "role1": DelegatedRole(
                        "role1", [good_key.keyid], 1, True, ["role1/*"]
                    )
                },
            )
        )
        Metadata(good_targets).to_file(os.path.join(prev_dir, "targets.json"))
        # Store a Root metadata payload under a targets role filename
        Metadata(Root()).to_file(os.path.join(cur_dir, "role1.json"))

        repo = CIRepository(cur_dir, prev_dir)
        with self.assertRaisesRegex(ValueError, "is not Targets"):
            repo.sign("role1")

        for non_targets in ("root", "timestamp", "snapshot"):
            with self.assertRaisesRegex(ValueError, "Non-targets role"):
                repo.sign(non_targets)

        no_prev_repo = CIRepository(cur_dir)
        with self.assertRaisesRegex(ValueError, "Known-good metadata directory"):
            no_prev_repo.sign("role1")

    def test_online_sign_targets_cli_passes_known_good_prev_dir(self):
        """online_sign_targets clones merge-base and passes prev_dir to CIRepository."""
        captured_prev_dirs: list[str | None] = []

        class FakeRepo:
            def __init__(self, _dir: str, prev_dir: str | None = None):
                captured_prev_dirs.append(prev_dir)

            def is_signed(self, _role: str) -> bool:
                return True

        def fake_git(cmd: list[str]):
            if cmd[:2] == ["branch", "--show-current"]:
                return subprocess.CompletedProcess(cmd, 0, "sign/test\n", "")
            if cmd[:2] == ["rev-parse", "HEAD"]:
                return subprocess.CompletedProcess(cmd, 0, "aaaa1111\n", "")
            if cmd[:1] == ["merge-base"]:
                return subprocess.CompletedProcess(cmd, 0, "bbbb2222\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        runner = CliRunner()
        with (
            mock.patch("tuf_on_ci.signing_event.os.path.exists", return_value=True),
            mock.patch("tuf_on_ci.signing_event._git", side_effect=fake_git),
            mock.patch("tuf_on_ci.signing_event.CIRepository", FakeRepo),
        ):
            res = runner.invoke(online_sign_targets, ["--no-push", "targets"])

        self.assertEqual(res.exit_code, 1)
        self.assertEqual(len(captured_prev_dirs), 1)
        self.assertIsNotNone(captured_prev_dirs[0])
        assert captured_prev_dirs[0] is not None
        self.assertTrue(captured_prev_dirs[0].endswith(os.path.join("", "metadata")))

    def test_get_keys_known_good_keeps_keyowner_and_online_skips_untagged(self):
        """_get_keys(known_good=True) keeps keyowner/online keys and skips untagged."""
        prev_dir, cur_dir = self._setup_dirs()
        _, online_key = self._make_online_key("good-kms:targets")
        offline_key = deepcopy(CryptoSigner.generate_ed25519().public_key)
        offline_key.unrecognized_fields["x-tuf-on-ci-keyowner"] = "@alice"
        untagged_key = deepcopy(CryptoSigner.generate_ed25519().public_key)

        root = Root()
        root.add_key(online_key, "targets")
        root.add_key(offline_key, "targets")
        root.add_key(untagged_key, "targets")
        Metadata(root).to_file(os.path.join(prev_dir, "root.json"))

        repo = CIRepository(cur_dir, prev_dir)
        keyids = {k.keyid for k in repo._get_keys("targets", known_good=True)}
        self.assertEqual(keyids, {online_key.keyid, offline_key.keyid})


if __name__ == "__main__":
    unittest.main()
