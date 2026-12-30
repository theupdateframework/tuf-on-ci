import os
import shutil
import subprocess
import unittest
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from tempfile import TemporaryDirectory
from unittest import mock

from securesystemslib.formats import encode_canonical
from securesystemslib.hash import digest
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.metadata import DelegatedRole, Delegations, Metadata, Root, Targets

from tuf_on_ci._repository import CIRepository, _keyid_matches_content
from tuf_on_ci.signing_event import _find_changed_target_roles, _push_signing_event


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


class TestValidateTargetsKeyids(unittest.TestCase):
    """Test keyid content-hash validation for targets metadata (#542)."""

    @staticmethod
    def _compliant_key(signer: CryptoSigner, owner: str) -> SSlibKey:
        key = deepcopy(signer.public_key)
        key.unrecognized_fields["x-tuf-on-ci-keyowner"] = owner
        canonical = encode_canonical(key.to_dict())
        assert canonical is not None
        hasher = digest("sha256")
        hasher.update(canonical.encode())
        key.keyid = hasher.hexdigest()
        return key

    def _make_repo(
        self,
        tmpdir: str,
        *,
        delegated_key_compliant: bool | None = True,
        delegated_role_has_subdelegation_mismatch: bool = False,
    ) -> tuple[CIRepository, str | None]:
        """Build a minimal signed repo in tmpdir with optional targets delegations."""
        expires = datetime.now(UTC) + timedelta(days=30)
        root_signer = CryptoSigner.generate_ed25519()
        targets_signer = CryptoSigner.generate_ed25519()
        online_signer = CryptoSigner.generate_ed25519()

        root_key = self._compliant_key(root_signer, "@root-owner")
        targets_key = self._compliant_key(targets_signer, "@targets-owner")
        online_key = self._compliant_key(online_signer, "@online-owner")

        root = Root(
            version=1,
            expires=expires,
            consistent_snapshot=True,
            unrecognized_fields={"x-tuf-on-ci-expiry-period": 365},
        )
        root.add_key(root_key, "root")
        root.add_key(targets_key, "targets")
        root.add_key(online_key, "snapshot")
        root.add_key(online_key, "timestamp")
        for online_role in ("snapshot", "timestamp"):
            role = root.get_delegated_role(online_role)
            role.unrecognized_fields["x-tuf-on-ci-expiry-period"] = 10
            role.unrecognized_fields["x-tuf-on-ci-signing-period"] = 5

        root_md = Metadata(root)
        root_md.sign(CryptoSigner(root_signer._private_key, root_key))
        root_md.to_file(os.path.join(tmpdir, "root.json"))

        delegations = None
        bad_keyid: str | None = None
        delegated_signer = CryptoSigner.generate_ed25519()
        delegated_key: SSlibKey | None = None
        if delegated_key_compliant is not None:
            delegated_key = self._compliant_key(delegated_signer, "@del-owner")
            if not delegated_key_compliant:
                delegated_key.keyid = "non-compliant-keyid"
                bad_keyid = delegated_key.keyid
            delegations = Delegations(
                keys={delegated_key.keyid: delegated_key},
                roles={
                    "role1": DelegatedRole(
                        name="role1",
                        keyids=[delegated_key.keyid],
                        threshold=1,
                        terminating=False,
                        paths=["role1/*"],
                    )
                },
            )

        targets = Targets(
            version=1,
            expires=expires,
            delegations=delegations,
            unrecognized_fields={"x-tuf-on-ci-expiry-period": 60},
        )
        targets_md = Metadata(targets)
        targets_md.sign(CryptoSigner(targets_signer._private_key, targets_key))
        targets_md.to_file(os.path.join(tmpdir, "targets.json"))

        if delegated_role_has_subdelegation_mismatch and delegated_key is not None:
            sub_signer = CryptoSigner.generate_ed25519()
            sub_key = self._compliant_key(sub_signer, "@sub-owner")
            sub_key.keyid = "bad-subdelegated-keyid"
            bad_keyid = sub_key.keyid
            sub_targets = Targets(
                version=1,
                expires=expires,
                delegations=Delegations(
                    keys={sub_key.keyid: sub_key},
                    roles={
                        "subrole": DelegatedRole(
                            name="subrole",
                            keyids=[sub_key.keyid],
                            threshold=1,
                            terminating=False,
                            paths=["role1/sub/*"],
                        )
                    },
                ),
                unrecognized_fields={"x-tuf-on-ci-expiry-period": 60},
            )
            sub_md = Metadata(sub_targets)
            sub_md.sign(CryptoSigner(delegated_signer._private_key, delegated_key))
            sub_md.to_file(os.path.join(tmpdir, "role1.json"))

        return CIRepository(tmpdir, tmpdir), bad_keyid

    def test_targets_compliant_delegation_keyid_valid(self):
        with TemporaryDirectory() as tmpdir:
            repo, _ = self._make_repo(tmpdir, delegated_key_compliant=True)
            valid, msg = repo._validate_role(repo.root(), "targets")
            self.assertTrue(valid)
            self.assertIsNone(msg)

    def test_targets_without_delegations_valid(self):
        with TemporaryDirectory() as tmpdir:
            repo, _ = self._make_repo(tmpdir, delegated_key_compliant=None)
            valid, msg = repo._validate_role(repo.root(), "targets")
            self.assertTrue(valid)
            self.assertIsNone(msg)

    def test_targets_non_compliant_delegation_keyid_rejected(self):
        with TemporaryDirectory() as tmpdir:
            repo, bad_keyid = self._make_repo(tmpdir, delegated_key_compliant=False)
            valid, msg = repo._validate_role(repo.root(), "targets")
            self.assertFalse(valid)
            self.assertEqual(msg, f"Key {bad_keyid} keyid does not match content hash")

            # Also verify end-to-end CIRepository.status("targets") surfaces the error
            status, _ = repo.status("targets")
            self.assertFalse(status.valid)
            self.assertEqual(
                status.message, f"Key {bad_keyid} keyid does not match content hash"
            )

    def test_targets_non_compliant_keyid_env_var_bypass(self):
        with TemporaryDirectory() as tmpdir:
            repo, bad_keyid = self._make_repo(tmpdir, delegated_key_compliant=False)
            with mock.patch.dict(os.environ, {"TUF_ON_CI_NO_VERIFY_KID": "1"}):
                valid, msg = repo._validate_role(repo.root(), "targets")
                self.assertTrue(valid)
                self.assertIsNone(msg)

            with mock.patch.dict(os.environ, {"TUF_ON_CI_NO_VERIFY_KID": ""}):
                valid, msg = repo._validate_role(repo.root(), "targets")
                self.assertFalse(valid)
                self.assertEqual(
                    msg, f"Key {bad_keyid} keyid does not match content hash"
                )

    def test_delegated_targets_role_non_compliant_keyid_rejected(self):
        with TemporaryDirectory() as tmpdir:
            repo, bad_keyid = self._make_repo(
                tmpdir,
                delegated_key_compliant=True,
                delegated_role_has_subdelegation_mismatch=True,
            )
            valid, msg = repo._validate_role(repo.targets("targets"), "role1")
            self.assertFalse(valid)
            self.assertEqual(msg, f"Key {bad_keyid} keyid does not match content hash")


if __name__ == "__main__":
    unittest.main()
