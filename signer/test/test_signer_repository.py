import os
import unittest
from tempfile import TemporaryDirectory

from securesystemslib.signer import SSlibKey

from tuf_on_ci_sign._signer_repository import (
    OfflineConfig,
    SignerRepository,
    SignerState,
    _find_changed_roles,
    build_paths,
    set_key_field,
)


class TestUser(unittest.TestCase):
    """Test delegate path generation"""

    def test_build_paths(self):
        paths = build_paths("myrole", SignerRepository.MAX_DEPTH)
        self.assertEqual(
            paths, ["myrole/*", "myrole/*/*", "myrole/*/*/*", "myrole/*/*/*/*"]
        )

    def test_set_key_field(self):
        """Test that set_key_field() modifies the keyid as defined in specification"""
        key = SSlibKey("abcd", "ed25519", "ed25519", {"public": "abcde"})
        expected_id = "3e5e819246b51532a5533efb5d7c3e18ca8e7a7f4d2267644c3e2298ac81de18"

        self.assertEqual(key.keyid, "abcd")
        set_key_field(key, "keyowner", "@testuser")
        self.assertEqual(key.keyid, expected_id)

    def test_mldsa_key_metadata(self):
        """Test that ML-DSA keys in metadata deserialize correctly."""
        from tuf.api.metadata import Metadata, Root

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


if __name__ == "__main__":
    unittest.main()


class TestDelegationStatusLines(unittest.TestCase):
    """Test the change description produced for online delegations"""

    def _repo(self, mutate) -> SignerRepository:
        """Build a signer repository from the test repo, with root.json mutated.

        Only _dir and _prev_dir are needed to produce delegation status lines,
        so the signing event state that __init__ would look for is not set up.
        """
        import json
        import os
        import shutil
        from tempfile import mkdtemp

        src = os.path.join(os.path.dirname(__file__), "..", "..", "repo", "test")
        src = os.path.join(src, "test_repo1")

        prev_dir = mkdtemp()
        cur_dir = mkdtemp()
        self.addCleanup(shutil.rmtree, prev_dir)
        self.addCleanup(shutil.rmtree, cur_dir)
        for d in (prev_dir, cur_dir):
            path = os.path.join(d, "root.json")
            shutil.copyfile(os.path.join(src, "root.json"), path)
            with open(path) as f:
                root = json.load(f)
            # Delegation changes are only described from v2 onwards: at v1 there
            # is no previous delegation set to compare against.
            root["signed"]["version"] = 2
            if d == cur_dir:
                mutate(root["signed"])
            with open(path, "w") as f:
                json.dump(root, f)

        repo = SignerRepository.__new__(SignerRepository)
        repo._dir = cur_dir
        repo._prev_dir = prev_dir
        return repo

    def test_expiry_period_change_is_described(self):
        """A changed online expiry period is reported as such, not as signers."""

        def mutate(signed):
            signed["roles"]["timestamp"]["x-tuf-on-ci-expiry-period"] = 10

        lines = self._repo(mutate)._delegation_status_lines("root")

        self.assertIn(" * Modified online delegations timestamp & snapshot", lines)
        self.assertIn("   * Expiry period: 10 days (was: 4 days)", lines)
        # The signers did not change, so they should not be described as changed.
        self.assertFalse([line for line in lines if "Signers:" in line])

    def test_threshold_change_is_described(self):
        """A changed threshold still reports signers, with a closed paren."""

        def mutate(signed):
            signed["roles"]["timestamp"]["threshold"] = 2

        lines = self._repo(mutate)._delegation_status_lines("root")

        signer_lines = [line for line in lines if "Signers:" in line or "was:" in line]
        self.assertEqual(len(signer_lines), 2)
        self.assertTrue(signer_lines[1].rstrip().endswith(")"), signer_lines[1])

    def test_unchanged_delegation_is_not_reported(self):
        def mutate(signed):
            pass

        lines = self._repo(mutate)._delegation_status_lines("root")

        self.assertFalse([line for line in lines if "Modified" in line])

    def test_rotated_key_is_reported_without_spurious_signer_diff(self):
        """Rotating a key reports Rotated keys even if signer order changes."""

        def mutate(signed):
            root_keyids = signed["roles"]["root"]["keyids"]
            old_kid = root_keyids.pop(0)
            new_kid = "a" * 64
            signed["keys"][new_kid] = dict(signed["keys"][old_kid])
            # Append rotated key at the end to also exercise reordered keyids
            root_keyids.append(new_kid)

        lines = self._repo(mutate)._delegation_status_lines("root")

        self.assertIn(" * Modified delegation root", lines)
        self.assertTrue([line for line in lines if "Rotated keys:" in line], lines)
        self.assertFalse([line for line in lines if "Signers:" in line], lines)

    def test_rotated_online_key_same_provider_is_reported(self):
        """Rotating an online key within the same KMS provider is reported."""

        def mutate(signed):
            ts_keyids = signed["roles"]["timestamp"]["keyids"]
            old_kid = ts_keyids[0]
            new_kid = "b" * 64
            signed["keys"][new_kid] = dict(signed["keys"][old_kid])
            signed["roles"]["timestamp"]["keyids"] = [new_kid]
            signed["roles"]["snapshot"]["keyids"] = [new_kid]

        lines = self._repo(mutate)._delegation_status_lines("root")

        self.assertIn(" * Modified online delegations timestamp & snapshot", lines)
        self.assertTrue([line for line in lines if "Rotated keys:" in line], lines)
        self.assertFalse([line for line in lines if "Signers:" in line], lines)


class TestFindChangedRoles(unittest.TestCase):
    """Test which roles a signing event is considered to have changed"""

    def _dirs(self, *paths: str) -> tuple[str, str]:
        """Return a known-good and a signing event dir holding `paths`"""
        dirs = []
        for _ in range(2):
            temp_dir = TemporaryDirectory()
            self.addCleanup(temp_dir.cleanup)
            for path in paths:
                full_path = os.path.join(temp_dir.name, path)
                os.makedirs(os.path.dirname(full_path), exist_ok=True)
                with open(full_path, "w") as f:
                    f.write("{}")
            dirs.append(temp_dir.name)

        return dirs[0], dirs[1]

    def test_identical_dirs_have_no_changed_roles(self):
        known_good, signing_event = self._dirs(
            "root.json", "targets.json", "root_history/1.root.json"
        )

        self.assertEqual(_find_changed_roles(known_good, signing_event), [])

    def test_changed_role_is_reported(self):
        known_good, signing_event = self._dirs("root.json", "targets.json")
        with open(os.path.join(signing_event, "targets.json"), "w") as f:
            f.write('{"changed": true}')

        self.assertEqual(_find_changed_roles(known_good, signing_event), ["targets"])


class TestRotateSigners(unittest.TestCase):
    """Test key rotation via SignerRepository.set_role_config()"""

    def _make_key(self, owner: str | None, pub: str) -> SSlibKey:
        key = SSlibKey(
            "tmp",
            "ecdsa",
            "ecdsa-sha2-nistp256",
            {"public": pub},
            unrecognized_fields={},
        )
        if owner is not None:
            set_key_field(key, "keyowner", owner)
        return key

    def _make_repo(self, user_name: str, signers: list[str], threshold: int = 1):
        from types import SimpleNamespace

        from tuf.api.metadata import Metadata, Root

        prev_dir = TemporaryDirectory()
        cur_dir = TemporaryDirectory()
        self.addCleanup(prev_dir.cleanup)
        self.addCleanup(cur_dir.cleanup)

        root = Root(version=1)
        root.unrecognized_fields["x-tuf-on-ci-expiry-period"] = 365
        root.unrecognized_fields["x-tuf-on-ci-signing-period"] = 60
        root.roles["root"].threshold = threshold
        for i, owner in enumerate(signers):
            root.add_key(self._make_key(owner, f"old-pub-{i}"), "root")

        md_bytes = Metadata(root).to_bytes()
        for d in (prev_dir.name, cur_dir.name):
            with open(os.path.join(d, "root.json"), "wb") as f:
                f.write(md_bytes)

        user = SimpleNamespace(name=user_name)
        return SignerRepository(cur_dir.name, prev_dir.name, user)  # type: ignore[arg-type]

    def test_rotate_all_as_non_signer(self):
        repo = self._make_repo("@maint", ["@alice", "@bob"], threshold=2)
        self.assertEqual(repo.get_active_signers("root"), ["@alice", "@bob"])

        config = repo.get_role_config("root")
        assert config is not None
        repo.set_role_config("root", config, None, rotate_signers=["@alice", "@bob"])

        self.assertEqual(repo.get_active_signers("root"), [])
        self.assertEqual(repo._invites, {"@alice": ["root"], "@bob": ["root"]})
        self.assertEqual(repo.root().roles["root"].threshold, 2)
        self.assertEqual(repo.unsigned, set())

    def test_rotate_all_as_signer(self):
        repo = self._make_repo("@alice", ["@alice", "@bob"], threshold=2)
        old_keys = {k.keyid for k in repo._get_keys("root")}

        config = repo.get_role_config("root")
        assert config is not None
        new_alice_key = self._make_key(None, "new-alice-pub")
        repo.set_role_config(
            "root", config, new_alice_key, rotate_signers=["@alice", "@bob"]
        )

        self.assertEqual(repo.get_active_signers("root"), ["@alice"])
        self.assertEqual(repo.root().roles["root"].keyids, [new_alice_key.keyid])
        self.assertNotIn(new_alice_key.keyid, old_keys)
        self.assertEqual(repo._invites, {"@bob": ["root"]})
        self.assertEqual(repo.unsigned, set())

    def test_rotate_subset_keeps_other_keys(self):
        repo = self._make_repo("@alice", ["@alice", "@bob"], threshold=2)
        old_alice_id = repo.root().roles["root"].keyids[0]

        config = repo.get_role_config("root")
        assert config is not None
        repo.set_role_config("root", config, None, rotate_signers=["@bob"])

        self.assertEqual(repo.get_active_signers("root"), ["@alice"])
        self.assertEqual(repo.root().roles["root"].keyids, [old_alice_id])
        self.assertEqual(repo._invites, {"@bob": ["root"]})

    def test_rotate_single_signer_marks_unsigned(self):
        repo = self._make_repo("@alice", ["@alice"], threshold=1)
        new_key = self._make_key(None, "new-alice-pub")
        repo.set_role_config(
            "root",
            OfflineConfig(["@alice"], 1, 365, 60),
            new_key,
            rotate_signers=["@alice"],
        )

        self.assertEqual(repo._invites, {})
        self.assertEqual(repo.root().roles["root"].keyids, [new_key.keyid])
        self.assertEqual(repo.unsigned, {"root"})

    def _make_repo_with_targets(self, user_name: str, signers: list[str], threshold=1):
        from types import SimpleNamespace

        from securesystemslib.signer import Signature
        from tuf.api.metadata import Metadata, Root, Targets

        prev_dir = TemporaryDirectory()
        cur_dir = TemporaryDirectory()
        self.addCleanup(prev_dir.cleanup)
        self.addCleanup(cur_dir.cleanup)

        root = Root(version=1)
        root.unrecognized_fields["x-tuf-on-ci-expiry-period"] = 365
        root.unrecognized_fields["x-tuf-on-ci-signing-period"] = 60
        root.roles["root"].threshold = threshold
        root.roles["targets"].threshold = threshold

        targets = Targets(version=8)
        targets.unrecognized_fields["x-tuf-on-ci-expiry-period"] = 365
        targets.unrecognized_fields["x-tuf-on-ci-signing-period"] = 60
        targets_md = Metadata(targets)

        for i, owner in enumerate(signers):
            key = self._make_key(owner, f"old-pub-{i}")
            root.add_key(key, "root")
            root.add_key(key, "targets")
            targets_md.signatures[key.keyid] = Signature(key.keyid, f"deadbeef0{i}")

        root_bytes = Metadata(root).to_bytes()
        targets_bytes = targets_md.to_bytes()
        for d in (prev_dir.name, cur_dir.name):
            with open(os.path.join(d, "root.json"), "wb") as f:
                f.write(root_bytes)
            with open(os.path.join(d, "targets.json"), "wb") as f:
                f.write(targets_bytes)

        user = SimpleNamespace(name=user_name)
        return SignerRepository(cur_dir.name, prev_dir.name, user)  # type: ignore[arg-type]

    def test_rotate_targets_bumps_version_and_clears_old_signatures(self):
        from securesystemslib.signer import Signature

        repo = self._make_repo_with_targets("@alice", ["@alice", "@bob"], threshold=2)
        old_keyids = set(repo.root().roles["targets"].keyids)

        config = repo.get_role_config("targets")
        assert config is not None
        new_alice = self._make_key(None, "new-alice-pub")
        repo.set_role_config(
            "targets", config, new_alice, rotate_signers=["@alice", "@bob"]
        )

        targets_md = repo.open("targets")
        self.assertEqual(targets_md.signed.version, 9)
        self.assertEqual(list(targets_md.signatures.keys()), [new_alice.keyid])
        self.assertTrue(old_keyids.isdisjoint(targets_md.signatures.keys()))
        self.assertEqual(repo.unsigned, {"targets"})

        # Simulate @alice signing v9 before @bob accepts the invite
        targets_md.signatures[new_alice.keyid] = Signature(new_alice.keyid, "cafebabe")
        repo._write("targets", targets_md)

        # When @bob accepts (no revocation), v9 and @alice's signature are preserved
        repo.user.name = "@bob"
        bob_config = repo.get_role_config("targets")
        assert bob_config is not None
        new_bob = self._make_key(None, "new-bob-pub")
        repo.set_role_config("targets", bob_config, new_bob)

        after_bob = repo.open("targets")
        self.assertEqual(after_bob.signed.version, 9)
        self.assertEqual(after_bob.signatures[new_alice.keyid].signature, "cafebabe")
        self.assertIn("targets", repo.unsigned)

    def test_rotate_root_does_not_bump_targets(self):
        repo = self._make_repo_with_targets("@alice", ["@alice"], threshold=1)
        config = repo.get_role_config("root")
        assert config is not None
        new_alice = self._make_key(None, "new-alice-pub")
        repo.set_role_config("root", config, new_alice, rotate_signers=["@alice"])

        self.assertEqual(repo.root().version, 2)
        self.assertEqual(repo.targets().version, 8)

    def test_root_not_requested_to_sign_while_other_invites_open(self):
        """Re-opening the repo while other invitees remain must not ask to sign root."""
        from types import SimpleNamespace

        # Start a rotation of both root and targets as a non-signer maintainer
        repo = self._make_repo_with_targets("@maint", ["@alice", "@bob"], threshold=2)
        for role in ("root", "targets"):
            cfg = repo.get_role_config(role)
            assert cfg is not None
            repo.set_role_config(role, cfg, None, rotate_signers=["@alice", "@bob"])

        # @alice accepts her invites for root and targets
        alice_repo = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@alice"),  # type: ignore[arg-type]
        )
        self.assertEqual(alice_repo.state, SignerState.INVITED)
        new_alice = self._make_key(None, "new-alice-pub")
        for role in alice_repo.invites.copy():
            cfg = alice_repo.get_role_config(role)
            assert cfg is not None
            alice_repo.set_role_config(role, cfg, new_alice)

        # targets can be signed immediately, root is waiting on @bob
        self.assertEqual(alice_repo.unsigned, {"targets"})
        self.assertEqual(alice_repo.waiting_for_invites(), {"root": ["@bob"]})

        # Simulate @alice re-running tuf-on-ci-sign before @bob accepts:
        # root must still not be offered for signing (only targets if unsigned)
        alice_rerun = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@alice"),  # type: ignore[arg-type]
        )
        self.assertEqual(alice_rerun.unsigned, {"targets"})
        self.assertNotIn("root", alice_rerun.unsigned)
        self.assertEqual(alice_rerun.waiting_for_invites(), {"root": ["@bob"]})

        # Non-signer should not see root listed as waiting for their signature
        maint_rerun = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@maint"),  # type: ignore[arg-type]
        )
        self.assertEqual(maint_rerun.state, SignerState.NO_ACTION)
        self.assertEqual(maint_rerun.waiting_for_invites(), {})

        # Once @bob accepts, root becomes signable for @alice
        bob_repo = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@bob"),  # type: ignore[arg-type]
        )
        new_bob = self._make_key(None, "new-bob-pub")
        for role in bob_repo.invites.copy():
            cfg = bob_repo.get_role_config(role)
            assert cfg is not None
            bob_repo.set_role_config(role, cfg, new_bob)

        self.assertEqual(bob_repo.unsigned, {"root", "targets"})
        self.assertEqual(bob_repo.waiting_for_invites(), {})

        alice_after_bob = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@alice"),  # type: ignore[arg-type]
        )
        self.assertEqual(alice_after_bob.state, SignerState.SIGNATURE_NEEDED)
        self.assertEqual(alice_after_bob.unsigned, {"root", "targets"})
        self.assertEqual(alice_after_bob.waiting_for_invites(), {})

    def test_accepting_targets_invite_blocked_by_delegated_role_invite(self):
        """Do not mark targets unsigned while a delegated sub-role has open invites."""
        from types import SimpleNamespace

        repo = self._make_repo_with_targets("@maint", ["@alice"], threshold=1)
        # Create a delegated role under targets with an open invite for @carol
        repo.set_role_config("subrole", OfflineConfig(["@carol"], 1, 365, 60), None)
        # Also rotate @alice on targets
        targets_cfg = repo.get_role_config("targets")
        assert targets_cfg is not None
        repo.set_role_config("targets", targets_cfg, None, rotate_signers=["@alice"])

        alice_repo = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@alice"),  # type: ignore[arg-type]
        )
        cfg = alice_repo.get_role_config("targets")
        assert cfg is not None
        alice_repo.set_role_config("targets", cfg, self._make_key(None, "new-alice"))

        self.assertNotIn("targets", alice_repo.unsigned)
        self.assertEqual(alice_repo.waiting_for_invites(), {"targets": ["@carol"]})

    def test_root_only_blocked_on_invites_is_no_action(self):
        """Re-opening when only a blocked role changed must report NO_ACTION."""
        from types import SimpleNamespace

        repo = self._make_repo("@alice", ["@alice", "@bob"], threshold=2)
        cfg = repo.get_role_config("root")
        assert cfg is not None
        repo.set_role_config(
            "root",
            cfg,
            self._make_key(None, "new-alice-pub"),
            rotate_signers=["@alice", "@bob"],
        )

        alice_rerun = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@alice"),  # type: ignore[arg-type]
        )
        self.assertEqual(alice_rerun.state, SignerState.NO_ACTION)
        self.assertEqual(alice_rerun.unsigned, set())
        self.assertEqual(alice_rerun.waiting_for_invites(), {"root": ["@bob"]})

    def test_adding_invite_without_delegator_change_prunes_unsigned(self):
        """Adding an invite whose delegator edit aborts must prune self.unsigned."""
        from types import SimpleNamespace

        repo = self._make_repo_with_targets("@alice", ["@alice"], threshold=1)
        # Modify root expiry so root is in self.unsigned on reopen
        root_cfg = repo.get_role_config("root")
        assert root_cfg is not None
        root_cfg.expiry_period = 300
        repo.set_role_config("root", root_cfg, None)

        alice_repo = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@alice"),  # type: ignore[arg-type]
        )
        self.assertEqual(alice_repo.unsigned, {"root"})

        # Add @bob to targets without changing threshold: edit_root() aborts
        targets_cfg = alice_repo.get_role_config("targets")
        assert targets_cfg is not None
        targets_cfg.signers.append("@bob")
        alice_repo.set_role_config("targets", targets_cfg, None)

        self.assertEqual(alice_repo.unsigned, set())
        self.assertEqual(alice_repo.waiting_for_invites(), {"root": ["@bob"]})

    def test_adding_signer_without_delegator_change_reports_waiting(self):
        """Adding a signer with unchanged threshold still reports waiting delegator."""
        from types import SimpleNamespace

        repo = self._make_repo_with_targets("@alice", ["@alice"], threshold=1)
        targets_cfg = repo.get_role_config("targets")
        assert targets_cfg is not None
        targets_cfg.signers.append("@bob")
        repo.set_role_config("targets", targets_cfg, None)

        # Neither root.json nor targets.json changed on disk
        self.assertEqual(_find_changed_roles(repo._prev_dir, repo._dir), [])
        self.assertEqual(repo.unsigned, set())
        self.assertEqual(repo.waiting_for_invites(), {"root": ["@bob"]})

        alice_rerun = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@alice"),  # type: ignore[arg-type]
        )
        self.assertEqual(alice_rerun.state, SignerState.NO_ACTION)
        self.assertEqual(alice_rerun.unsigned, set())
        self.assertEqual(alice_rerun.waiting_for_invites(), {"root": ["@bob"]})

        maint_rerun = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@maint"),  # type: ignore[arg-type]
        )
        self.assertEqual(maint_rerun.waiting_for_invites(), {})

    def test_stale_invites_preserve_unsigned_roles(self):
        """Clearing stale invites when user's key is already present still signs."""
        import json
        from types import SimpleNamespace

        repo = self._make_repo_with_targets("@alice", ["@alice"], threshold=1)
        # Invite @bob to root and targets
        for role in ("root", "targets"):
            cfg = repo.get_role_config(role)
            assert cfg is not None
            cfg.signers.append("@bob")
            repo.set_role_config(role, cfg, None)

        # Simulate a prior partial run: @bob's key is already in root.json (v2,
        # unsigned) for both root and targets, while .signing-event-state still
        # lists @bob's invites and targets.json is unchanged.
        bob_repo_run1 = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@bob"),  # type: ignore[arg-type]
        )
        bob_key_run1 = self._make_key(None, "bob-pub")
        for role in bob_repo_run1.invites.copy():
            cfg = bob_repo_run1.get_role_config(role)
            assert cfg is not None
            bob_repo_run1.set_role_config(role, cfg, bob_key_run1)

        # Re-introduce stale .signing-event-state
        with open(os.path.join(repo._dir, ".signing-event-state"), "w") as f:
            json.dump({"invites": {"@bob": ["root", "targets"]}}, f)

        bob_repo_run2 = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@bob"),  # type: ignore[arg-type]
        )
        self.assertEqual(bob_repo_run2.state, SignerState.INVITED)
        self.assertEqual(bob_repo_run2.unsigned, set())

        fresh_key = self._make_key(None, "bob-pub")
        for role in bob_repo_run2.invites.copy():
            cfg = bob_repo_run2.get_role_config(role)
            assert cfg is not None
            bob_repo_run2.set_role_config(role, cfg, fresh_key)

        self.assertEqual(bob_repo_run2._invites, {})
        self.assertEqual(bob_repo_run2.unsigned, {"root", "targets"})
        self.assertNotIn("x-tuf-on-ci-keyowner", fresh_key.unrecognized_fields)

    def test_cancelling_invite_unblocks_modified_delegator(self):
        """Removing a blocking invite via set_role_config unblocks delegator signing."""
        from types import SimpleNamespace

        repo = self._make_repo_with_targets("@alice", ["@alice"], threshold=1)
        root_cfg = repo.get_role_config("root")
        assert root_cfg is not None
        root_cfg.expiry_period = 300
        repo.set_role_config("root", root_cfg, None)

        targets_cfg = repo.get_role_config("targets")
        assert targets_cfg is not None
        targets_cfg.signers.append("@bob")
        repo.set_role_config("targets", targets_cfg, None)

        alice_repo = SignerRepository(
            repo._dir,
            repo._prev_dir,
            SimpleNamespace(name="@alice"),  # type: ignore[arg-type]
        )
        self.assertEqual(alice_repo.unsigned, set())

        # Remove @bob from targets without changing threshold (edit_root aborts)
        targets_cfg2 = alice_repo.get_role_config("targets")
        assert targets_cfg2 is not None
        targets_cfg2.signers.remove("@bob")
        alice_repo.set_role_config("targets", targets_cfg2, None)

        self.assertEqual(alice_repo.unsigned, {"root"})
        self.assertEqual(alice_repo.waiting_for_invites(), {})
