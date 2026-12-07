import os
import unittest
from tempfile import TemporaryDirectory

from tuf_on_ci_sign.import_repo import _find_roles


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


if __name__ == "__main__":
    unittest.main()
