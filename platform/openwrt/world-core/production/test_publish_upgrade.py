import hashlib
from pathlib import Path
import tempfile
import unittest

from publish_upgrade import verify_parent


class ParentBundleTests(unittest.TestCase):
    def test_selecting_a_retained_parent_preserves_the_name_and_digest_checks(self):
        data = b"fixture parent"
        expected = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as temp:
            releases = Path(temp)
            name = "Elysium-OS-x86-64-r1249-Single-Update.elyupd"
            retained = releases / "r1249-candidate"
            retained.mkdir()
            actual = retained / name
            actual.write_bytes(data)

            verify_parent(releases, actual, 1250, expected)
            with self.assertRaises(ValueError):
                verify_parent(releases, None, 1250, expected)

            wrong_name = retained / "other.elyupd"
            wrong_name.write_bytes(data)
            with self.assertRaises(ValueError):
                verify_parent(releases, wrong_name, 1250, expected)

            (releases / name).write_bytes(data)
            verify_parent(releases, None, 1250, expected)
            actual.write_bytes(b"different contents")
            with self.assertRaises(ValueError):
                verify_parent(releases, actual, 1250, expected)


if __name__ == "__main__":
    unittest.main()
