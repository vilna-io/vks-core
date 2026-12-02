#!/usr/bin/env python3
"""Release identity regressions; fixtures contain no external dependencies."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('release', Path(__file__).with_name('release-go.py'))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class Identity(unittest.TestCase):
    def test_every_unit_retains_its_directory_prefix(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for unit in release.UNITS:
                directory = root / unit
                directory.mkdir(parents=True, exist_ok=True)
                (directory / 'go.mod').write_text('module example.com/library' + ('' if unit == '.' else '/' + unit) + '\n')
                result = release.candidate(unit, 'v1.2.3', root)
                self.assertEqual(result['tag'], ('' if unit == '.' else unit + '/') + 'v1.2.3')
                self.assertEqual(result['version'], 'v1.2.3')

    def test_invalid_selection_and_versions_fail_before_checks(self):
        for unit, version in [('missing', 'v1.0.0'), (release.UNITS[0], '1.0.0'),
                              (release.UNITS[0], 'v01.0.0'), (release.UNITS[0], 'v1.0.0-01'),
                              (release.UNITS[0], 'v1.0.0;echo unsafe')]:
            with self.assertRaises(ValueError):
                release.candidate(unit, version)

    def test_major_requires_matching_module_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / release.UNITS[0]
            directory.mkdir(parents=True, exist_ok=True)
            (directory / 'go.mod').write_text('module example.com/library\n')
            with self.assertRaises(ValueError):
                release.candidate(release.UNITS[0], 'v2.0.0', root)


if __name__ == '__main__':
    unittest.main()
