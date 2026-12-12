#
# Copyright (c) nexB Inc. and others. All rights reserved.
# ScanCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/nexB/scancode-toolkit for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

import json
from os.path import dirname
from os.path import join

from commoncode.testcase import FileDrivenTesting
from scancode import results_cache


class TestResultsCache(FileDrivenTesting):
    test_data_dir = join(dirname(__file__), 'data')
    test_results_cache = join(test_data_dir, 'results_cache/results')
    test_results_cache_index = "b0e3dd13b9b5980bb1ca7aab89e5490cb136952374489a755947ac004309b035"

    def test_compute_results_cache_index(self):
        test_file_loc = self.get_test_loc('results_cache/package.json')
        results_cache_index = results_cache.compute_results_cache_index(location=test_file_loc, filename='package.json')
        assert results_cache_index == self.test_results_cache_index

    def test_compute_results_cache_index_with_scanners_fingerprint(self):
        test_file_loc = self.get_test_loc('results_cache/package.json')
        # without a fingerprint, the index is unchanged (existing caches
        # keep working for direct callers of this function)
        results_cache_index = results_cache.compute_results_cache_index(location=test_file_loc, filename='package.json')
        assert results_cache_index == self.test_results_cache_index
        # the same fingerprint gives the same index
        index_with_fingerprint = results_cache.compute_results_cache_index(
            location=test_file_loc, filename='package.json', scanners_fingerprint='abc')
        assert results_cache.compute_results_cache_index(
            location=test_file_loc, filename='package.json', scanners_fingerprint='abc') == index_with_fingerprint
        # a different fingerprint gives a different index
        assert results_cache.compute_results_cache_index(
            location=test_file_loc, filename='package.json', scanners_fingerprint='def') != index_with_fingerprint
        # any fingerprint gives a different index than no fingerprint
        assert index_with_fingerprint != results_cache_index

    def test_compute_scanners_fingerprint(self):
        from functools import partial

        from scancode import Scanner
        from scancode.api import get_licenses

        scanners_without_text = [
            Scanner(name='licenses', function=partial(get_licenses, include_text=False))
        ]
        scanners_without_text_again = [
            Scanner(name='licenses', function=partial(get_licenses, include_text=False))
        ]
        scanners_with_text = [
            Scanner(name='licenses', function=partial(get_licenses, include_text=True))
        ]
        fingerprint_without_text = results_cache.compute_scanners_fingerprint(scanners_without_text)
        assert results_cache.compute_scanners_fingerprint(scanners_without_text_again) == fingerprint_without_text
        assert results_cache.compute_scanners_fingerprint(scanners_with_text) != fingerprint_without_text

    def test_scan_resource_does_not_reuse_cached_results_across_scan_options(self):
        """
        Regression test: scanning a file with --license-text must not reuse
        cached license results from a scan run without --license-text, as
        those cached matches do not contain matched text.
        See https://github.com/aboutcode-org/scancode-toolkit/issues/3941
        """
        from licensedcode.plugin_license import LicenseScanner
        from scancode import Scanner
        from scancode.cli import scan_resource

        test_file_loc = self.get_test_loc('license_text/test.txt')
        temp_results_cache_dir = self.get_temp_dir()

        # point the results cache functions at a temp directory: their
        # results_cache_dir argument defaults to the configured cache dir
        # at import time, so patch the defaults for the duration of the test
        old_get_defaults = results_cache.get_results_cache_data.__defaults__
        old_update_defaults = results_cache.update_results_cache_data.__defaults__
        try:
            results_cache.get_results_cache_data.__defaults__ = (temp_results_cache_dir,)
            results_cache.update_results_cache_data.__defaults__ = (temp_results_cache_dir,)

            license_scanner = LicenseScanner()
            scanners_without_text = [
                Scanner(name='licenses', function=license_scanner.get_scanner(license_text=False))
            ]
            scanners_with_text = [
                Scanner(name='licenses', function=license_scanner.get_scanner(license_text=True))
            ]

            # first scan without --license-text populates the cache
            _location, _path, _errors, _time, results_without_text, _timings = scan_resource(
                (test_file_loc, test_file_loc),
                scanners_without_text,
                with_threading=False,
                use_cached_results=True,
            )
            matches_without_text = results_without_text['license_detections'][0]['matches']
            assert matches_without_text
            assert all('matched_text' not in match for match in matches_without_text)

            # second scan with --license-text must re-run the scanner
            # instead of reusing the cached results without matched text
            _location, _path, _errors, _time, results_with_text, _timings = scan_resource(
                (test_file_loc, test_file_loc),
                scanners_with_text,
                with_threading=False,
                use_cached_results=True,
            )
            matches_with_text = results_with_text['license_detections'][0]['matches']
            assert matches_with_text
            assert all('matched_text' in match for match in matches_with_text)
        finally:
            results_cache.get_results_cache_data.__defaults__ = old_get_defaults
            results_cache.update_results_cache_data.__defaults__ = old_update_defaults

    def test_get_results_cache_directory_location(self):
        results_cache_directory_location = results_cache.get_results_cache_directory_location(
            results_cache_index=self.test_results_cache_index,
            results_cache_dir=self.test_results_cache,
        )
        expected_results_cache_directory_location = join(
            self.test_results_cache, 'b0/e3/dd13b9b5980bb1ca7aab89e5490cb136952374489a755947ac004309b035'
        )
        assert results_cache_directory_location == expected_results_cache_directory_location

    def test_get_results_cache_file_location(self):
        for plugin_name in ['copyrights', 'emails', 'info', 'licenses', 'packages', 'urls']:
            results_cache_file_location = results_cache.get_results_cache_file_location(
                results_cache_index=self.test_results_cache_index,
                plugin_name=plugin_name,
                results_cache_dir=self.test_results_cache,
            )
            expected_results_cache_file_location = join(
                self.test_results_cache, 'b0/e3/dd13b9b5980bb1ca7aab89e5490cb136952374489a755947ac004309b035', plugin_name
            )
            assert results_cache_file_location == expected_results_cache_file_location

    def test_get_results_cache_data(self):
        for plugin_name in ['copyrights', 'emails', 'info', 'licenses', 'packages', 'urls']:
            results_cache_data = results_cache.get_results_cache_data(
                results_cache_index=self.test_results_cache_index,
                plugin_name=plugin_name,
                results_cache_dir=self.test_results_cache,
            )
            expected_results_cache_file_location = join(
                self.test_results_cache, 'b0/e3/dd13b9b5980bb1ca7aab89e5490cb136952374489a755947ac004309b035', plugin_name
            )
            with open(expected_results_cache_file_location) as f:
                expected_results_cache_data = json.load(f)
            assert results_cache_data == expected_results_cache_data

    def test_update_results_cache_data(self):
        temp_results_cache_directory_location = self.get_temp_dir()
        test_plugin_name = 'test'
        test_data = {
            'name': 'asdf',
            'version': '1.0.0',
        }
        results_cache.update_results_cache_data(
            results_cache_index=self.test_results_cache_index,
            plugin_name=test_plugin_name,
            results=test_data,
            results_cache_dir=temp_results_cache_directory_location,
        )
        results_cache_file_location = join(
            temp_results_cache_directory_location,
            'b0/e3/dd13b9b5980bb1ca7aab89e5490cb136952374489a755947ac004309b035',
            test_plugin_name
        )
        with open(results_cache_file_location) as f:
            results_cache_data = json.load(f)
        assert results_cache_data == test_data

    def test_get_results_cache_data_with_corrupt_cache_file(self):
        import os
        temp_dir = self.get_temp_dir()
        cache_subdir = join(
            temp_dir,
            'b0', 'e3',
            'dd13b9b5980bb1ca7aab89e5490cb136952374489a755947ac004309b035',
        )
        os.makedirs(cache_subdir)
        corrupt_file = join(cache_subdir, 'licenses')
        with open(corrupt_file, 'w') as f:
            f.write('{broken_json')
        result = results_cache.get_results_cache_data(
            results_cache_index=self.test_results_cache_index,
            plugin_name='licenses',
            results_cache_dir=temp_dir,
        )
        assert result == {}

