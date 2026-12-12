#
# Copyright (c) nexB Inc. and others. All rights reserved.
# ScanCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/nexB/scancode-toolkit for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

import functools
import hashlib
import json
import os

from commoncode.fileutils import create_dir
from commoncode.hash import binary_chunks
from commoncode.hash import hasher_from_chunks
from scancode_config import results_cache_dir


"""
This module provides functions for the storage, retrieval, and organization of
cached ScanCode scanner results.

The cache is stored in the ScanCode .cache directory. Depending on the setup,
this could either be in the .cache directory in the user's home folder for a
particular ScanCode version (in the case of running a ScanCode release) or in
the .cache directory in the ScanCode directory (in the case of running a
ScanCode git checkout).

In the .cache directory, the scanner results for a given Resource is stored in a
directory whose path is created from the sha256 hexdigest of the Resource's
content, its filename and a fingerprint of the active scanners scan options
(such as whether matched license text is included in the results). Inside
the results directory are JSON files with the name of scanners (license,
copyright, etc.) and inside are the cached results.

When the --use-cached-results option is enabled in the ScanCode CLI, during scan
time for a given Resource, we iterate through the active scanners and see if we
have cached results for those already. If we do, we update our results with the
cached data. If not, we add those scanners to a list of scanners to be run.
After scanning, the cache is updated.

Because scanner results depend on the scan options (for instance, license
matches only contain matched text when the --license-text option is used),
cached results must only be reused by a scan run with the same options.
This is why the scanners fingerprint is mixed into the cache index: a scan
run with different options gets a different cache directory and re-runs the
scanners instead of silently reusing stale results.
"""


def compute_scanners_fingerprint(scanners):
    """
    Return a sha256 hexdigest fingerprint of the `scanners` configuration.

    Each scanner is a `Scanner` namedtuple with a `name` and a `function`.
    The function is either a plain callable or a `functools.partial` with
    the scan options bound as keywords (for example `include_text` for the
    license scanner, set by the `--license-text` CLI option, or `threshold`
    for the email and URL scanners). Two scans with the same scanners and
    options produce the same fingerprint; any option change produces a
    different fingerprint.
    """
    scanners_data = []
    for scanner in scanners:
        func = scanner.function
        keywords = {}
        if isinstance(func, functools.partial):
            keywords = func.keywords or {}
            func = func.func
        function_name = getattr(func, '__qualname__', None) or getattr(func, '__name__', None) or repr(func)
        module_name = getattr(func, '__module__', '') or ''
        scanners_data.append({
            'name': scanner.name,
            'function': f'{module_name}.{function_name}',
            'keywords': keywords,
        })
    scanners_data.sort(key=lambda item: item['name'])
    serialized = json.dumps(scanners_data, sort_keys=True, default=str)
    return hashlib.sha256(serialized.encode('utf-8')).hexdigest()


def compute_results_cache_index(location, filename, scanners_fingerprint=''):
    """
    Compute results_cache_index value for a Resource at `location`.

    The index is the sha256 of the Resource content and its `filename`.
    When `scanners_fingerprint` is provided (a fingerprint of the scan
    options of the active scanners, as computed by
    `compute_scanners_fingerprint`), it is mixed in as well, so that cached
    results are only reused by scans run with the same options.
    """
    chunks = binary_chunks(location=location)
    sha256_hasher = hasher_from_chunks(chunks=chunks, name='sha256')
    sha256_hasher.update(filename.encode('utf-8', 'surrogateescape'))
    if scanners_fingerprint:
        sha256_hasher.update(scanners_fingerprint.encode('utf-8'))
    return sha256_hasher.hexdigest()


def get_results_cache_directory_location(results_cache_index, results_cache_dir=results_cache_dir):
    """
    Return the location of the directory containing the cache files for a given
    `results_cache_index` hexstring.

    A example of a `results_cache_index` string is
    "b0e3dd13b9b5980bb1ca7aab89e5490cb136952374489a755947ac004309b035"

    This string is split into three parts containing:
    - the first and second character ("b0")
    - the third and fourth character ("e3")
    - the remaining characters
      ("dd13b9b5980bb1ca7aab89e5490cb136952374489a755947ac004309b035").

    The resulting results_cache_directory_location would be:
    "b0/e3/dd13b9b5980bb1ca7aab89e5490cb136952374489a755947ac004309b035".

    In the cache directory, there would be a series of nested directories
    following the structure and naming above, where the last directory contains
    the results of the scanners run on a resource keyed by
    `results_cache_index`.

    The directories are organized like this to avoid having too many files in a
    single directory when the cache grows larger.
    """
    # Split the hash into two subdirectories using the first two prefix pairs
    prefix1 = results_cache_index[:2]
    prefix2 = results_cache_index[2:4]
    directory_name = results_cache_index[4:]
    return os.path.join(results_cache_dir, prefix1, prefix2, directory_name)


def get_results_cache_file_location(results_cache_index, plugin_name, results_cache_dir=results_cache_dir):
    """
    Return the location of the file containing the cached results of the scanner
    `plugin_name` for a resource keyed by `results_cache_index` hexstring.
    """
    results_cache_directory_location = get_results_cache_directory_location(
        results_cache_index=results_cache_index,
        results_cache_dir=results_cache_dir
    )
    return os.path.join(results_cache_directory_location, plugin_name)


def get_results_cache_data(results_cache_index, plugin_name, results_cache_dir=results_cache_dir):
    """
    Return a mapping containing the results of scan plugin, `plugin_name`, for a
    resource keyed by `resource_cache_index` hexstring. If the cache file does
    not exist, an empty mapping is returned.
    """
    results_cache_file_location = get_results_cache_file_location(
        results_cache_index=results_cache_index,
        plugin_name=plugin_name,
        results_cache_dir=results_cache_dir,
    )
    if os.path.exists(results_cache_file_location):
        try:
            with open(results_cache_file_location) as f:
                return json.load(f)
        except json.JSONDecodeError:
            return {}
    else:
        return {}


def update_results_cache_data(results_cache_index, plugin_name, results, results_cache_dir=results_cache_dir):
    """
    Update the results cache with the `results` of the scanner `plugin_name`
    for the resource keyed by `results_cache_index`.
    """
    results_cache_directory_location = get_results_cache_directory_location(
        results_cache_index=results_cache_index,
        results_cache_dir=results_cache_dir,
    )
    if not os.path.exists(results_cache_directory_location):
        create_dir(results_cache_directory_location)
    results_cache_file_location = os.path.join(results_cache_directory_location, plugin_name)
    with open(results_cache_file_location, 'w') as f:
        json.dump(results, f)
