#!/usr/bin/env python3
"""Write or check the SPDX 2.3 bill of materials of the library.

    python3 tools/generate_sbom.py            write sbom/norxs-soa-gateway.spdx.json
    python3 tools/generate_sbom.py --check    exit 1 when the file does not match the source tree

The version comes from CMakeLists.txt, the checksums from the files. SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
Copyright (c) 2026 norxs Technology LLC. All rights reserved.
"""
import datetime
import glob
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SBOM = os.path.join(ROOT, 'sbom', 'norxs-soa-gateway.spdx.json')
LICENSE_ID = 'LicenseRef-norxs-RI-1.0'
COPYRIGHT = 'Copyright (c) 2026 norxs Technology LLC. All rights reserved.'
URL = 'https://github.com/norxs-tech/vehicle-soa-gateway'


def read(name):
    with open(os.path.join(ROOT, name), 'rb') as f:
        return f.read()


def document(created):
    version = re.search(rb'project\([^)]*?VERSION\s+([0-9.]+)', read('CMakeLists.txt'), re.S).group(1).decode()
    names = ['CMakeLists.txt'] + sorted(os.path.relpath(p, ROOT) for p in glob.glob(ROOT + '/include/*.hpp') + glob.glob(ROOT + '/src/*.cpp'))
    files = [{'fileName': './' + n, 'SPDXID': f'SPDXRef-File-{i:03d}',
              'checksums': [{'algorithm': 'SHA1', 'checksumValue': hashlib.sha1(read(n), usedforsecurity=False).hexdigest()},
                            {'algorithm': 'SHA256', 'checksumValue': hashlib.sha256(read(n)).hexdigest()}],
              'licenseConcluded': LICENSE_ID, 'copyrightText': COPYRIGHT} for i, n in enumerate(names)]
    # SPDX 2.3, 7.9: the SHA-1 over the sorted SHA-1 values of the files.
    sums = ''.join(sorted(f['checksums'][0]['checksumValue'] for f in files))
    package = 'SPDXRef-Package-soa-gateway'
    return {
        'spdxVersion': 'SPDX-2.3', 'dataLicense': 'CC0-1.0', 'SPDXID': 'SPDXRef-DOCUMENT',
        'name': f'norxs-soa-gateway-{version}',
        'documentNamespace': f'https://norxs.com/spdx/norxs-soa-gateway-{version}',
        'creationInfo': {'created': created, 'creators': ['Organization: norxs Technology LLC', 'Tool: tools/generate_sbom.py'], 'licenseListVersion': '3.23'},
        'hasExtractedLicensingInfos': [{
            'licenseId': LICENSE_ID, 'name': 'norxs Reference Implementation License v1.0',
            'extractedText': 'See LICENSE file in repository root. Proprietary source-available license; commercial use requires a separate agreement with norxs Technology LLC.',
            'seeAlsos': [URL + '/blob/main/LICENSE']}],
        'packages': [
            {'name': 'norxs-soa-gateway', 'SPDXID': package, 'versionInfo': version, 'supplier': 'Organization: norxs Technology LLC',
             'downloadLocation': URL, 'filesAnalyzed': True,
             'packageVerificationCode': {'packageVerificationCodeValue': hashlib.sha1(sums.encode(), usedforsecurity=False).hexdigest()},
             'licenseConcluded': LICENSE_ID, 'licenseDeclared': LICENSE_ID, 'licenseInfoFromFiles': [LICENSE_ID], 'copyrightText': COPYRIGHT,
             'primaryPackagePurpose': 'LIBRARY',
             'description': 'Reference implementation of a service-oriented vehicle gateway in C++14. No third-party runtime dependencies.',
             'hasFiles': [f['SPDXID'] for f in files]},
            {'name': 'googletest', 'SPDXID': 'SPDXRef-Package-googletest', 'versionInfo': '>=1.12', 'supplier': 'Organization: Google LLC',
             'downloadLocation': 'https://github.com/google/googletest', 'filesAnalyzed': False, 'licenseConcluded': 'BSD-3-Clause',
             'licenseDeclared': 'BSD-3-Clause', 'copyrightText': 'Copyright 2008 Google Inc.', 'primaryPackagePurpose': 'FRAMEWORK',
             'comment': 'Used by the tests only (-DBUILD_TESTS=ON). Neither distributed with the library nor linked into it.'}],
        'files': files,
        'relationships': [
            {'spdxElementId': 'SPDXRef-DOCUMENT', 'relationshipType': 'DESCRIBES', 'relatedSpdxElement': package},
            {'spdxElementId': 'SPDXRef-Package-googletest', 'relationshipType': 'TEST_DEPENDENCY_OF', 'relatedSpdxElement': package}]
        + [{'spdxElementId': package, 'relationshipType': 'CONTAINS', 'relatedSpdxElement': f['SPDXID']} for f in files],
    }


def main():
    try:
        with open(SBOM, encoding='utf-8') as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = {}
    created = old.get('creationInfo', {}).get('created', '')
    if document(created) == old:
        print(f"SBOM matches the source tree: {old['name']}, {len(old['files'])} files")
        return 0
    if '--check' in sys.argv[1:]:
        print('SBOM does not match the source tree. Run: python3 tools/generate_sbom.py')
        return 1
    now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    with open(SBOM, 'w', encoding='utf-8') as f:
        json.dump(document(now), f, indent=2, ensure_ascii=False)
        f.write('\n')
    print('SBOM written')
    return 0


if __name__ == '__main__':
    sys.exit(main())
