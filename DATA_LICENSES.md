# Data and licences

| Data | Source | Terms, as written there | Fetched | In this repo |
|---|---|---|---|---|
| CVE List, release `cve_2026-12-30_2300Z`, 436,363 published records | https://github.com/CVEProject/cvelistV5/releases, one direct download | CVE Terms of Use, quoted below. Read in the source of the CVE website's terms page, https://github.com/CVEProject/cve-website/blob/dev/src/views/Legal/TermsOfUse.vue (shown at https://www.cve.org/Legal/TermsOfUse) | 2026-12-31 | Four descriptions with their published scores (`examples/holes.json`), and what the model learned: words, word pairs and their weights (`src/cvejudge/model.json.gz`). The rest is not included |
| CVSS 3.1 specification | https://www.first.org/cvss/v3.1/specification-document | "While FIRST owns all right and interest in CVSS, it licenses it to the public freely for use, subject to the conditions below." Users must "give proper attribution, where applicable, that CVSS is owned by FIRST and used by permission", and whoever publishes scores must give "both the score and the scoring vector" | 2026-12-31 | The formula and its constants. The meanings of the values are in new words |

No data from the US National Vulnerability Database is used or included.

## CVE

Copyright © 1999-2026, The MITRE Corporation. CVE and the CVE logo are registered trademarks of The MITRE Corporation.

> CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.

> ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN PROVIDED BY MITRE ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS, AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

The MIT licence in `LICENSE` covers the code only.
