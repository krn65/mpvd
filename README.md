# mpvd (Mozilla Products Vulnerability Dataset)

### Update
- The following information is up-to-date as of December 13, 2026.
- The data will be updated periodically to account for new vulnerabilities provided in security advisories for updates to Mozilla products.

### Disclaimer
- The dataset is not 100% complete due to unavailable data or other issues encountered while scraping and parsing.
- Noisy data might be present in relation to the provided `vulnerable` and `fixed` source code files. This noisy data comes from files that might be considered irrelevant such as those with certain file extensions or keywords within the filename (e.g. `test`, `readme`, etc.). Although steps have been taken to mitigate these files in the overall dataset, they might still exist in some manner.

### Checking a download

From the repository root, run the offline validator with Python 3.9+ and `bsdtar` with 7z support. macOS includes it. On Debian or Ubuntu, install `libarchive-tools`. No Python packages or collection receipts are required.

```sh
python3 validate.py
```

The script checks `SHA256SUMS`, validates Bugzilla IDs and revision-based filenames in `source_pairs.csv`, and streams both archives without unpacking them to disk. It checks archive names, hashes, file counts and total sizes against the manifests, rejects duplicate or missing indexed files, and verifies both uncompressed file hashes for each pair. On success, it reports the number of checksums and source pairs verified. The script reports the first failure and exits with a nonzero status.

These checks establish consistency within the download. They do not reconstruct the original input tree or independently verify commit ancestry.

### Checking only the checksums

Run `shasum -a 256 -c SHA256SUMS` on macOS or `sha256sum -c SHA256SUMS` on Linux from the repository root. Use the checksum list from the same trusted revision as the data. It covers the data tables, ID lists, enrichment metadata, source pair index, archives and their manifests. Each archive manifest records a hash of the compressed file (`archive_sha256`) and a separate fingerprint of its input tree (`tree_sha256`).

### Choosing source pairs

Use [source_pairs.csv](source_pairs.csv) when you need an explicit revision relationship. Each row links a Bugzilla ID to a repository, original path, fixing commit, parent revision, both archive member names and SHA-256 hashes of their uncompressed bytes. The index includes only commit/parent pairs supported by matching local collection receipts. It can contain multiple rows per bug. Treat revision IDs and hashes as strings.

The archives also contain historical files without this evidence. Some older downloads passed through HTML parsing that could alter source text. A matching checksum confirms agreement with the recorded bytes. It cannot independently establish fidelity to the original repository or prove that a file caused a vulnerability. Missing index entries indicate insufficient evidence for this index. Avoid inferring parent revisions from filename order or equal file counts, since a bug can change the same path several times.

### Summary

This repository contains a dataset of source code files related to the known vulnerabilities in [Mozilla products](https://www.mozilla.org/en-US/security/known-vulnerabilities/). Advisories are available for the following products: [Firefox](https://www.mozilla.org/en-US/security/known-vulnerabilities/firefox/), [Firefox ESR](https://www.mozilla.org/en-US/security/known-vulnerabilities/firefox-esr/), [Firefox for iOS](https://www.mozilla.org/en-US/security/known-vulnerabilities/firefox-for-ios/), [Firefox OS](https://www.mozilla.org/en-US/security/known-vulnerabilities/firefox-os/), [Mozilla VPN](https://www.mozilla.org/en-US/security/known-vulnerabilities/mozilla-vpn/), [Thunderbird](https://www.mozilla.org/en-US/security/known-vulnerabilities/thunderbird/), [Thunderbird ESR](https://www.mozilla.org/en-US/security/known-vulnerabilities/thunderbird-esr/), and [SeaMonkey](https://www.mozilla.org/en-US/security/known-vulnerabilities/seamonkey/).

Additional vulnerability data related to the security advisories as well as the associated Bug IDs are also included.

### Cite
If you plan to use this data for your work, please provide a citation / reference.

Napier, K. Mozilla products vulnerability dataset [Data set]. https://github.com/krn65/mpvd

@misc{Napier_Mozilla_products_vulnerability,
author = {Napier, Kollin},
title = {{Mozilla products vulnerability dataset}},
url = {https://github.com/krn65/mpvd}
}

### Descriptions

The `product_data` folder contains a `.csv` file for each product that provides the following data from available security advisories: `version` (of product that fixed vulnerability), `CVE ID(s)`, `advisory` (ID from Mozilla), `title`, `reporter`, `impact` (defined by Mozilla), `description`, and `Bug ID(s)`. The product security advisory data is sorted in descending order starting with the most recent version.

The `product_bug_ids` folder contains a `.txt` file for each product that provides a list of Bug IDs found within the security advisories for each product. There is also a file titled `all_bug_ids-unique.txt` that provides a combined list of all the Bug IDs from all products which is sorted with duplicates removed.

Eligible file types depend on how the revision was collected. The Firefox GitHub route also supports selected build and configuration inputs, such as WebIDL definitions and `StaticPrefList.yaml`.

The `source_code-vulnerable.7z` file contains a folder of `"vulnerable"` (older) versions of source code files for all products before a vulnerability was fixed. The `source_code-fixed.7z` file contains a folder of `"fixed"` (newer) versions of source code files for all products after a vulnerability was fixed.

- **Note:** A scraped `"vulnerable"` source code file is not necessarily the original state of the file which created the vulnerability. It is just the last instance of the file where the vulnerability was still present (aka the parent revision which comes before the revision that fixed the vulnerability).

Each source code filename is labeled as `bug_id`-`revision_id`-`status`-`original_filename`.`extension`. The `bug_id` refers to the Bugzilla entry. The `revision_id` identifies the revision for that file version, resolved through [Phabricator](https://phabricator.services.mozilla.com/), [Mercurial](https://hg.mozilla.org/), or the [Firefox repository on GitHub](https://github.com/mozilla-firefox/firefox). The `status` refers to either `vulnerable` (old) or `fixed` (new) source code. The `original_filename` represents the name of the file that was changed. When writing the file, the filename was adjusted by replacing backslashes (`\`) with underscores (`_`). The `extension` refers to the file extension.

Each `.7z` archive contains `13,058` source code files from all Mozilla products with a variety of file extensions. Only `4,732` of the total `6,238` unique Bug IDs are represented from the downloaded source code files. The source corpus pairs `fixed` and `vulnerable` versions. The archives may include legacy zero-byte files.

Source collection considers public Bugzilla entries with a status of `Closed` that have either an attachments table or a supported explicit Firefox GitHub landing link. The collector checks supported GitHub landings first and falls back to review attachments when needed.
