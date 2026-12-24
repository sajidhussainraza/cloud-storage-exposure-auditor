![Cloud Storage Exposure Auditor banner](assets/banner.png)

# Cloud Storage Exposure Auditor

Audits exported cloud storage configuration (S3 buckets, Azure Blob, GCS) for public access, missing encryption, versioning, access logging, TLS-only policies and short retention. Works on JSON exports, no cloud credentials needed.

![Cyber Legends logo](assets/cyber-legends-logo.png)

**Cyber Legends** - Imagin The Possibility - https://cyberlegends.org - info@cyberlegends.org
Author: Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
Domain: Cloud Security | Topics: `cloud-security` `storage` `s3` `azure-blob` `gcs` `cis-benchmark` `python`

## Sample output chart

![Sample chart](assets/chart.png)

## Checks

| ID | Severity | Finding |
|---|---|---|
| ST-01 | critical | Storage is publicly accessible |
| ST-02 | high | Encryption at rest is not enabled |
| ST-03 | high | TLS-only access is not enforced |
| ST-04 | medium | Versioning is not enabled |
| ST-05 | medium | Access logging is not enabled |
| ST-06 | medium | Retention is under 30 days |

Risk score per item: critical 40, high 25, medium 12, low 5, capped at 100.
Grades: critical (70+), high (40+), medium (15+), low (1+), clean (0).

## Quick start

No dependencies. Python 3.9+.

```bash
git clone https://github.com/sajidhussainraza/cloud-storage-exposure-auditor.git
cd cloud-storage-exposure-auditor
python3 src/cloud_storage_exposure_auditor/cli.py --demo
python3 src/cloud_storage_exposure_auditor/cli.py examples/sample.json --output report.json
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Input format

A JSON list of items, each an object with an `id` plus the fields the checks
read. See `examples/sample.json` (one clean item, one risky item). Use
sanitized exports only - never real secrets or credentials.

## Standards mapping

- **CIS Benchmarks (AWS/Azure/GCP)** - Configuration checks modelled here
- **ISO/IEC 27001:2022 A.8.9** - Configuration management
- **NIST SP 800-53** - Control families mapped in docs/standards-mapping.md
- **CSA Cloud Controls Matrix** - Cloud control domains

Full table: [docs/standards-mapping.md](docs/standards-mapping.md)

## Why this exists

Security, GRC and audit teams repeat this analysis in spreadsheets before
every assessment. This tool makes it repeatable, testable and
evidence-friendly: same input, same output, every time.

## Responsible use

Use only on systems and data you own or are authorized to assess. Outputs
support professional judgement; they do not replace a certified auditor,
assessor or legal advice.

## License

MIT - see [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
