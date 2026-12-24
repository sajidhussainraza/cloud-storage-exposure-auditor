"""CLI for Cloud Storage Exposure Auditor."""
import argparse, json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
try:
    from cloud_storage_exposure_auditor.core import analyze
except ImportError:  # direct file execution
    from core import analyze

DEMO = json.loads('[{"id": "bucket-prod-backups", "public": false, "encryption": true, "tls_only": true, "versioning": true, "access_logging": true, "retention_days": 90}, {"id": "bucket-old-uploads", "public": true, "encryption": false, "tls_only": false, "versioning": false, "access_logging": false, "retention_days": 7}]')

def main(argv=None):
    ap = argparse.ArgumentParser(description="Cloud Storage Exposure Auditor - Cyber Legends")
    ap.add_argument("input", nargs="?", help="JSON file: list of items (see examples/sample.json)")
    ap.add_argument("--demo", action="store_true", help="run with built-in demo data")
    ap.add_argument("--output", help="write JSON report to this file")
    args = ap.parse_args(argv)
    data = DEMO if (args.demo or not args.input) else json.loads(Path(args.input).read_text(encoding="utf-8"))
    text = json.dumps(analyze(data), indent=2)
    print(text)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
