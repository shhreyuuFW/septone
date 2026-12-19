# Reports

This directory contains generated security assessment reports.

## Formats

| Format | Extension | Description |
|--------|-----------|-------------|
| HTML | `.html` | Rich, styled report for browser viewing |
| PDF | `.pdf` | Print-ready document for stakeholders |
| JSON | `.json` | Machine-readable structured report |

## How Reports Are Generated

Reports are automatically created when a scan completes. You can also generate them manually:

- **Dashboard**: Click the download button on any scan result page
- **API**: `GET /api/scan/<id>/report` (HTML) or `GET /api/scan/<id>/report/pdf` (PDF)
- **CLI**: `python src/main.py report`

## Note

Report files are gitignored. This directory will be empty after a fresh clone.
Run a scan to generate reports.
