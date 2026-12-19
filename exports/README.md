# Exports

This directory contains exported scan data for external analysis.

## Formats

| Format | Extension | Use Case |
|--------|-----------|----------|
| JSON | `.json` | CI/CD integration, automation, programmatic analysis |
| CSV | `.csv` | Spreadsheet analysis, import to other tools |

## How Exports Are Generated

- **Dashboard**: Use the export buttons on a scan result page
- **API**: `GET /api/scan/<id>/export` (JSON) or `GET /api/scan/<id>/export/csv` (CSV)

## Note

Export files are gitignored. This directory will be empty after a fresh clone.
