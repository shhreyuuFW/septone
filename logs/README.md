# Logs

Runtime log output from the scanner and dashboard.

## Files

- `scanner.log` — Main application log (auto-created on startup)

## Configuration

Logging is configured in `config.yaml` under the `logging` section:

```yaml
logging:
  level: INFO           # DEBUG, INFO, WARNING, ERROR
  file: ./logs/scanner.log
  console: true         # Also print to stdout
  max_bytes: 10485760   # 10 MB max file size
  backup_count: 5       # Keep 5 rotated log files
  redact_pii: true      # Scrub tokens/passwords from log output
```

## Note

Log files are gitignored. This directory will be empty after a fresh clone.
