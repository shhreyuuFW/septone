# Stage 1: Build the React + TypeScript Triage Console
FROM node:22-alpine AS web-builder

WORKDIR /web
COPY web/package.json web/package-lock.json* ./
RUN npm ci
COPY web/ ./
RUN npm run build

# Stage 2: Non-root Python 3.12 runtime for Septone v3.0
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r septone && useradd -r -g septone -m -d /home/septone septone

WORKDIR /app
COPY pyproject.toml README.md alembic.ini ./
COPY alembic/ ./alembic/
COPY src/ ./src/

RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir ".[platform]"

COPY --from=web-builder /web/dist /app/web/dist

RUN chown -R septone:septone /app
USER septone

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health')"

CMD ["spt", "serve", "--host", "0.0.0.0", "--port", "8000"]
