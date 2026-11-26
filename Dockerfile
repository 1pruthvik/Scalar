# Reproducible offline Linux container environment matching judging runtime
FROM python:3.12-slim

WORKDIR /app

# Install build essentials for C extension compiling if required
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    git \
    && rm -rf /var/lib/apt/lists/*

# Copy project files
COPY pyproject.toml requirements.txt requirements-dev.txt README.md ./
COPY trustledger/ ./trustledger/
COPY fixtures/ ./fixtures/
COPY tests/ ./tests/
COPY eval/ ./eval/
COPY bench/ ./bench/
COPY demo/ ./demo/
COPY docs/ ./docs/
COPY track4_service.py team_app.py threat-model.json tasks.py Makefile ./

# Install pinned dependencies
RUN pip install --no-cache-dir -r requirements-dev.txt && \
    pip install --no-cache-dir -e .

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# Default command runs full verification
CMD ["python", "tasks.py", "verify-clean"]
