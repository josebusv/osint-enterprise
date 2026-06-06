FROM python:3.11-slim

# ── System deps ───────────────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    whois curl git && \
    rm -rf /var/lib/apt/lists/*

# ── Python deps ───────────────────────────────────────────────────────────────
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ── App source ────────────────────────────────────────────────────────────────
COPY . .

# ── Storage volume ────────────────────────────────────────────────────────────
RUN mkdir -p storage
VOLUME ["/app/storage"]

# ── Demo mode on by default (no external OSINT tools required) ────────────────
ENV OSINT_DEMO=true

EXPOSE 8501

ENTRYPOINT ["streamlit", "run", "dashboard/app.py", \
            "--server.port=8501", "--server.address=0.0.0.0", \
            "--server.headless=true"]
