# syntax=docker/dockerfile:1

FROM python:3.12-alpine AS base
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# inotify-tools: fallback giam sat file khi khong co auditd (Docker Desktop/Windows)
RUN apk add --no-cache inotify-tools

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY notes ./notes


# --- Target vulnerable (mac dinh khi chay lab) -------------------------------
FROM base AS vuln
COPY app.py ./
COPY flag ./flag
RUN chmod 0644 /app/flag
EXPOSE 5000
CMD ["python", "app.py"]


# --- Target hardened (sau khi va) --------------------------------------------
FROM base AS hardened
COPY app_fixed.py ./app.py
COPY flag ./flag
RUN adduser -D -H -s /sbin/nologin app \
 && chown root:root /app/flag \
 && chmod 0600 /app/flag
USER app
EXPOSE 5000
CMD ["python", "app.py"]
