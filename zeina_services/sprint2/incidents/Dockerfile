# Service 3: Incident Management (Zeina Sleiman)
# Build context is zeina_services/:  docker build -t sirms-zeina-incidents:sprint2 -f sprint2/incidents/Dockerfile .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

WORKDIR /srv/sirms
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --uid 10001 --no-create-home sirms \
    && mkdir /data && chown sirms:sirms /data

COPY config.py run.py ./
COPY app ./app
COPY database ./database

# Non-secret settings only. SIRMS_SECRET_KEY is given at run time, never in the image.
ENV SIRMS_ENV=production \
    SIRMS_SERVICES=incidents \
    SIRMS_HOST=0.0.0.0 \
    SIRMS_PORT=5003 \
    SIRMS_DATABASE_URI=sqlite:////data/sirms.db

USER sirms
EXPOSE 5003
VOLUME ["/data"]
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5003/health', timeout=2)"
CMD ["python", "run.py"]
