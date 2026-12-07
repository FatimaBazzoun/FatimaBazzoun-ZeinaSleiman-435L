# Service 7: Vulnerability Management (Zeina Sleiman)
# Build context is the repository root:
#   docker build -t sirms-zeina-vulnerabilities:sprint2 -f zeina_services/s2/vulnerabilities/Dockerfile .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHON_DOTENV_DISABLED=1

WORKDIR /srv/sirms
COPY zeina_services/s2/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --uid 10001 --no-create-home sirms \
    && mkdir /data && chown sirms:sirms /data

# Sprint I application (unchanged) and the Sprint II service layer
COPY app.py security_reports.py ./
COPY zeina_services/s2/*.py ./zeina_services/s2/

# Non-secret settings only. JWT_SECRET_KEY is given at run time, never in the image.
ENV S2_ENV=production \
    S2_SERVICE=vulnerabilities \
    S2_HOST=0.0.0.0 \
    S2_PORT=8000 \
    SQLALCHEMY_DATABASE_URI=sqlite:////data/sirms.db

USER sirms
EXPOSE 8000
VOLUME ["/data"]
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import socket; socket.create_connection(('127.0.0.1', 8000), 2).close()"
CMD ["python", "-m", "zeina_services.s2.serve"]
