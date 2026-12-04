FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHON_DOTENV_DISABLED=1
WORKDIR /app
COPY services/audit/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 audit-service \
    && useradd --no-create-home --uid 10001 --gid 10001 audit-service \
    && mkdir /data && chown audit-service:audit-service /data
COPY app.py security_reports.py ./
COPY services/audit/serve.py ./services/audit/
USER audit-service
EXPOSE 8000
STOPSIGNAL SIGINT
CMD ["python", "-m", "services.audit.serve"]
