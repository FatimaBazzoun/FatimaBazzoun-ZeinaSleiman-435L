FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHON_DOTENV_DISABLED=1
WORKDIR /app
COPY services/threats/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 threats-service \
    && useradd --no-create-home --uid 10001 --gid 10001 threats-service \
    && mkdir /data && chown threats-service:threats-service /data
COPY app.py security_reports.py ./
COPY services/threats/serve.py ./services/threats/
USER threats-service
EXPOSE 8000
STOPSIGNAL SIGINT
CMD ["python", "-m", "services.threats.serve"]
