FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHON_DOTENV_DISABLED=1
WORKDIR /app
COPY services/notifications/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 notifications-service \
    && useradd --no-create-home --uid 10001 --gid 10001 notifications-service \
    && mkdir /data && chown notifications-service:notifications-service /data
COPY app.py security_reports.py ./
COPY services/notifications/serve.py ./services/notifications/
USER notifications-service
EXPOSE 8000
STOPSIGNAL SIGINT
CMD ["python", "-m", "services.notifications.serve"]
