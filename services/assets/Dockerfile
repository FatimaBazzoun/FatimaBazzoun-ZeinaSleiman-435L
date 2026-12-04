FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHON_DOTENV_DISABLED=1
WORKDIR /app
COPY services/assets/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 assets-service \
    && useradd --no-create-home --uid 10001 --gid 10001 assets-service \
    && mkdir /data && chown assets-service:assets-service /data
COPY app.py security_reports.py ./
COPY services/assets/serve.py services/assets/cache.py ./services/assets/
USER assets-service
EXPOSE 8000
STOPSIGNAL SIGINT
CMD ["python", "-m", "services.assets.serve"]
