FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHON_DOTENV_DISABLED=1
WORKDIR /app
COPY services/users/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 users-service \
    && useradd --no-create-home --uid 10001 --gid 10001 users-service \
    && mkdir /data && chown users-service:users-service /data
COPY app.py security_reports.py ./
COPY services/users/serve.py services/users/rate_limit.py ./services/users/
USER users-service
EXPOSE 8000
STOPSIGNAL SIGINT
CMD ["python", "-m", "services.users.serve"]
