FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends xmlsec1 && rm -rf /var/lib/apt/lists/*
ARG APP
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ${APP}/ common/ scripts/make_metadata.py scripts/make_users.py ./
CMD ["sh", "-c", "python redirect.py & exec gunicorn -w 1 --threads 8 -b 0.0.0.0:8443 --certfile /data/keys/tls.crt --keyfile /data/keys/tls.key app:app"]
