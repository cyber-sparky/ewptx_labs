FROM python:3.12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    gcc default-libmysqlclient-dev pkg-config libxml2-dev libxslt1-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

RUN mkdir -p /app/docs && \
    echo "Shadow Corp Internal Documentation\nServices: nginx:80, webapp:8080, api-gateway:3000, auth-svc:9000\nInternal: pdf-service:8888, webhook-svc:6666, internal-vault:7777\nRedis: redis:6379 (pass: r3d1s_sh4d0w_p4ss_2024)" > /app/docs/index && \
    echo "FLAG{xslt_1nj3ct10n_f1l3_r34d}" > /flag.txt && \
    echo "FLAG{lf1_1ns4n3_byp4ss}" > /etc/shadow_flag

EXPOSE 8080
CMD ["python", "app.py"]
