FROM python:3.12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    gcc default-libmysqlclient-dev pkg-config libxml2-dev libxslt1-dev libffi-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/docs && \
    echo "DarkNet Market Documentation\n\nEndpoints:\n- Web: :8080\n- API: :8081\n- Node: :3000\n- Gateway: :8888 (internal)\n- Internal: :5000 (internal)\n\nSee /api/v2 and /node/api for API docs." > /app/docs/index && \
    echo "API Documentation\n\nREST API: :8081/api/v2\nGraphQL: :8081/api/v2/graphql\nNode: :3000/node/api\nWebSocket: ws://:3000/node/ws\n\nAuth: Bearer JWT or X-API-Token\nGateway: X-Gateway-Key header" > /app/docs/api && \
    echo "FAQ\n\nQ: How to import data?\nA: XML or JSON via /import\n\nQ: Where is admin?\nA: Login as admin, visit /dashboard\n\nQ: Internal services?\nA: gateway:8888 -> internal-svc:5000" > /app/docs/faq && \
    echo "FLAG{lf1_d0ubl3_3nc0d1ng_byp4ss}" > /flag.txt && \
    echo "DB_BACKUP_KEY=emk_AESGCM256_deadbeefcafebabe1337\nADMIN_PASS=admin2024!\nFLAG=FLAG{b4ckup_f1l3_3xp0s3d}" > /app/db_schema_backup.sql

EXPOSE 8080

CMD ["python", "app.py"]
