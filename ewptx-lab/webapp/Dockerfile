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
    echo "Welcome to eCorp Shop Documentation\n\nAvailable pages:\n- welcome\n- api-guide\n- faq\n\nInternal API: http://internal-api:5000\nAdmin credentials are in the secrets table." > /app/docs/welcome && \
    echo "API Guide\n\nREST API available at port 8081\nGraphQL endpoint: /api/v1/graphql\nSwagger: /api/v1/swagger.json\n\nAuthentication: Bearer JWT token\nObtain token via POST /api/v1/auth/login" > /app/docs/api-guide && \
    echo "FAQ\n\nQ: How do I import products?\nA: Use the XML import feature at /import\n\nQ: How do I access the admin panel?\nA: Login with admin credentials and visit /dashboard\n\nQ: Where is the internal API?\nA: http://internal-api:5000 (internal network only)" > /app/docs/faq && \
    echo "FLAG{lf1_p4th_tr4v3rs4l_succ3ss}" > /flag.txt && \
    echo "root:x:0:0:root:/root:/bin/bash" > /etc/passwd.bak

EXPOSE 8080

CMD ["python", "app.py"]
