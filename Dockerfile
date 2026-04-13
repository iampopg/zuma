FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libpq-dev && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
COPY prowler/requirements.txt prowler-requirements.txt
RUN pip install --no-cache-dir -r requirements.txt -r prowler-requirements.txt

COPY . .

EXPOSE 5000

CMD ["python", "zuma.py"]
