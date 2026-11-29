FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cripto.py mensageiro.py ./

CMD ["sleep", "infinity"]
