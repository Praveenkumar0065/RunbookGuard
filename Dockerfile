FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN python scripts/get_opa.py && chmod 755 bin/opa && useradd --create-home app
USER app
ENV PORT=8000
CMD ["sh", "-c", "exec uvicorn runbookguard.app:app --host 0.0.0.0 --port ${PORT}"]
