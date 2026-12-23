FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd --create-home --shell /bin/bash lacunax && chown -R lacunax:lacunax /app
USER lacunax

EXPOSE 8000 8501
CMD ["uvicorn", "demo.target_api:app", "--host", "127.0.0.1", "--port", "8000"]
