FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# Train the bootstrap model at build time so the first request is fast
RUN python scripts/generate_dataset.py && python -c "from app.detection.ml_model import TextModel; TextModel().pipe"
ENV SMAI_DB=/data/securemessageai.db
VOLUME /data
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
