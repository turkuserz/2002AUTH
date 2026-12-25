FROM python:3.12-slim

WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -r requirements.txt && mkdir -p /app/uploads

EXPOSE 8765
CMD ["python", "server.py"]
