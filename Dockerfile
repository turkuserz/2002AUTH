FROM python:3.12-slim

WORKDIR /app
COPY . .
RUN mkdir -p /app/uploads

EXPOSE 8765
CMD ["python", "server.py"]
