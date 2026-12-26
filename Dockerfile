FROM python:3.12-alpine
WORKDIR /app
COPY exporter.py /app/exporter.py
USER 1000:1000
EXPOSE 9108/tcp 1161/udp
CMD ["python3", "/app/exporter.py"]
