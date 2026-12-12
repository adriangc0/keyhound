FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir . && useradd --create-home hound \
 && git config --system --add safe.directory '*'
USER hound
WORKDIR /src
ENTRYPOINT ["keyhound"]
CMD ["scan", "."]
