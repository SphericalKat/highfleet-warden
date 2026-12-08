FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir .

ENV WARDEN_HOST=0.0.0.0 WARDEN_PORT=8085

EXPOSE 8085
CMD ["highfleet-warden"]
