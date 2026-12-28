# Lab-local data network (N6) endpoint, so subscriber traffic never needs a
# route off the host.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 tcpdump && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /dn
COPY dn_server.py ./
ENTRYPOINT ["python", "dn_server.py"]
