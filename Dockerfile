# One image for every role in the demo. Which one it plays is chosen at run time
# by ROLE, so the scenario server and each user's device agent are the same build
# but separate containers -- the separation the scheme depends on.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONIOENCODING=utf-8 \
    METAVERSE_AUTH_DATA_DIR=/data

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY deploy/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh && mkdir -p /data

# The scenario server keeps the scene and the public-channel mailboxes in memory,
# so exactly one replica of the server may run. Do not enable autoscaling on it.
EXPOSE 5000
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
