# One image for every role in the demo. Which one it plays is chosen at run time
# by ROLE, so the scenario server and each user's device agent are the same build
# but separate containers -- the separation the scheme depends on.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONIOENCODING=utf-8 \
    METAVERSE_AUTH_DATA_DIR=/data

# opencv-python links against libGL and libglib even when it never opens a window.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libgl1 libglib2.0-0 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/

# Bake the two OpenCV face models in rather than fetching them on first use: a task
# behind a load balancer may have no outbound internet, and a cold start should not
# wait on a download before the first face scan.
RUN python -c "import sys; sys.path.insert(0, 'src/core'); \
import biometric_camera as b; b.ensure_models()"

COPY deploy/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh && mkdir -p /data

# The scenario server keeps the scene and the public-channel mailboxes in memory,
# so exactly one replica of the server may run. Do not enable autoscaling on it.
EXPOSE 5000
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
