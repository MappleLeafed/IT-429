#!/usr/bin/env bash
# Creates the three ECS Express Mode services: the scenario server and one device
# agent per user. Each gets its own https://<name>.ecs.<region>.on.aws address, so
# no domain and no certificate are needed -- which matters because a browser will
# only open a camera on a secure context.
#
#   ./deploy/deploy-aws.sh [region] [repository]
#
# Order matters: the devices need the server's URL, so the server is created first.
# The devices do not need to be told their own URL -- TRUST_PROXY_HOST lets them read
# it off the load balancer on the first request and announce it to the server.
set -euo pipefail

REGION="${1:-${AWS_REGION:-ap-south-1}}"
REPO="${2:-metaverse-auth}"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
# CI passes the exact image it just pushed; locally, fall back to :latest.
IMAGE="${IMAGE:-${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/${REPO}:latest}"
EXEC_ROLE="arn:aws:iam::${ACCOUNT}:role/ecsTaskExecutionRole"
INFRA_ROLE="arn:aws:iam::${ACCOUNT}:role/ecsInfrastructureRoleForExpressServices"

create () {  # name  port  json-env  -> prints "<url> <arn>"
  local name="$1" port="$2" env="$3"
  echo "creating ${name} ..." >&2
  aws ecs create-express-gateway-service \
    --region "$REGION" \
    --service-name "$name" \
    --execution-role-arn "$EXEC_ROLE" \
    --infrastructure-role-arn "$INFRA_ROLE" \
    --primary-container "{\"image\":\"${IMAGE}\",\"containerPort\":${port},\"environment\":${env}}" \
    --cpu 0.5 --memory 1 \
    --monitor-resources \
    --query '[service.serviceUrl, service.serviceArn]' --output text
}

url () { aws ecs describe-express-gateway-service --region "$REGION" \
         --service-arn "$1" --query 'service.serviceUrl' --output text; }

read -r SERVER_URL SERVER_ARN <<<"$(create metaverse-auth-server 5000 \
  '[{"name":"ROLE","value":"server"},{"name":"PORT","value":"5000"}]')"
SERVER_URL="${SERVER_URL%/}"
echo "SERVER_SERVICE_ARN  ${SERVER_ARN}"
echo "server URL          ${SERVER_URL}"

for u in alice:5101 bob:5102; do
  name="${u%%:*}"; port="${u##*:}"
  read -r DEV_URL DEV_ARN <<<"$(create "metaverse-auth-${name}" "$port" \
    "[{\"name\":\"ROLE\",\"value\":\"device\"},{\"name\":\"PROFILE\",\"value\":\"${name}\"},\
{\"name\":\"PORT\",\"value\":\"${port}\"},{\"name\":\"SERVER\",\"value\":\"${SERVER_URL}\"},\
{\"name\":\"TRUST_PROXY_HOST\",\"value\":\"1\"},{\"name\":\"BIO_MODE\",\"value\":\"${BIO_MODE:-sim}\"}]")"
  echo "$(echo "$name" | tr '[:lower:]' '[:upper:]')_SERVICE_ARN  ${DEV_ARN}"
  echo "${name} URL            ${DEV_URL%/}"
done

cat <<NOTE

Done. Pin every service to a single task before demonstrating:

  The scenario server keeps the scene and the public-channel mailboxes in this
  process's memory, so a second task would see a different scene and avatar-to-
  avatar authentication would fail intermittently. In the ECS console open each
  service -> Auto scaling -> set minimum and maximum tasks to 1.

Costs run while the services exist (one shared load balancer plus three Fargate
tasks). Delete them when you are finished:

  aws ecs delete-express-gateway-service --region ${REGION} --service-arn <arn>
NOTE
