#!/usr/bin/env bash
# Builds the demo image and pushes it to Amazon ECR.
#
#   ./deploy/build-and-push.sh [region] [repository]
#
# Needs: docker, and an AWS CLI already configured (aws configure / SSO).
set -euo pipefail

REGION="${1:-${AWS_REGION:-ap-south-1}}"
REPO="${2:-metaverse-auth}"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
REGISTRY="${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com"
IMAGE="${REGISTRY}/${REPO}:latest"

echo "account  ${ACCOUNT}"
echo "region   ${REGION}"
echo "image    ${IMAGE}"

aws ecr describe-repositories --repository-names "$REPO" --region "$REGION" >/dev/null 2>&1 \
  || aws ecr create-repository --repository-name "$REPO" --region "$REGION" >/dev/null

aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "$REGISTRY"

# Express Mode runs x86_64 by default; build for it explicitly so this also works
# from an ARM laptop.
docker build --platform linux/amd64 -t "$IMAGE" .
docker push "$IMAGE"

echo
echo "pushed ${IMAGE}"
echo "now run:  ./deploy/deploy-aws.sh ${REGION} ${REPO}"
