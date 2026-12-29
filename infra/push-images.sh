#!/usr/bin/env bash
set -euo pipefail

# Build and push ARTO container images to ECR
# Run: bash infra/push-images.sh

REGION="eu-west-1"
ACCOUNT="${AWS_ACCOUNT_ID:-$(aws sts get-caller-identity --query Account --output text)}"
REGISTRY="${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com"

echo "=== ARTO Container Build & Push ==="
echo "Registry: $REGISTRY"
echo ""

# Login to ECR
echo "[1/4] Logging into ECR..."
aws ecr get-login-password --region "$REGION" | \
  docker login --username AWS --password-stdin "$REGISTRY"

# Build and push each service
declare -A SERVICES=(
  ["arto-tessera"]="tessera"
  ["arto-vestigia"]="vestigia"
  ["arto-verityflux"]="verityflux-v2"
)

for REPO in "${!SERVICES[@]}"; do
  DIR="${SERVICES[$REPO]}"
  IMAGE="${REGISTRY}/${REPO}:latest"

  echo ""
  echo "[Building] $REPO from ./$DIR ..."

  # Check if Dockerfile exists, otherwise create a simple one
  if [ ! -f "$DIR/Dockerfile" ]; then
    echo "  No Dockerfile found — creating one..."
    cat > "$DIR/Dockerfile" << DEOF
FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc g++ libpq-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
DEOF

    # Set the correct entrypoint per service
    case "$REPO" in
      arto-tessera)
        echo 'CMD ["python", "api_server_production.py"]' >> "$DIR/Dockerfile"
        ;;
      arto-vestigia)
        echo 'ENV ARTO_BIND_HOST=0.0.0.0' >> "$DIR/Dockerfile"
        echo 'CMD ["python", "api_server.py"]' >> "$DIR/Dockerfile"
        ;;
      arto-verityflux)
        echo 'ENV ARTO_BIND_HOST=0.0.0.0' >> "$DIR/Dockerfile"
        echo 'CMD ["python", "api/v2/main.py"]' >> "$DIR/Dockerfile"
        ;;
    esac
  fi

  docker build -t "$REPO" "$DIR"
  docker tag "$REPO:latest" "$IMAGE"
  docker push "$IMAGE"
  echo "  Pushed $IMAGE"
done

echo ""
echo "=== All images pushed ==="
echo "Images:"
for REPO in "${!SERVICES[@]}"; do
  echo "  ${REGISTRY}/${REPO}:latest"
done
