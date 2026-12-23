#!/usr/bin/env bash
set -euo pipefail

# Deploy ARTO services to ECS Fargate
# Run after: setup-aws.sh, init-db.sh, push-images.sh
# Usage: bash infra/deploy-ecs.sh

REGION="eu-west-1"
ACCOUNT="${AWS_ACCOUNT_ID:-$(aws sts get-caller-identity --query Account --output text)}"
REGISTRY="${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com"
CLUSTER="arto"
ECS_SG="sg-03157947b3bfe5b32"
SUBNETS="subnet-0a4c81b12653837df,subnet-00d3513997e72d43e,subnet-0bb7ad1a68061e521"
EXEC_ROLE="arn:aws:iam::${ACCOUNT}:role/arto-ecs-execution-role"

echo "=== ARTO ECS Deployment ==="

# Get RDS endpoint
DB_HOST=$(aws rds describe-db-instances \
  --db-instance-identifier arto-db \
  --query 'DBInstances[0].Endpoint.Address' --output text)

# Get Redis endpoint
REDIS_HOST=$(aws elasticache describe-cache-clusters \
  --cache-cluster-id arto-redis --show-cache-node-info \
  --query 'CacheClusters[0].CacheNodes[0].Endpoint.Address' --output text)

echo "RDS:   $DB_HOST"
echo "Redis: $REDIS_HOST"

read -sp "Enter DB password: " DB_PASS
echo ""

DB_DSN="postgresql://arto:${DB_PASS}@${DB_HOST}:5432/arto"
REDIS_URL="redis://${REDIS_HOST}:6379"

# CloudWatch log group
aws logs create-log-group --log-group-name /ecs/arto 2>/dev/null || true

# -------------------------------------------------------
# Register task definitions
# -------------------------------------------------------
declare -A PORTS=(["tessera"]=8001 ["vestigia"]=8002 ["verityflux"]=8003)
declare -A IMAGES=(
  ["tessera"]="${REGISTRY}/arto-tessera:latest"
  ["vestigia"]="${REGISTRY}/arto-vestigia:latest"
  ["verityflux"]="${REGISTRY}/arto-verityflux:latest"
)

for SVC in tessera vestigia verityflux; do
  PORT="${PORTS[$SVC]}"
  IMAGE="${IMAGES[$SVC]}"
  UPPER=$(echo "$SVC" | tr '[:lower:]' '[:upper:]')

  echo ""
  echo "[Task] arto-${SVC} (port ${PORT})..."

  # Build environment variables per service
  ENV_VARS="[
    {\"name\":\"${UPPER}_PORT\",\"value\":\"${PORT}\"},
    {\"name\":\"${UPPER}_DB_DSN\",\"value\":\"${DB_DSN}\"},
    {\"name\":\"REDIS_URL\",\"value\":\"${REDIS_URL}\"},
    {\"name\":\"PYTHONPATH\",\"value\":\"/app\"}"

  # Vestigia-specific: API key
  if [ "$SVC" = "vestigia" ]; then
    ENV_VARS="${ENV_VARS},
    {\"name\":\"VESTIGIA_API_KEY\",\"value\":\"change-me-in-secrets-manager\"}"
  fi

  # One load balancer sits in front, so the demo limiter reads the address it appends
  if [ "$SVC" = "verityflux" ]; then
    ENV_VARS="${ENV_VARS},
    {\"name\":\"VERITYFLUX_TRUSTED_PROXY_HOPS\",\"value\":\"1\"}"
  fi

  # Cross-service integration (Tessera + VerityFlux → Vestigia)
  if [ "$SVC" = "tessera" ] || [ "$SVC" = "verityflux" ]; then
    ENV_VARS="${ENV_VARS},
    {\"name\":\"MLRT_INTEGRATION_ENABLED\",\"value\":\"true\"},
    {\"name\":\"MLRT_VESTIGIA_INGEST_URL\",\"value\":\"http://localhost:8002/events\"},
    {\"name\":\"MLRT_VESTIGIA_API_KEY\",\"value\":\"change-me-in-secrets-manager\"}"
  fi

  ENV_VARS="${ENV_VARS}]"

  cat > /tmp/arto-${SVC}-task.json << TASKEOF
{
  "family": "arto-${SVC}",
  "networkMode": "awsvpc",
  "requiresCompatibilities": ["FARGATE"],
  "cpu": "256",
  "memory": "512",
  "executionRoleArn": "${EXEC_ROLE}",
  "containerDefinitions": [{
    "name": "${SVC}",
    "image": "${IMAGE}",
    "portMappings": [{"containerPort": ${PORT}, "protocol": "tcp"}],
    "environment": ${ENV_VARS},
    "logConfiguration": {
      "logDriver": "awslogs",
      "options": {
        "awslogs-group": "/ecs/arto",
        "awslogs-region": "${REGION}",
        "awslogs-stream-prefix": "${SVC}"
      }
    },
    "essential": true
  }]
}
TASKEOF

  aws ecs register-task-definition \
    --cli-input-json file:///tmp/arto-${SVC}-task.json \
    --query 'taskDefinition.taskDefinitionArn' --output text

  echo "  Task definition registered."
done

# -------------------------------------------------------
# Create services
# -------------------------------------------------------
echo ""
echo "Creating ECS services..."

for SVC in tessera vestigia verityflux; do
  echo "  Starting arto-${SVC}..."
  aws ecs create-service \
    --cluster "$CLUSTER" \
    --service-name "arto-${SVC}" \
    --task-definition "arto-${SVC}" \
    --desired-count 1 \
    --launch-type FARGATE \
    --network-configuration "awsvpcConfiguration={subnets=[${SUBNETS}],securityGroups=[${ECS_SG}],assignPublicIp=ENABLED}" \
    --query 'service.serviceArn' --output text \
    2>/dev/null || echo "    (service already exists — updating...)" && \
    aws ecs update-service \
      --cluster "$CLUSTER" \
      --service "arto-${SVC}" \
      --task-definition "arto-${SVC}" \
      --desired-count 1 \
      --query 'service.serviceArn' --output text 2>/dev/null
done

echo ""
echo "=== Deployment Complete ==="
echo ""
echo "Check status:"
echo "  aws ecs list-services --cluster arto"
echo "  aws ecs describe-services --cluster arto --services arto-tessera arto-vestigia arto-verityflux --query 'services[].{Name:serviceName,Status:status,Running:runningCount}' --output table"
echo ""
echo "Get public IPs:"
echo "  for svc in tessera vestigia verityflux; do"
echo "    TASK=\$(aws ecs list-tasks --cluster arto --service-name arto-\$svc --query 'taskArns[0]' --output text)"
echo "    ENI=\$(aws ecs describe-tasks --cluster arto --tasks \$TASK --query 'tasks[0].attachments[0].details[?name==\`networkInterfaceId\`].value' --output text)"
echo "    IP=\$(aws ec2 describe-network-interfaces --network-interface-ids \$ENI --query 'NetworkInterfaces[0].Association.PublicIp' --output text)"
echo "    echo \"arto-\$svc: http://\$IP:\${PORTS[\$svc]}/health\""
echo "  done"
echo ""
echo "IMPORTANT: Replace 'change-me-in-secrets-manager' with real API keys."
echo "For production, use AWS Secrets Manager instead of env vars."
