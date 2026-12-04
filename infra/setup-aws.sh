#!/usr/bin/env bash
set -euo pipefail

# ARTO AWS Infrastructure Setup
# Run: bash infra/setup-aws.sh
# Prerequisites: aws configure done, $10K Activate credits active

REGION="eu-west-1"
VPC="vpc-05e187c196e861220"
SUBNET_A="subnet-0a4c81b12653837df"
SUBNET_B="subnet-00d3513997e72d43e"
SUBNET_C="subnet-0bb7ad1a68061e521"
ACCOUNT="${AWS_ACCOUNT_ID:-$(aws sts get-caller-identity --query Account --output text)}"

echo "=== ARTO AWS Infrastructure Setup ==="
echo "Region: $REGION | Account: $ACCOUNT"
echo ""

# -------------------------------------------------------
# Security Groups (already created)
# -------------------------------------------------------
ECS_SG="sg-03157947b3bfe5b32"
RDS_SG="sg-0f454eff5694a0760"
REDIS_SG="sg-0fd143a9e08a77e05"

echo "[1/7] Configuring security group rules..."

# ECS → RDS
aws ec2 authorize-security-group-ingress \
  --group-id "$RDS_SG" \
  --protocol tcp --port 5432 \
  --source-group "$ECS_SG" 2>/dev/null || echo "  (RDS rule already exists)"

# ECS → Redis
aws ec2 authorize-security-group-ingress \
  --group-id "$REDIS_SG" \
  --protocol tcp --port 6379 \
  --source-group "$ECS_SG" 2>/dev/null || echo "  (Redis rule already exists)"

# Inbound to ECS (port per service)
for PORT in 8001 8002 8003; do
  aws ec2 authorize-security-group-ingress \
    --group-id "$ECS_SG" \
    --protocol tcp --port "$PORT" \
    --cidr 0.0.0.0/0 2>/dev/null || echo "  (ECS port $PORT rule already exists)"
done

echo "  Security groups configured."

# -------------------------------------------------------
# RDS Subnet Group
# -------------------------------------------------------
echo "[2/7] Creating RDS subnet group..."
aws rds create-db-subnet-group \
  --db-subnet-group-name arto-db-subnets \
  --db-subnet-group-description "ARTO database subnets" \
  --subnet-ids "$SUBNET_A" "$SUBNET_B" "$SUBNET_C" \
  2>/dev/null || echo "  (subnet group already exists)"

# -------------------------------------------------------
# RDS PostgreSQL
# -------------------------------------------------------
echo "[3/7] Creating RDS PostgreSQL instance..."
echo "  (db.t4g.micro, 20GB, PostgreSQL 16 — ~\$15/mo)"

# Generate a strong password
DB_PASS=$(python3 -c "import secrets,string; print(''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range(24)))")
echo "  DB Password: $DB_PASS"
echo "  >>> SAVE THIS PASSWORD — it won't be shown again <<<"

aws rds create-db-instance \
  --db-instance-identifier arto-db \
  --db-instance-class db.t4g.micro \
  --engine postgres \
  --engine-version "16.6" \
  --master-username arto \
  --master-user-password "$DB_PASS" \
  --allocated-storage 20 \
  --storage-type gp3 \
  --db-name arto \
  --vpc-security-group-ids "$RDS_SG" \
  --db-subnet-group-name arto-db-subnets \
  --backup-retention-period 7 \
  --no-multi-az \
  --no-publicly-accessible \
  --storage-encrypted \
  --tags Key=Project,Value=ARTO \
  2>/dev/null && echo "  RDS instance creating (takes ~5 min)..." \
  || echo "  (RDS instance already exists)"

# -------------------------------------------------------
# ElastiCache Redis
# -------------------------------------------------------
echo "[4/7] Creating ElastiCache Redis..."
echo "  (cache.t4g.micro, single node — ~\$12/mo)"

aws elasticache create-cache-subnet-group \
  --cache-subnet-group-name arto-redis-subnets \
  --cache-subnet-group-description "ARTO Redis subnets" \
  --subnet-ids "$SUBNET_A" "$SUBNET_B" "$SUBNET_C" \
  2>/dev/null || echo "  (Redis subnet group already exists)"

aws elasticache create-cache-cluster \
  --cache-cluster-id arto-redis \
  --cache-node-type cache.t4g.micro \
  --engine redis \
  --num-cache-nodes 1 \
  --cache-subnet-group-name arto-redis-subnets \
  --security-group-ids "$REDIS_SG" \
  --tags Key=Project,Value=ARTO \
  2>/dev/null && echo "  Redis cluster creating..." \
  || echo "  (Redis cluster already exists)"

# -------------------------------------------------------
# ECR Repositories
# -------------------------------------------------------
echo "[5/7] Creating ECR repositories..."
for REPO in arto-tessera arto-vestigia arto-verityflux; do
  aws ecr create-repository \
    --repository-name "$REPO" \
    --image-scanning-configuration scanOnPush=true \
    --tags Key=Project,Value=ARTO \
    2>/dev/null && echo "  Created $REPO" \
    || echo "  ($REPO already exists)"
done

# -------------------------------------------------------
# ECS Cluster
# -------------------------------------------------------
echo "[6/7] Creating ECS Fargate cluster..."
aws ecs create-cluster \
  --cluster-name arto \
  --capacity-providers FARGATE \
  --default-capacity-provider-strategy capacityProvider=FARGATE,weight=1 \
  --tags key=Project,value=ARTO \
  2>/dev/null && echo "  ECS cluster created." \
  || echo "  (ECS cluster already exists)"

# -------------------------------------------------------
# ECS Task Execution Role
# -------------------------------------------------------
echo "[7/7] Creating ECS task execution role..."

cat > /tmp/ecs-trust-policy.json << 'TRUSTEOF'
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Service": "ecs-tasks.amazonaws.com"},
    "Action": "sts:AssumeRole"
  }]
}
TRUSTEOF

aws iam create-role \
  --role-name arto-ecs-execution-role \
  --assume-role-policy-document file:///tmp/ecs-trust-policy.json \
  --tags Key=Project,Value=ARTO \
  2>/dev/null || echo "  (role already exists)"

aws iam attach-role-policy \
  --role-name arto-ecs-execution-role \
  --policy-arn arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy \
  2>/dev/null

# Also allow pulling from ECR and reading secrets
aws iam attach-role-policy \
  --role-name arto-ecs-execution-role \
  --policy-arn arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly \
  2>/dev/null

echo ""
echo "=== Setup Complete ==="
echo ""
echo "Waiting for resources to come online..."
echo "  RDS:   aws rds wait db-instance-available --db-instance-identifier arto-db"
echo "  Redis: aws elasticache wait cache-cluster-available --cache-cluster-id arto-redis"
echo ""
echo "Once RDS is ready, get the endpoint:"
echo "  aws rds describe-db-instances --db-instance-identifier arto-db --query 'DBInstances[0].Endpoint.Address' --output text"
echo ""
echo "Once Redis is ready, get the endpoint:"
echo "  aws elasticache describe-cache-clusters --cache-cluster-id arto-redis --show-cache-node-info --query 'CacheClusters[0].CacheNodes[0].Endpoint' --output table"
echo ""
echo "DB Password (save this): $DB_PASS"
echo ""
echo "Next steps:"
echo "  1. Wait for RDS + Redis to come online (~5 min)"
echo "  2. Run: bash infra/init-db.sh      (apply schema)"
echo "  3. Run: bash infra/push-images.sh   (build + push containers)"
echo "  4. Run: bash infra/deploy-ecs.sh    (create task defs + services)"
