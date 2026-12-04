#!/usr/bin/env python3
"""
Deploy Llama Guard 3 1B as a SageMaker real-time endpoint (TGI).

Creates model → endpoint config → endpoint.  Idempotent: skips resources
that already exist.  The endpoint name matches what docker-compose.yml and
safety_classifier.py expect: llama-guard-3-1b.

Usage:
    python deploy_llama_guard.py [--delete]
"""

import argparse
import sys
import time

import boto3

REGION = "eu-west-1"
ROLE_NAME = "arto-sagemaker-execution-role"

MODEL_ID = "meta-llama/Llama-Guard-3-1B"
ENDPOINT_NAME = "llama-guard-3-1b"
MODEL_NAME = "llama-guard-3-1b-model"
CONFIG_NAME = "llama-guard-3-1b-config"
INSTANCE_TYPE = "ml.g5.xlarge"

TGI_IMAGE = (
    "763104351884.dkr.ecr.eu-west-1.amazonaws.com/"
    "huggingface-pytorch-tgi-inference:"
    "2.7.0-tgi3.3.6-gpu-py311-cu124-ubuntu22.04-v1.2"
)


def _exists(fn, **kwargs):
    try:
        fn(**kwargs)
        return True
    except Exception:
        return False


def _role_arn() -> str:
    import os
    account = os.getenv("AWS_ACCOUNT_ID") or boto3.client("sts").get_caller_identity()["Account"]
    return f"arn:aws:iam::{account}:role/{ROLE_NAME}"


def deploy(sm):
    # --- Model ---
    if _exists(sm.describe_model, ModelName=MODEL_NAME):
        print(f"  Model {MODEL_NAME} already exists, skipping.")
    else:
        print(f"  Creating model {MODEL_NAME}...")
        sm.create_model(
            ModelName=MODEL_NAME,
            PrimaryContainer={
                "Image": TGI_IMAGE,
                "Environment": {
                    "HF_MODEL_ID": MODEL_ID,
                    "HF_TOKEN": _hf_token(),
                    "SM_NUM_GPUS": "1",
                    "MAX_INPUT_LENGTH": "4096",
                    "MAX_TOTAL_TOKENS": "4196",
                    "MAX_BATCH_TOTAL_TOKENS": "8192",
                },
            },
            ExecutionRoleArn=_role_arn(),
        )
        print(f"  Model created.")

    # --- Endpoint config ---
    if _exists(sm.describe_endpoint_config, EndpointConfigName=CONFIG_NAME):
        print(f"  Config {CONFIG_NAME} already exists, skipping.")
    else:
        print(f"  Creating endpoint config {CONFIG_NAME}...")
        sm.create_endpoint_config(
            EndpointConfigName=CONFIG_NAME,
            ProductionVariants=[{
                "VariantName": "primary",
                "ModelName": MODEL_NAME,
                "InstanceType": INSTANCE_TYPE,
                "InitialInstanceCount": 1,
                "ContainerStartupHealthCheckTimeoutInSeconds": 600,
            }],
        )
        print(f"  Config created.")

    # --- Endpoint ---
    if _exists(sm.describe_endpoint, EndpointName=ENDPOINT_NAME):
        status = sm.describe_endpoint(EndpointName=ENDPOINT_NAME)["EndpointStatus"]
        print(f"  Endpoint {ENDPOINT_NAME} already exists (status: {status}).")
        if status == "Failed":
            print("  Deleting failed endpoint to recreate...")
            sm.delete_endpoint(EndpointName=ENDPOINT_NAME)
            _wait_deleted(sm)
        else:
            return

    print(f"  Creating endpoint {ENDPOINT_NAME} ({INSTANCE_TYPE})...")
    sm.create_endpoint(
        EndpointName=ENDPOINT_NAME,
        EndpointConfigName=CONFIG_NAME,
    )
    print(f"  Endpoint creation started. It takes ~5-8 minutes for TGI to load the model.")
    print(f"  Monitor: aws sagemaker describe-endpoint --endpoint-name {ENDPOINT_NAME} --region {REGION}")


def _wait_deleted(sm):
    for _ in range(60):
        try:
            sm.describe_endpoint(EndpointName=ENDPOINT_NAME)
            time.sleep(5)
        except sm.exceptions.ClientError:
            return
    print("  WARNING: endpoint deletion timed out")


def delete(sm):
    for name, fn in [
        (ENDPOINT_NAME, lambda: sm.delete_endpoint(EndpointName=ENDPOINT_NAME)),
        (CONFIG_NAME, lambda: sm.delete_endpoint_config(EndpointConfigName=CONFIG_NAME)),
        (MODEL_NAME, lambda: sm.delete_model(ModelName=MODEL_NAME)),
    ]:
        try:
            fn()
            print(f"  Deleted {name}")
        except Exception:
            print(f"  {name} not found, skipping.")


def _hf_token():
    import os
    from pathlib import Path
    token = os.getenv("HF_TOKEN", "")
    if not token:
        for p in [Path.home() / ".cache/huggingface/token",
                   Path(__file__).parent.parent.parent / ".env"]:
            if p.exists():
                for line in p.read_text().splitlines():
                    if line.startswith("HF_TOKEN="):
                        token = line.split("=", 1)[1].strip()
                        break
                    if not line.startswith("#") and line.strip():
                        token = line.strip()
                        break
            if token:
                break
    return token


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--delete", action="store_true", help="Tear down endpoint + model")
    args = parser.parse_args()

    sm = boto3.client("sagemaker", region_name=REGION)
    if args.delete:
        delete(sm)
    else:
        deploy(sm)
