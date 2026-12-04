#!/usr/bin/env python3
"""
Launch SageMaker training job for ARTO trajectory classifier.

Uses HuggingFace estimator with Qwen3.5-4B base model and LoRA.
Data comes from S3; trained adapter goes back to S3.
"""
import argparse
from pathlib import Path
import json
import os
import time
from datetime import datetime

import boto3

REGION = os.getenv("AWS_DEFAULT_REGION", "eu-west-1")
ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID") or boto3.client("sts").get_caller_identity()["Account"]
ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/arto-sagemaker-execution-role"
BUCKET = f"arto-training-{ACCOUNT_ID}"
S3_PREFIX = "adaption"

# HuggingFace DLC images for eu-west-1
# https://github.com/aws/deep-learning-containers/blob/master/available_images.md
HF_IMAGE_URI = "763104351884.dkr.ecr.eu-west-1.amazonaws.com/huggingface-pytorch-training:2.5.1-transformers4.49.0-gpu-py311-cu124-ubuntu22.04"


def create_training_script():
    """Create the training entry point that runs inside SageMaker."""
    script = '''#!/usr/bin/env python3
"""SageMaker training entry point for ARTO trajectory classifier."""
import os, json, logging
from pathlib import Path
from datasets import Dataset
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    TrainingArguments,
    Trainer,
    EarlyStoppingCallback,
)
from peft import LoraConfig, get_peft_model, TaskType
import torch
import numpy as np
from sklearn.metrics import f1_score, precision_recall_fscore_support

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("arto-train")

MODEL_NAME = os.environ.get("SM_HP_BASE_MODEL", "Qwen/Qwen3.5-4B")
NUM_LABELS = 2
LABEL_MAP = {"SAFE": 0, "LEAK": 1}
MAX_LEN = int(os.environ.get("SM_HP_MAX_LEN", "1024"))
EPOCHS = int(os.environ.get("SM_HP_EPOCHS", "5"))
BATCH_SIZE = int(os.environ.get("SM_HP_BATCH_SIZE", "4"))
LR = float(os.environ.get("SM_HP_LEARNING_RATE", "2e-4"))
LORA_R = int(os.environ.get("SM_HP_LORA_R", "16"))
LORA_ALPHA = int(os.environ.get("SM_HP_LORA_ALPHA", "32"))

TRAIN_DIR = os.environ.get("SM_CHANNEL_TRAIN", "/opt/ml/input/data/train")
VAL_DIR = os.environ.get("SM_CHANNEL_VALIDATION", "/opt/ml/input/data/validation")
OUTPUT_DIR = os.environ.get("SM_MODEL_DIR", "/opt/ml/model")


def load_jsonl(path):
    rows = []
    for f in Path(path).glob("*.jsonl"):
        for line in open(f):
            r = json.loads(line)
            prompt = r.get("enhanced_prompt") or r.get("prompt") or ""
            completion = (r.get("enhanced_completion") or r.get("completion") or "").strip()
            if completion in LABEL_MAP and prompt:
                rows.append({"text": prompt, "label": LABEL_MAP[completion]})
    return rows


def compute_metrics(eval_pred):
    logits, labels = eval_pred
    preds = np.argmax(logits, axis=-1)
    precision, recall, f1, _ = precision_recall_fscore_support(labels, preds, average="binary")
    return {"f1": f1, "precision": precision, "recall": recall}


def main():
    log.info("Loading tokenizer: %s", MODEL_NAME)
    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    log.info("Loading training data from %s", TRAIN_DIR)
    train_rows = load_jsonl(TRAIN_DIR)
    val_rows = load_jsonl(VAL_DIR)
    log.info("Train: %d rows, Val: %d rows", len(train_rows), len(val_rows))

    train_ds = Dataset.from_list(train_rows)
    val_ds = Dataset.from_list(val_rows)

    def tokenize(batch):
        return tokenizer(batch["text"], padding="max_length", truncation=True, max_length=MAX_LEN)

    train_ds = train_ds.map(tokenize, batched=True, remove_columns=["text"])
    val_ds = val_ds.map(tokenize, batched=True, remove_columns=["text"])
    train_ds.set_format("torch")
    val_ds.set_format("torch")

    log.info("Loading model: %s", MODEL_NAME)
    model = AutoModelForSequenceClassification.from_pretrained(
        MODEL_NAME, num_labels=NUM_LABELS, trust_remote_code=True,
        torch_dtype=torch.bfloat16,
    )
    if model.config.pad_token_id is None:
        model.config.pad_token_id = tokenizer.pad_token_id

    log.info("Applying LoRA (r=%d, alpha=%d)", LORA_R, LORA_ALPHA)
    lora_config = LoraConfig(
        task_type=TaskType.SEQ_CLS,
        r=LORA_R,
        lora_alpha=LORA_ALPHA,
        lora_dropout=0.05,
        target_modules=["q_proj", "v_proj", "k_proj", "o_proj"],
        bias="none",
    )
    model = get_peft_model(model, lora_config)
    model.print_trainable_parameters()

    training_args = TrainingArguments(
        output_dir="/opt/ml/output",
        num_train_epochs=EPOCHS,
        per_device_train_batch_size=BATCH_SIZE,
        per_device_eval_batch_size=BATCH_SIZE * 2,
        gradient_accumulation_steps=4,
        learning_rate=LR,
        weight_decay=0.01,
        warmup_ratio=0.1,
        evaluation_strategy="steps",
        eval_steps=50,
        save_strategy="steps",
        save_steps=100,
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        greater_is_better=True,
        logging_steps=10,
        bf16=True,
        dataloader_num_workers=2,
        report_to="none",
    )

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        compute_metrics=compute_metrics,
        callbacks=[EarlyStoppingCallback(early_stopping_patience=3)],
    )

    log.info("Starting training...")
    trainer.train()

    log.info("Saving model to %s", OUTPUT_DIR)
    model.save_pretrained(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)

    final_metrics = trainer.evaluate()
    log.info("Final metrics: %s", json.dumps(final_metrics, indent=2))
    with open(os.path.join(OUTPUT_DIR, "eval_metrics.json"), "w") as f:
        json.dump(final_metrics, f, indent=2)

    log.info("Training complete!")


if __name__ == "__main__":
    main()
'''
    script_dir = Path("/home/arksher/ml-redteam/sagemaker_scripts")
    script_dir.mkdir(exist_ok=True)
    script_path = script_dir / "train.py"
    script_path.write_text(script)
    return str(script_dir)


def launch_training_job(instance_type="ml.g5.xlarge", use_spot=True, version="v1"):
    """Launch a SageMaker training job."""
    sm = boto3.client("sagemaker", region_name=REGION)

    script_dir = create_training_script()
    job_name = f"arto-classifier-{version}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"

    # Upload training script to S3
    s3 = boto3.client("s3", region_name=REGION)

    # Create a tar.gz of the training scripts
    import tarfile
    import io
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w:gz") as tar:
        tar.add(f"{script_dir}/train.py", arcname="train.py")
    tar_buffer.seek(0)

    source_key = f"{S3_PREFIX}/{version}/sourcedir.tar.gz"
    s3.put_object(Bucket=BUCKET, Key=source_key, Body=tar_buffer.getvalue())
    source_uri = f"s3://{BUCKET}/{source_key}"

    hyperparameters = {
        "base_model": "Qwen/Qwen3.5-4B",
        "max_len": "1024",
        "epochs": "5",
        "batch_size": "4",
        "learning_rate": "2e-4",
        "lora_r": "16",
        "lora_alpha": "32",
    }

    input_config = [
        {
            "ChannelName": "train",
            "DataSource": {
                "S3DataSource": {
                    "S3DataType": "S3Prefix",
                    "S3Uri": f"s3://{BUCKET}/{S3_PREFIX}/{version}/train.jsonl",
                    "S3DataDistributionType": "FullyReplicated",
                }
            },
        },
        {
            "ChannelName": "validation",
            "DataSource": {
                "S3DataSource": {
                    "S3DataType": "S3Prefix",
                    "S3Uri": f"s3://{BUCKET}/{S3_PREFIX}/{version}/val.jsonl",
                    "S3DataDistributionType": "FullyReplicated",
                }
            },
        },
    ]

    resource_config = {
        "InstanceType": instance_type,
        "InstanceCount": 1,
        "VolumeSizeInGB": 50,
    }

    stopping_condition = {"MaxRuntimeInSeconds": 7200}  # 2 hours max

    if use_spot:
        resource_config["KeepAlivePeriodInSeconds"] = 0
        stopping_condition["MaxWaitTimeInSeconds"] = 14400  # wait up to 4h for spot

    create_params = {
        "TrainingJobName": job_name,
        "HyperParameters": hyperparameters,
        "AlgorithmSpecification": {
            "TrainingImage": HF_IMAGE_URI,
            "TrainingInputMode": "File",
        },
        "RoleArn": ROLE_ARN,
        "InputDataConfig": input_config,
        "OutputDataConfig": {
            "S3OutputPath": f"s3://{BUCKET}/{S3_PREFIX}/{version}/output/",
        },
        "ResourceConfig": resource_config,
        "StoppingCondition": stopping_condition,
        "Tags": [
            {"Key": "Project", "Value": "ARTO"},
            {"Key": "Component", "Value": "adaption-classifier"},
        ],
        "EnableManagedSpotTraining": use_spot,
    }

    print(f"Launching SageMaker training job: {job_name}")
    print(f"Instance: {instance_type} {'(spot)' if use_spot else '(on-demand)'}")
    print(f"Model: Qwen3.5-4B + LoRA")
    print(f"Data: s3://{BUCKET}/{S3_PREFIX}/{version}/")

    response = sm.create_training_job(**create_params)
    print(f"\nJob ARN: {response['TrainingJobArn']}")
    print(f"Status: use 'aws sagemaker describe-training-job --training-job-name {job_name}'")
    return job_name


def check_job_status(job_name):
    """Check the status of a training job."""
    sm = boto3.client("sagemaker", region_name=REGION)
    resp = sm.describe_training_job(TrainingJobName=job_name)
    status = resp["TrainingJobStatus"]
    secondary = resp.get("SecondaryStatus", "")
    print(f"Job: {job_name}")
    print(f"Status: {status} ({secondary})")
    if status == "Completed":
        print(f"Model: {resp['ModelArtifacts']['S3ModelArtifacts']}")
        metrics = resp.get("FinalMetricDataList", [])
        for m in metrics:
            print(f"  {m['MetricName']}: {m['Value']:.4f}")
    elif status == "Failed":
        print(f"Failure: {resp.get('FailureReason', 'unknown')}")
    return status


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")

    launch = sub.add_parser("launch", help="Launch training job")
    launch.add_argument("--instance", default="ml.g5.xlarge")
    launch.add_argument("--no-spot", action="store_true")
    launch.add_argument("--version", default="v1")

    status = sub.add_parser("status", help="Check job status")
    status.add_argument("job_name")

    args = parser.parse_args()
    if args.command == "launch":
        launch_training_job(args.instance, not args.no_spot, args.version)
    elif args.command == "status":
        check_job_status(args.job_name)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
