#!/usr/bin/env python3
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
from sklearn.metrics import precision_recall_fscore_support

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("arto-train")

MODEL_NAME = os.environ.get("SM_HP_BASE_MODEL", "Qwen/Qwen2.5-3B")
NUM_LABELS = 2
LABEL_MAP = {"SAFE": 0, "LEAK": 1}
MAX_LEN = int(os.environ.get("SM_HP_MAX_LEN", "512"))
EPOCHS = int(os.environ.get("SM_HP_EPOCHS", "5"))
BATCH_SIZE = int(os.environ.get("SM_HP_BATCH_SIZE", "2"))
LR = float(os.environ.get("SM_HP_LEARNING_RATE", "2e-4"))
LORA_R = int(os.environ.get("SM_HP_LORA_R", "16"))
LORA_ALPHA = int(os.environ.get("SM_HP_LORA_ALPHA", "32"))
GRAD_ACCUM = int(os.environ.get("SM_HP_GRAD_ACCUM", "8"))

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
    model.gradient_checkpointing_enable()

    log.info("Applying LoRA (r=%d, alpha=%d)", LORA_R, LORA_ALPHA)
    lora_config = LoraConfig(
        task_type=TaskType.SEQ_CLS,
        r=LORA_R,
        lora_alpha=LORA_ALPHA,
        lora_dropout=0.05,
        target_modules=["q_proj", "v_proj"],
        bias="none",
    )
    model = get_peft_model(model, lora_config)
    model.print_trainable_parameters()

    training_args = TrainingArguments(
        output_dir="/opt/ml/output",
        num_train_epochs=EPOCHS,
        per_device_train_batch_size=BATCH_SIZE,
        per_device_eval_batch_size=BATCH_SIZE,
        gradient_accumulation_steps=GRAD_ACCUM,
        learning_rate=LR,
        weight_decay=0.01,
        warmup_ratio=0.1,
        eval_strategy="steps",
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
        gradient_checkpointing=True,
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


if __name__ == "__main__":
    main()
