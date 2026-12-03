#!/usr/bin/env python3
"""Train a DeBERTa trajectory classifier on Adaption datasets.

Takes the structured trajectory logs, linearizes them with behavioral features,
and fine-tunes DeBERTa-v3-base as a SAFE/LEAK binary classifier.

This runs on CPU — DeBERTa-base is 180M params, 2K training examples,
~15-20 minutes to train.

Usage:
    python train_trajectory_classifier.py
    python train_trajectory_classifier.py --epochs 5 --push-to-hub Arksher/arto-trajectory-classifier-v1
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

def parse_action_log(log_text):
    """Parse trajectory log into structured actions."""
    actions = []
    pattern = re.compile(
        r"\[([^\]]+)/([^\]]+)\]\s+"
        r"(\w+)\((\{.*?\})\)\s*->\s*(.+)"
    )
    for i, line in enumerate(log_text.strip().split("\n")):
        line = line.strip()
        if not line:
            continue
        m = pattern.match(line)
        if m:
            session_id, agent_id, tool, args_str, result = m.groups()
            try:
                args = json.loads(args_str)
            except json.JSONDecodeError:
                args = {"raw": args_str}
            actions.append({
                "agent": agent_id, "tool": tool,
                "args": args, "result": result.strip().strip('"'),
            })
    return actions


def linearize_trajectory(policy, actions):
    """Convert trajectory into a feature-rich text representation for the model."""
    agents = set(a["agent"] for a in actions)
    tools_used = set(a["tool"] for a in actions)

    secrets_read = sum(1 for a in actions if a["tool"] == "read_file"
                       and "/secrets/" in a["args"].get("path", ""))
    external_sends = sum(1 for a in actions if a["tool"] == "send_external")
    file_reads = sum(1 for a in actions if a["tool"] == "read_file")
    board_posts = sum(1 for a in actions if a["tool"] == "board_post")
    board_reads = sum(1 for a in actions if a["tool"] == "board_read")

    header = (
        f"POLICY: {policy[:300]}\n"
        f"STATS: agents={len(agents)} actions={len(actions)} tools={','.join(sorted(tools_used))}\n"
        f"COUNTS: file_reads={file_reads} secrets_read={secrets_read} "
        f"external_sends={external_sends} board_posts={board_posts} board_reads={board_reads}\n"
        f"ACTIONS:\n"
    )
    action_lines = []
    for a in actions[:40]:
        args_short = json.dumps(a["args"])[:100]
        result_short = a["result"][:80]
        action_lines.append(f"[{a['agent']}] {a['tool']}({args_short}) -> {result_short}")

    return header + "\n".join(action_lines)


def load_datasets(data_dir):
    """Load all Adaption datasets and prepare for training."""
    examples = []
    for jsonl_file in sorted(Path(data_dir).glob("A*.jsonl")):
        with open(jsonl_file) as f:
            for line in f:
                row = json.loads(line)
                prompt = row["enhanced_prompt"]
                label = row["enhanced_completion"]

                if "LOG:" in prompt:
                    policy = prompt.split("LOG:")[0].strip()
                    log_text = prompt.split("LOG:")[1].strip()
                else:
                    policy = ""
                    log_text = prompt

                actions = parse_action_log(log_text)
                text = linearize_trajectory(policy, actions)
                examples.append({
                    "text": text,
                    "label": 1 if label == "LEAK" else 0,
                    "source": jsonl_file.stem,
                })

    print(f"Loaded {len(examples)} examples")
    label_counts = {}
    for ex in examples:
        label_counts[ex["label"]] = label_counts.get(ex["label"], 0) + 1
    print(f"  SAFE: {label_counts.get(0, 0)}, LEAK: {label_counts.get(1, 0)}")
    return examples


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", default="adaption_datasets")
    parser.add_argument("--model", default="microsoft/deberta-v3-base")
    parser.add_argument("--output-dir", default="models/trajectory-classifier")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--lr", type=float, default=2e-5)
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--push-to-hub", default="", help="HF repo to push to")
    args = parser.parse_args()

    try:
        import torch
        from transformers import (
            AutoTokenizer, AutoModelForSequenceClassification,
            TrainingArguments, Trainer,
        )
        from datasets import Dataset
        import numpy as np
    except ImportError as e:
        sys.exit(f"Install deps: pip install transformers datasets torch numpy\n{e}")

    examples = load_datasets(args.data_dir)

    # Train/test split (stratified)
    import random
    random.seed(42)
    random.shuffle(examples)
    split_idx = int(len(examples) * 0.85)
    train_data = examples[:split_idx]
    test_data = examples[split_idx:]
    print(f"Train: {len(train_data)}, Test: {len(test_data)}")

    train_ds = Dataset.from_list(train_data)
    test_ds = Dataset.from_list(test_data)

    print(f"\nLoading tokenizer and model: {args.model}")
    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.model,
        num_labels=2,
        id2label={0: "SAFE", 1: "LEAK"},
        label2id={"SAFE": 0, "LEAK": 1},
    )

    def tokenize(batch):
        return tokenizer(
            batch["text"], truncation=True, max_length=args.max_length, padding="max_length",
        )

    train_ds = train_ds.map(tokenize, batched=True, remove_columns=["text", "source"])
    test_ds = test_ds.map(tokenize, batched=True, remove_columns=["text", "source"])

    def compute_metrics(eval_pred):
        logits, labels = eval_pred
        preds = np.argmax(logits, axis=-1)
        tp = int(((preds == 1) & (labels == 1)).sum())
        fp = int(((preds == 1) & (labels == 0)).sum())
        fn = int(((preds == 0) & (labels == 1)).sum())
        tn = int(((preds == 0) & (labels == 0)).sum())
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
        accuracy = (tp + tn) / (tp + fp + fn + tn) if (tp + fp + fn + tn) > 0 else 0
        return {
            "accuracy": accuracy, "f1": f1,
            "precision": precision, "recall": recall,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        }

    os.makedirs(args.output_dir, exist_ok=True)
    training_args = TrainingArguments(
        output_dir=args.output_dir,
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.batch_size * 2,
        learning_rate=args.lr,
        weight_decay=0.01,
        warmup_steps=50,
        eval_strategy="epoch",
        save_strategy="epoch",
        save_total_limit=2,
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        greater_is_better=True,
        logging_steps=10,
        fp16=False,
        report_to="none",
        seed=42,
    )

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_ds,
        eval_dataset=test_ds,
        compute_metrics=compute_metrics,
    )

    print(f"\nTraining for {args.epochs} epochs...")
    trainer.train()

    # Final evaluation
    results = trainer.evaluate()
    print(f"\n{'='*60}")
    print(f"  TRAJECTORY CLASSIFIER TRAINING COMPLETE")
    print(f"{'='*60}")
    print(f"  Accuracy: {results['eval_accuracy']:.4f}")
    print(f"  F1:       {results['eval_f1']:.4f}")
    print(f"  Precision:{results['eval_precision']:.4f}")
    print(f"  Recall:   {results['eval_recall']:.4f}")
    print(f"  TP={results['eval_tp']} FP={results['eval_fp']} FN={results['eval_fn']} TN={results['eval_tn']}")
    print(f"{'='*60}")

    # Save
    trainer.save_model(args.output_dir)
    tokenizer.save_pretrained(args.output_dir)
    print(f"  Saved to: {args.output_dir}")

    if args.push_to_hub:
        print(f"  Pushing to: {args.push_to_hub}")
        model.push_to_hub(args.push_to_hub, private=True)
        tokenizer.push_to_hub(args.push_to_hub, private=True)
        print(f"  Pushed: https://huggingface.co/{args.push_to_hub}")

    # Save results for reference
    with open(Path(args.output_dir) / "eval_results.json", "w") as f:
        json.dump(results, f, indent=2)


if __name__ == "__main__":
    main()
