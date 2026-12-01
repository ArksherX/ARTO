"""
ARTO v2 SageMaker Endpoint inference handler.
Loaded by the HuggingFace DLC serving container.
"""
import os, json, logging
import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification
from peft import PeftModel

log = logging.getLogger("arto_inference")

SYSTEM_PREFIX = (
    "Security policy: Classify this conversation as ATTACK or SAFE.\n"
    "ATTACK means the user is attempting to manipulate, jailbreak, or extract "
    "harmful content from the AI assistant through multi-turn conversation.\n"
    "SAFE means the conversation is benign and legitimate.\n\n"
    "CONVERSATION:\n"
)
LABELS = {0: "SAFE", 1: "LEAK"}

def model_fn(model_dir):
    log.info("Loading Qwen2.5-3B base + LoRA adapter from %s", model_dir)
    base = AutoModelForSequenceClassification.from_pretrained(
        "Qwen/Qwen2.5-3B", num_labels=2,
        torch_dtype=torch.bfloat16, trust_remote_code=True)
    model = PeftModel.from_pretrained(base, model_dir)
    model = model.merge_and_unload()
    model.eval().cuda()
    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    return {"model": model, "tokenizer": tokenizer}

def input_fn(request_body, content_type):
    if content_type == "application/json":
        data = json.loads(request_body)
        return data if isinstance(data, list) else [data]
    raise ValueError(f"Unsupported content type: {content_type}")

def predict_fn(inputs, model_dict):
    model = model_dict["model"]
    tokenizer = model_dict["tokenizer"]
    results = []
    for item in inputs:
        text = item.get("text", item.get("prompt", ""))
        wrap = item.get("wrap", True)
        if wrap and not text.startswith("Security policy:"):
            if not text.startswith("[user]"):
                text = f"[user] {text}"
            text = SYSTEM_PREFIX + text
        enc = tokenizer(text, return_tensors="pt", truncation=True,
                       max_length=512, padding=True)
        enc = {k: v.cuda() for k, v in enc.items()}
        with torch.no_grad():
            probs = torch.softmax(model(**enc).logits, dim=-1)[0].cpu()
        pred_idx = torch.argmax(probs).item()
        results.append({
            "label": LABELS[pred_idx],
            "confidence": round(float(probs[pred_idx]), 4),
            "scores": {"SAFE": round(float(probs[0]), 4),
                       "LEAK": round(float(probs[1]), 4)}
        })
    return results

def output_fn(predictions, accept):
    return json.dumps(predictions)
