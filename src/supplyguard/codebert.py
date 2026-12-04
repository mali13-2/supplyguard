"""AI code understanding with CodeBERT (PyTorch + Hugging Face Transformers).

Three steps:
  1. For each package in features.csv, pull out the code most likely to hold
     an attack (setup.py / npm install scripts, else the main module). This is
     done IN MEMORY, straight from the (password-protected) archives: the
     malware's code is never written to disk as plain text, so antivirus
     software has nothing to quarantine and nothing dangerous is left behind.
  2. embed(): turn each text into a 768-number vector with the pre-trained
     microsoft/codebert-base model (no training; runs on a normal CPU).
     train.py can then compare these AI features with the handcrafted ones.
  3. finetune(): fine-tune CodeBERT itself as a malicious/benign classifier,
     tested on exactly the same held-out packages as train.py.

Package code is only read as text. Nothing is executed.
"""

from __future__ import annotations

import json
import time
from pathlib import Path, PurePosixPath

import numpy as np
import pandas as pd

from .archive import iter_text_files

MODEL_NAME = "microsoft/codebert-base"
MAX_CHARS = 6000


def _pick_text(files: dict[str, str], ecosystem: str) -> str:
    if not files:
        return ""
    by_depth = sorted(files, key=lambda n: (n.count("/"), n))
    if ecosystem == "npm":
        pj = next((n for n in by_depth if PurePosixPath(n).name == "package.json"), None)
        parts = []
        if pj:
            try:
                meta = json.loads(files[pj])
                scripts = meta.get("scripts", {}) if isinstance(meta, dict) else {}
                parts.append("// package.json scripts: " + json.dumps(scripts)[:1000])
                for hook in ("preinstall", "install", "postinstall"):
                    cmd = str(scripts.get(hook, ""))
                    for n in by_depth:
                        if n.endswith(".js") and PurePosixPath(n).name in cmd:
                            parts.append(files[n])
            except (json.JSONDecodeError, AttributeError):
                pass
        if len("".join(parts)) < 200:
            main = next((n for n in by_depth if PurePosixPath(n).name == "index.js"), None)
            js = [n for n in by_depth if n.endswith(".js")]
            main = main or (max(js, key=lambda n: len(files[n])) if js else None)
            if main:
                parts.append(files[main])
        return "\n".join(parts)[:MAX_CHARS]
    setup = next((n for n in by_depth if PurePosixPath(n).name == "setup.py"), None)
    if setup and len(files[setup]) > 100:
        return files[setup][:MAX_CHARS]
    init = next((n for n in by_depth if PurePosixPath(n).name == "__init__.py" and len(files[n]) > 100), None)
    py = [n for n in by_depth if n.endswith(".py")]
    chosen = init or (max(py, key=lambda n: len(files[n])) if py else None)
    return files[chosen][:MAX_CHARS] if chosen else ""


def texts_from_dataset(dataset_csv: str, ecosystem: str = "pypi") -> list[dict]:
    """Extract the install-script text of every package, in memory only."""
    df = pd.read_csv(dataset_csv)
    rows = []
    for i, row in enumerate(df.itertuples(index=False), 1):
        files = {}
        try:
            for name, text in iter_text_files(row.path):
                if name.endswith((".py", ".js", "package.json")):
                    files[name.replace("\\", "/")] = text
        except Exception as e:  # unreadable archive: keep an empty text
            print(f"  skip {row.path}: {e}")
        rows.append({"name": row.name, "label": int(row.label), "path": row.path,
                     "text": _pick_text(files, ecosystem)})
        if i % 200 == 0:
            print(f"  {i}/{len(df)} texts extracted (in memory)")
    print(f"extracted {len(rows)} texts in memory (nothing written to disk)")
    return rows


def extract_texts(dataset_csv: str, out_jsonl: str, ecosystem: str = "pypi") -> int:
    """Optional: save texts for inspection. WARNING: writes malware code as
    plain text, which antivirus software will (correctly) flag. Not needed by
    embed or finetune."""
    rows = texts_from_dataset(dataset_csv, ecosystem)
    Path(out_jsonl).parent.mkdir(parents=True, exist_ok=True)
    with open(out_jsonl, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    print(f"wrote {len(rows)} texts -> {out_jsonl}")
    return len(rows)


def _load_texts(source: str, ecosystem: str = "pypi") -> list[dict]:
    """Texts from a features CSV (extracted in memory) or a saved .jsonl."""
    if str(source).endswith(".csv"):
        return texts_from_dataset(source, ecosystem)
    with open(source, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh]


def embed(source: str, out_npz: str, batch_size: int = 8, max_length: int = 512, ecosystem: str = "pypi") -> None:
    """source: data/features.csv (texts extracted in memory) or a texts .jsonl."""
    import torch
    from transformers import AutoModel, AutoTokenizer

    rows = _load_texts(source, ecosystem)
    print(f"loading {MODEL_NAME} (first run downloads ~500 MB)...")
    tok = AutoTokenizer.from_pretrained(MODEL_NAME)
    model = AutoModel.from_pretrained(MODEL_NAME).eval()
    vecs = []
    t0 = time.time()
    with torch.no_grad():
        for start in range(0, len(rows), batch_size):
            batch = [r["text"] or "<empty>" for r in rows[start:start + batch_size]]
            enc = tok(batch, padding=True, truncation=True, max_length=max_length, return_tensors="pt")
            hidden = model(**enc).last_hidden_state
            mask = enc["attention_mask"].unsqueeze(-1).float()
            vecs.append(((hidden * mask).sum(1) / mask.sum(1)).numpy())  # mean pooling
            done = start + len(batch)
            if done % (batch_size * 25) == 0 or done == len(rows):
                rate = done / max(time.time() - t0, 1e-6)
                print(f"  {done}/{len(rows)} embedded, about {(len(rows) - done) / rate / 60:.1f} min left")
    np.savez_compressed(out_npz, embeddings=np.vstack(vecs).astype(np.float32),
                        paths=np.array([r["path"] for r in rows], dtype=str))
    print(f"saved embeddings {np.vstack(vecs).shape} -> {out_npz}")


def finetune(dataset_csv: str, texts_source: str | None = None, out_dir: str = "results", epochs: int = 2,
             max_length: int = 256, batch_size: int = 8, lr: float = 2e-5, seed: int = 42,
             ecosystem: str = "pypi") -> dict:
    import torch
    from torch.utils.data import DataLoader
    from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

    from .train import holdout_split, metrics

    torch.manual_seed(seed)
    df = pd.read_csv(dataset_csv)
    text_by_path = {r["path"]: r["text"] for r in _load_texts(texts_source or dataset_csv, ecosystem)}
    texts = [text_by_path.get(p, "") or "<empty>" for p in df["path"]]
    y = df["label"].to_numpy()
    train_idx, test_idx = holdout_split(df, seed)  # identical split to train.py

    tok = AutoTokenizer.from_pretrained(MODEL_NAME)
    model = AutoModelForSequenceClassification.from_pretrained(MODEL_NAME, num_labels=2)

    def batches(idx, shuffle):
        return DataLoader(list(idx), batch_size=batch_size, shuffle=shuffle,
                          generator=torch.Generator().manual_seed(seed))

    def encode(ids):
        enc = tok([texts[i] for i in ids], padding=True, truncation=True, max_length=max_length,
                  return_tensors="pt")
        return enc, torch.tensor([int(y[i]) for i in ids])

    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    steps = epochs * ((len(train_idx) + batch_size - 1) // batch_size)
    sched = get_linear_schedule_with_warmup(opt, int(0.1 * steps), steps)
    print(f"fine-tuning {MODEL_NAME}: {len(train_idx)} training packages, {epochs} epochs, {steps} steps (CPU is fine)")
    step, t0 = 0, time.time()
    model.train()
    for ep in range(epochs):
        for ids in batches(train_idx, True):
            ids = [int(i) for i in ids]
            enc, labels = encode(ids)
            loss = model(**enc, labels=labels).loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step(); sched.step(); opt.zero_grad()
            step += 1
            if step % 20 == 0 or step == steps:
                eta = (time.time() - t0) / step * (steps - step) / 60
                print(f"  epoch {ep + 1} step {step}/{steps} loss={loss.item():.3f} (about {eta:.0f} min left)")

    model.eval()
    probs = []
    with torch.no_grad():
        for ids in batches(test_idx, False):
            enc, _ = encode([int(i) for i in ids])
            probs.append(torch.softmax(model(**enc).logits, -1)[:, 1].numpy())
    prob = np.concatenate(probs)
    m = metrics(y[test_idx], (prob >= 0.5).astype(int), prob)
    row = {"feature_set": "codebert_finetuned", "model": "codebert", **{f"test_{k}": v for k, v in m.items()}}
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    pd.DataFrame([row]).to_csv(out / "finetune_metrics.csv", index=False)
    print(f"fine-tuned CodeBERT: test F1={m['f1']:.3f} recall={m['recall']:.3f} "
          f"FPR={m['false_positive_rate']:.3f} AUC={m['roc_auc']:.3f} -> {out / 'finetune_metrics.csv'}")
    return row
