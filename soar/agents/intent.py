"""
soar/agents/intent.py — learned intent model of the role agents (ADR-61).

The agent no longer recognises a question by a list of sample questions. Each profile trains a small retrieval
classifier at first use from the project's own data:

  * task metadata — the task title and descriptors of each task template (soar/agents/profiles.py);
  * tool metadata — the description of every governed tool the task runs (soar/agents/tools.py);
  * domain knowledge — for tasks grounded on knowledge (``TaskTemplate.knowledge``): every chunk of the governed
    Hybrid RAG corpus (WAF playbooks, curated knowledge, RELEASED knowledge imports, ChromaDB chunks) and the MITRE
    ATT&CK mapping of the SKG. A question about a technique, attack or playbook that exists in the corpus therefore
    routes to the knowledge task because the corpus contains it, not because someone wrote the question down.

Features are diacritic-folded (analysts type Vietnamese with or without marks): word unigrams, word bigrams and
character 3–5-grams (typo tolerant), TF-IDF weighted. A task's score blends its centroid similarity with the mean of
its best-matching training documents (an inverted index keeps a query in milliseconds). Pure Python — no new
dependency. The model only ranks the profile's own task templates: it never chooses a tool, and every tool still checks
the caller's permission. The runtime asks Gemini only when this ranking is not confident (soar/agents/runtime.py).
"""

from __future__ import annotations

import hashlib
import logging
import math
import re
import threading
import time
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger("soar.agents.intent")

# Function words that carry no intent (Vietnamese, folded, and English). Bigrams keep them ("la gi", "bao nhieu").
_STOP = frozenset("""
a ai anh ban bi bo cac cai cho chi co cua cung da dang de den di do duoc gi giup ha hay hoi khi khong la lai len luc
ma minh mot nao nay neu nhe nhi nhung o oi ra roi sao se tai the thi toi tren trong tu va ve vi voi vua xin
an and are be can do does for how i in is it me of on or please show tell the this to what which who why with you
""".split())
_TOKEN = re.compile(r"[a-z0-9][a-z0-9._%&/+-]*")
W_UNI, W_BI, W_CHAR = 1.0, 2.0, 0.25
SOURCE_WEIGHTS = {"task_meta": 0.6, "task_meta_2": 0.15, "tool_meta": 0.25, "knowledge": 0.5}
MAX_KNOWLEDGE_DOCS = 4000
CENTROID_WEIGHT = 0.4


def fold(text: str) -> str:
    """Lower case, strip combining marks, đ→d, collapse spaces (ASK-02). Applied to questions and training data."""
    s = unicodedata.normalize("NFD", str(text or "").replace("đ", "d").replace("Đ", "D"))
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn").lower()
    return re.sub(r"\s+", " ", s).strip()


# Time windows are arguments of a task (read by runtime._args_for), not evidence of which task is meant.
_TIME = re.compile(r"\b(hom nay|hom qua|tuan (nay|qua|truoc)|thang (nay|qua|truoc)|gan day|\d+\s*(ngay|gio|tuan|thang|"
                   r"h|d|day|days|hours?)( qua)?|today|yesterday|this (week|month)|last \d+ \w+)\b")


def features(text: str) -> Dict[str, float]:
    toks = _TOKEN.findall(_TIME.sub(" ", fold(text)))
    feats: Dict[str, float] = defaultdict(float)
    content = [t for t in toks if t not in _STOP and len(t) >= 2]
    for t in content:
        feats["w:" + t] += W_UNI
        if len(t) >= 6:  # typo tolerance for technical words; Vietnamese syllables are matched whole
            p = f"#{t}#"
            for n in (3, 4, 5):
                for i in range(len(p) - n + 1):
                    feats["c:" + p[i:i + n]] += W_CHAR
    for a, b in zip(toks, toks[1:]):
        if True:  # question-form bigrams ("la gi", "bao nhieu") are intent evidence even when made of function words
            feats[f"b:{a}_{b}"] += W_BI
    return feats


@dataclass
class TrainingDoc:
    task: str
    source: str  # task_meta / tool_meta / knowledge
    text: str


@dataclass
class Ranking:
    scores: List[Tuple[str, float]]  # (task_id, score) best first
    top_docs: Dict[str, List[Tuple[str, float]]] = field(default_factory=dict)  # task -> [(source, sim)]

    @property
    def best(self) -> Tuple[Optional[str], float]:
        return self.scores[0] if self.scores else (None, 0.0)

    @property
    def margin(self) -> float:
        if len(self.scores) < 2:
            return self.scores[0][1] if self.scores else 0.0
        return self.scores[0][1] - self.scores[1][1]

    def public(self, n: int = 3) -> List[Dict[str, Any]]:
        return [{"task": t, "score": round(s, 3)} for t, s in self.scores[:n]]


class IntentModel:
    """TF-IDF retrieval classifier over a profile's training documents."""

    def __init__(self, docs: Sequence[TrainingDoc], tasks: Sequence[str]) -> None:
        self.tasks = list(tasks)
        self.docs = [d for d in docs if d.task in self.tasks and d.text.strip()]
        raw = [features(d.text) for d in self.docs]
        df: Counter = Counter()
        for f in raw:
            df.update(f.keys())
        n = max(1, len(raw))
        self.idf = {k: math.log((1 + n) / (1 + v)) + 1.0 for k, v in df.items()}
        self.vecs: List[Dict[str, float]] = [self._weigh(f) for f in raw]
        self.index: Dict[str, List[Tuple[int, float]]] = defaultdict(list)
        for i, v in enumerate(self.vecs):
            for k, w in v.items():
                self.index[k].append((i, w))
        self.centroids: Dict[str, Dict[str, float]] = {}
        by_task: Dict[str, List[int]] = defaultdict(list)
        for i, d in enumerate(self.docs):
            by_task[d.task].append(i)
        for t, idxs in by_task.items():
            acc: Dict[str, float] = defaultdict(float)
            for i in idxs:
                for k, w in self.vecs[i].items():
                    acc[k] += w
            self.centroids[t] = _unit(acc)
        self.doc_counts = {t: Counter(self.docs[i].source for i in idxs) for t, idxs in by_task.items()}
        self.trained_at = time.time()
        self.vocabulary = len(self.idf)

    def _weigh(self, f: Mapping[str, float]) -> Dict[str, float]:
        return _unit({k: (1.0 + math.log(v)) * self.idf.get(k, 0.0) if v >= 1 else v * self.idf.get(k, 0.0)
                      for k, v in f.items() if k in self.idf})

    def rank(self, text: str) -> Ranking:
        q = self._weigh(features(text))
        if not q:
            return Ranking(scores=[(t, 0.0) for t in self.tasks])
        sims: Dict[int, float] = defaultdict(float)
        for k, w in q.items():
            for i, dw in self.index.get(k, ()):
                sims[i] += w * dw
        per_task: Dict[str, List[Tuple[float, str]]] = defaultdict(list)
        for i, s in sims.items():
            per_task[self.docs[i].task].append((s, self.docs[i].source))
        scores: List[Tuple[str, float]] = []
        top_docs: Dict[str, List[Tuple[str, float]]] = {}
        for t in self.tasks:
            best = sorted(per_task.get(t, ()), reverse=True)[:3]
            by_src: Dict[str, List[float]] = defaultdict(list)
            for s, src in sorted(per_task.get(t, ()), reverse=True):
                by_src[src].append(s)
            meta, tool, know = by_src.get("task_meta", []), by_src.get("tool_meta", []), by_src.get("knowledge", [])
            # each kind of evidence counts once: what the task is (metadata), what data it reads (tools), and — for a
            # knowledge task — whether the governed corpus covers the topic of the question
            doc_part = (SOURCE_WEIGHTS["task_meta"] * (meta[0] if meta else 0.0)
                        + SOURCE_WEIGHTS["task_meta_2"] * (meta[1] if len(meta) > 1 else 0.0)
                        + SOURCE_WEIGHTS["tool_meta"] * (tool[0] if tool else 0.0)
                        + SOURCE_WEIGHTS["knowledge"] * (know[0] if know else 0.0))
            cent = self.centroids.get(t) or {}
            cent_part = sum(w * cent.get(k, 0.0) for k, w in q.items())
            scores.append((t, CENTROID_WEIGHT * cent_part + (1 - CENTROID_WEIGHT) * doc_part))
            top_docs[t] = [(src, round(s, 3)) for s, src in best]
        scores.sort(key=lambda x: x[1], reverse=True)
        return Ranking(scores=scores, top_docs=top_docs)

    def report(self) -> Dict[str, Any]:
        return {"documents": len(self.docs), "vocabulary": self.vocabulary,
                "per_task": {t: dict(c) for t, c in self.doc_counts.items()},
                "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.trained_at))}


def _unit(v: Mapping[str, float]) -> Dict[str, float]:
    norm = math.sqrt(sum(x * x for x in v.values()))
    return {k: x / norm for k, x in v.items()} if norm else {}


# ── training data ───────────────────────────────────────────────────────────────────────────────────────────────

_KB_MEMO: Dict[str, Any] = {"index": None}


def knowledge_documents(limit: int = MAX_KNOWLEDGE_DOCS) -> Tuple[List[str], Dict[str, Any]]:
    """Texts of the governed Hybrid RAG corpus + the SKG MITRE mapping. Quarantined (prompt-injection) chunks are
    excluded. Never raises: an unavailable source is reported in the returned stats. Memoised per corpus index (the
    index itself is rebuilt by soar/hybrid_rag.py when a knowledge release is imported or rolled back)."""
    texts: List[str] = []
    stats: Dict[str, Any] = {}
    index: Any = None
    try:
        from soar.hybrid_rag import get_default_index
        index = get_default_index()
        if _KB_MEMO["index"] is index:
            return _KB_MEMO["texts"], _KB_MEMO["stats"]
        chunks = [c for c in index.chunks if c.knowledge_class != "poisoned_knowledge_quarantined"]
        stats["hybrid_rag_chunks"] = len(chunks)
        stats["by_class"] = dict(Counter(c.knowledge_class for c in chunks))
        for c in chunks[:limit]:
            texts.append(f"{c.title}\n{c.text[:400]}")
    except Exception as exc:  # corpus unavailable: the model still trains on task/tool metadata
        stats["hybrid_rag_error"] = type(exc).__name__
    try:
        from soar.knowledge_retriever import WAF_ATTACK_MITRE_MAPPING
        n = 0
        for attack, spec in WAF_ATTACK_MITRE_MAPPING.items():
            texts.append(" ".join(str(x) for x in (attack, spec.get("technique_id"), spec.get("technique_title"),
                                                   spec.get("tactic_name"), spec.get("category"),
                                                   spec.get("description")) if x))
            n += 1
        stats["mitre_skg_mapping"] = n
    except Exception as exc:
        stats["mitre_error"] = type(exc).__name__
    if "hybrid_rag_error" not in stats:
        _KB_MEMO.update(index=index, texts=texts, stats=stats)
    return texts, stats


def training_documents(profile: Any, knowledge: Optional[Sequence[str]] = None) -> List[TrainingDoc]:
    from soar.agents.tools import TOOLS
    docs: List[TrainingDoc] = []
    for t in profile.tasks:
        docs.append(TrainingDoc(t.task_id, "task_meta", t.title))
        for k in t.keywords:
            docs.append(TrainingDoc(t.task_id, "task_meta", k))
        for tool in t.tools:
            spec = TOOLS.get(tool)
            if spec is not None:
                docs.append(TrainingDoc(t.task_id, "tool_meta", f"{tool.replace('.', ' ')} {spec.description}"))
        if getattr(t, "knowledge", False):
            for text in knowledge or ():
                docs.append(TrainingDoc(t.task_id, "knowledge", text))
    return docs


_LOCK = threading.Lock()
_CACHE: Dict[str, Tuple[str, IntentModel, Dict[str, Any]]] = {}


def model_for(profile: Any, *, knowledge: Optional[Sequence[str]] = None) -> IntentModel:
    """Trained model of a profile, cached per process and retrained when the knowledge corpus changes."""
    needs_kb = any(getattr(t, "knowledge", False) for t in profile.tasks)
    stats: Dict[str, Any] = {}
    if knowledge is None and needs_kb:
        knowledge, stats = knowledge_documents()
    kb = list(knowledge or ()) if needs_kb else []
    fp = hashlib.sha256(("\x1e".join(kb) + repr([(t.task_id, t.keywords, t.tools) for t in profile.tasks]))
                        .encode("utf-8", "replace")).hexdigest()[:16]
    with _LOCK:
        hit = _CACHE.get(profile.profile_id)
        if hit and hit[0] == fp:
            return hit[1]
        model = IntentModel(training_documents(profile, kb), [t.task_id for t in profile.tasks])
        model.sources = stats  # type: ignore[attr-defined]
        _CACHE[profile.profile_id] = (fp, model, stats)
        logger.info("intent model %s trained: %s docs, %s features", profile.profile_id, len(model.docs), model.vocabulary)
        return model


def reset_cache() -> None:
    with _LOCK:
        _CACHE.clear()
        _KB_MEMO["index"] = None


def training_report(profiles: Iterable[Any]) -> Dict[str, Any]:
    out = {}
    for p in profiles:
        m = model_for(p)
        out[p.profile_id] = {**m.report(), "knowledge_sources": getattr(m, "sources", {})}
    return out
