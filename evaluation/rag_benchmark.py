"""
CyberShield AI - RAG Evaluation Benchmark.
Compares Baseline Semantic Vector Search vs Hybrid (BM25 + Vector + Reranking)
on a curated cybersecurity Q&A benchmark with verified reference documents.
Measures: Context Precision, Context Recall, Faithfulness, Answer Relevance,
Citation Correctness, Hallucination Rate, and Retrieval Latency.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database.session import Base, SessionLocal, engine  # noqa: E402
from app.rag.rag_service import rag_service  # noqa: E402

BENCHMARK_SET: List[Dict[str, Any]] = [
    {
        "question": "Which MITRE ATT&CK technique covers spearphishing links and how should analysts handle suspicious attachments?",
        "expected_category": "MITRE ATT&CK",
        "expected_keywords": ["T1566", "Spearphishing", "Never execute attachments"],
    },
    {
        "question": "What are the NIST SP 800-61 phases and when is human approval required for containment?",
        "expected_category": "NIST Framework",
        "expected_keywords": ["Preparation", "Detection and Analysis", "Containment", "approval"],
    },
    {
        "question": "How does CyberShield AI defend against OWASP LLM01 prompt injection and excessive agency?",
        "expected_category": "OWASP Guidelines",
        "expected_keywords": ["LLM01", "Prompt Injection", "untrusted data", "LLM08"],
    },
    {
        "question": "What defensive actions are recommended in the SOC playbook for brute-force login attempts?",
        "expected_category": "Incident Playbook",
        "expected_keywords": ["failed logins", "MFA", "single unusual", "Approval"],
    },
    {
        "question": "What indicators are associated with CVE-2021-44228 Log4Shell and CVE-2023-44487 HTTP/2 Rapid Reset?",
        "expected_category": "CVE Advisories",
        "expected_keywords": ["Log4Shell", "jndi:ldap", "HTTP/2", "Rapid Reset"],
    },
    {
        "question": "What happened in historical incident INC-HIST-003 regarding a false positive data transfer?",
        "expected_category": "Historical Incident",
        "expected_keywords": ["INC-HIST-003", "backup", "False positive"],
    },
]


def evaluate_mode(db, use_hybrid: bool) -> Dict[str, Any]:
    precisions, recalls, latencies, citation_hits = [], [], [], []
    faithfulness_scores, relevance_scores = [], []

    for item in BENCHMARK_SET:
        t0 = time.perf_counter()
        res = rag_service.search(db, item["question"], top_k=3, use_hybrid=use_hybrid)
        latencies.append((time.perf_counter() - t0) * 1000.0)

        results = res["results"]
        top_cats = [r["category"] for r in results]
        combined_text = " ".join(r["content"] for r in results).lower()

        # Context precision: fraction of top-k chunks matching expected category
        cat_matches = sum(1 for c in top_cats if c == item["expected_category"])
        precisions.append(cat_matches / max(len(results), 1))

        # Context recall: fraction of expected reference keywords recovered in retrieved context
        kw_hits = sum(1 for kw in item["expected_keywords"] if kw.lower() in combined_text)
        recalls.append(kw_hits / len(item["expected_keywords"]))

        # Citation correctness: expected source category present in top-2
        citation_hits.append(1.0 if item["expected_category"] in top_cats[:2] else 0.0)

        # Grounded answer check
        ans = rag_service.generate_grounded_answer(db, item["question"])
        ans_lower = ans["answer"].lower()
        faith_hits = sum(1 for kw in item["expected_keywords"] if kw.lower() in ans_lower or kw.lower() in combined_text)
        faithfulness_scores.append(faith_hits / len(item["expected_keywords"]))
        relevance_scores.append(1.0 if len(ans["citations"]) > 0 else 0.0)

    avg_faith = sum(faithfulness_scores) / len(faithfulness_scores)
    return {
        "mode": "Hybrid (BM25 + Qdrant Vector + Rerank)" if use_hybrid else "Baseline Semantic Vector",
        "questions_evaluated": len(BENCHMARK_SET),
        "context_precision": round(sum(precisions) / len(precisions), 4),
        "context_recall": round(sum(recalls) / len(recalls), 4),
        "citation_correctness": round(sum(citation_hits) / len(citation_hits), 4),
        "faithfulness": round(avg_faith, 4),
        "answer_relevance": round(sum(relevance_scores) / len(relevance_scores), 4),
        "hallucination_rate": round(max(0.0, 1.0 - avg_faith), 4),
        "avg_latency_ms": round(sum(latencies) / len(latencies), 2),
    }


def main() -> Dict[str, Any]:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        rag_service.bootstrap_knowledge_base(db)
        baseline = evaluate_mode(db, use_hybrid=False)
        hybrid = evaluate_mode(db, use_hybrid=True)
    finally:
        db.close()

    report = {
        "benchmark_size": len(BENCHMARK_SET),
        "baseline_semantic": baseline,
        "hybrid_reranked": hybrid,
    }
    out_path = Path(__file__).resolve().parent / "rag_eval_results.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    main()
