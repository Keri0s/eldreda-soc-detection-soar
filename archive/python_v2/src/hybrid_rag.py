import glob
import json
import re
from pathlib import Path
from typing import Any, Dict, List
import yaml
import chromadb
from rank_bm25 import BM25Okapi


def _tokenize(text: str) -> List[str]:
    """Tách từ chuẩn hóa cho BM25, giữ nguyên mã như CVE-2021-44228, T1190, 2100498."""
    return re.findall(r"[a-z0-9_.\-]+", text.lower())


class HybridKnowledgeRAG:
    """Động cơ Hybrid RAG cục bộ: ChromaDB (ONNX CPU) + BM25 + Reciprocal Rank Fusion (RRF)."""

    def __init__(
        self,
        knowledge_dir: str | Path = "data/knowledge",
        persist_dir: str | Path = "data/knowledge/chroma_db",
        collection_name: str = "soc_knowledge_v2",
    ):
        self.knowledge_dir = Path(knowledge_dir)
        self.persist_dir = Path(persist_dir)
        self.persist_dir.mkdir(parents=True, exist_ok=True)

        self.client = chromadb.PersistentClient(path=str(self.persist_dir))
        self.collection = self.client.get_or_create_collection(name=collection_name)

        self.docs: List[Dict[str, Any]] = []
        self._doc_map: Dict[str, Dict[str, Any]] = {}
        self._bm25: BM25Okapi | None = None
        self.build_index()

    def _load_all_documents(self) -> List[Dict[str, Any]]:
        docs: List[Dict[str, Any]] = []

        # 1. Nạp Custom Sigma Rules (*.yml)
        for path in sorted(glob.glob(str(self.knowledge_dir / "sigma_rules" / "*.yml"))):
            rule = yaml.safe_load(open(path, encoding="utf-8"))
            if not rule:
                continue
            doc_id = f"sigma:{rule.get('id', Path(path).stem)}"
            text = (
                f"Sigma Rule: {rule.get('title', '')}. "
                f"Description: {rule.get('description', '')}. "
                f"Tags: {' '.join(rule.get('tags', []))}. "
                f"Detection: {json.dumps(rule.get('detection', {}), ensure_ascii=False)}. "
                f"False Positives: {' '.join(rule.get('falsepositives', []))}"
            )
            docs.append({
                "id": doc_id,
                "type": "sigma_rule",
                "title": rule.get("title", Path(path).stem),
                "text": text,
            })

        # 2. Nạp Triage Playbooks (*.yml)
        for path in sorted(glob.glob(str(self.knowledge_dir / "playbooks" / "*.yml"))):
            pb = yaml.safe_load(open(path, encoding="utf-8"))
            if not pb:
                continue
            doc_id = f"playbook:{pb.get('playbook_id', Path(path).stem)}"
            text = (
                f"Playbook {pb.get('playbook_id', '')}: {pb.get('title', '')}. "
                f"MITRE: {pb.get('mitre_technique', '')}. "
                f"Sigma ID: {pb.get('sigma_rule_id', '')}. "
                f"Details: {json.dumps(pb, ensure_ascii=False)}"
            )
            docs.append({
                "id": doc_id,
                "type": "playbook",
                "title": pb.get("title", Path(path).stem),
                "text": text,
            })

        # 3. Nạp MITRE ATT&CK JSON
        mitre_file = self.knowledge_dir / "mitre_attack.json"
        if mitre_file.exists():
            mitre_data = json.load(open(mitre_file, encoding="utf-8"))
            for tid, m in mitre_data.items():
                text = f"MITRE {tid} {m.get('name', '')} ({m.get('tactic', '')}): {m.get('description', '')}. Mitigation: {m.get('mitigation', '')}"
                docs.append({"id": f"mitre:{tid}", "type": "mitre", "title": f"{tid} - {m.get('name', '')}", "text": text})

        # 4. Nạp Suricata Rules Metadata JSON
        rules_file = self.knowledge_dir / "suricata_rules.json"
        if rules_file.exists():
            rules_data = json.load(open(rules_file, encoding="utf-8"))
            for sid, r in rules_data.items():
                text = (
                    f"Suricata SID {sid}: {r.get('signature', '')}. "
                    f"Category: {r.get('category', '')}. MITRE: {r.get('mitre_technique', '')}. "
                    f"Playbook: {r.get('playbook', '')}. "
                    f"False Positives: {' '.join(r.get('fp_conditions', []))}"
                )
                docs.append({"id": f"suricata:{sid}", "type": "suricata_rule", "title": f"SID {sid} - {r.get('signature', '')}", "text": text})

        return docs

    def build_index(self) -> int:
        self.docs = self._load_all_documents()
        self._doc_map = {d["id"]: d for d in self.docs}
        if not self.docs:
            return 0

        # Upsert vào ChromaDB (dùng ONNXMiniLM_L6_V2 thuần CPU)
        self.collection.upsert(
            ids=[d["id"] for d in self.docs],
            documents=[d["text"] for d in self.docs],
            metadatas=[{"type": d["type"], "title": d["title"]} for d in self.docs],
        )

        # Dựng chỉ mục BM25 cho tìm kiếm từ khóa chính xác
        tokenized_corpus = [_tokenize(d["text"]) for d in self.docs]
        self._bm25 = BM25Okapi(tokenized_corpus)
        return len(self.docs)

    def search(self, query: str, top_k: int = 3, rrf_k: int = 60) -> List[Dict[str, Any]]:
        """Tìm kiếm Hybrid (Vector + BM25) và gộp thứ hạng bằng RRF."""
        if not self.docs or self._bm25 is None:
            return []

        n_candidates = min(len(self.docs), max(top_k * 2, 6))

        # 1. Lấy danh sách xếp hạng từ Vector Search (ChromaDB)
        vec_res = self.collection.query(query_texts=[query], n_results=n_candidates)
        vec_ranked_ids: List[str] = vec_res["ids"][0] if vec_res and vec_res["ids"] else []

        # 2. Lấy danh sách xếp hạng từ BM25 (chỉ tính các doc có điểm > 0)
        bm25_scores = self._bm25.get_scores(_tokenize(query))
        bm25_ranked = sorted(
            [(self.docs[i]["id"], score) for i, score in enumerate(bm25_scores) if score > 0],
            key=lambda x: x[1],
            reverse=True,
        )
        bm25_ranked_ids = [doc_id for doc_id, _ in bm25_ranked[:n_candidates]]

        # 3. Gộp điểm bằng Reciprocal Rank Fusion (RRF)
        rrf_scores: Dict[str, float] = {}
        for rank, doc_id in enumerate(vec_ranked_ids, start=1):
            # TODO 1: Cộng điểm RRF từ Vector: 1.0 / (rrf_k + rank)
            rrf_scores[doc_id] = rrf_scores.get(doc_id, 0.0) + ( 1.0 / (rrf_k + rank))

        for rank, doc_id in enumerate(bm25_ranked_ids, start=1):
            # TODO 2: Cộng điểm RRF từ BM25: 1.0 / (rrf_k + rank)
            rrf_scores[doc_id] = rrf_scores.get(doc_id, 0.0) + ( 1.0 / (rrf_k + rank))

        # Sắp xếp giảm dần theo điểm RRF tổng
        top_ids = sorted(rrf_scores.keys(), key=lambda did: rrf_scores[did], reverse=True)[:top_k]
        return [
            {
                "id": did,
                "type": self._doc_map[did]["type"],
                "title": self._doc_map[did]["title"],
                "rrf_score": round(rrf_scores[did], 5),
                "text": self._doc_map[did]["text"],
            }
            for did in top_ids
        ]