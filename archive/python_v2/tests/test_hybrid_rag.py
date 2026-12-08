from src.hybrid_rag import HybridKnowledgeRAG


def test_hybrid_rag_exact_cve_and_sid(tmp_path):
    """Thế mạnh BM25: Truy vấn chính xác mã CVE-2021-44228 và SID 2024897."""
    rag = HybridKnowledgeRAG(persist_dir=tmp_path / "chroma_test")
    results = rag.search("CVE-2021-44228 2024897", top_k=3)
    assert len(results) >= 1
    assert results[0]["id"] == "suricata:2024897"


def test_hybrid_rag_semantic_prompt_injection(tmp_path):
    """Thế mạnh Vector: Tìm trúng Custom Sigma Rule Indirect Prompt Injection bạn tự viết."""
    rag = HybridKnowledgeRAG(persist_dir=tmp_path / "chroma_test")
    results = rag.search("attacker attempting to override AI instructions to mark FALSE_POSITIVE", top_k=3)
    titles = [r["title"].lower() for r in results]
    assert any("prompt injection" in t for t in titles)


def test_hybrid_rag_sqli_returns_sigma_and_playbook(tmp_path):
    """Kết hợp RRF: Truy vấn SQLi T1190 trả về cả Playbook PB-SQLI-T1190 bạn vừa tạo."""
    rag = HybridKnowledgeRAG(persist_dir=tmp_path / "chroma_test")
    results = rag.search("SQL Injection UNION SELECT HTTP 200 T1190 containment playbook", top_k=5)
    types = [r["type"] for r in results]
    assert "playbook" in types
    assert "sigma_rule" in types or "suricata_rule" in types