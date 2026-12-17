use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Một tài liệu tri thức an ninh mạng (Sigma Rule, Playbook, MITRE ATT&CK, Suricata Metadata).
#[derive(Debug, Clone)]
pub struct KnowledgeDoc {
    pub id: String,
    pub doc_type: String,
    pub title: String,
    pub text: String,
}

/// Kết quả truy xuất từ Hybrid RAG (Vector + BM25 + RRF).
#[derive(Debug, Clone)]
pub struct SearchResult {
    pub id: String,
    pub doc_type: String,
    pub title: String,
    pub rrf_score: f64,
    pub text: String,
}

/// Trait nhúng văn bản thành vector (`Dependency Inversion`):
/// Mặc định dùng `SubwordSemanticEmbedder` thuần Rust 384 chiều (<100 µs),
/// có thể hoán đổi sang `fastembed` (ONNX CPU) hoặc Ollama Embedder mà không sửa 1 dòng `HybridRagEngine`.
pub trait TextEmbedder: Send + Sync {
    fn embed(&self, text: &str) -> Vec<f32>;
}

/// Bộ nhúng thuần Rust 384 chiều dùng FNV-1a hash trên token + ký tự 3-gram (chuẩn hóa L2).
pub struct SubwordSemanticEmbedder {
    dim: usize,
}

impl SubwordSemanticEmbedder {
    pub fn new(dim: usize) -> Self {
        Self { dim: dim.max(32) }
    }

    fn fnv1a_hash(s: &str) -> u64 {
        let mut hash: u64 = 0xcbf29ce484222325;
        for b in s.as_bytes() {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash
    }
}

impl Default for SubwordSemanticEmbedder {
    fn default() -> Self {
        Self::new(384)
    }
}

impl TextEmbedder for SubwordSemanticEmbedder {
    fn embed(&self, text: &str) -> Vec<f32> {
        let mut vec = vec![0.0_f32; self.dim];
        let tokens = tokenize(text);
        if tokens.is_empty() {
            return vec;
        }

        for tok in &tokens {
            // Trọng số token nguyên vẹn cao hơn để giữ chính xác thuật ngữ SOC
            let idx = (Self::fnv1a_hash(tok) as usize) % self.dim;
            let sign = if (Self::fnv1a_hash(&format!("s:{tok}")) & 1) == 0 {
                1.0
            } else {
                -1.0
            };
            vec[idx] += 2.0 * sign;

            // Char 3-gram để bắt gần đúng ngữ nghĩa/hình thái từ
            let chars: Vec<char> = tok.chars().collect();
            if chars.len() >= 3 {
                for w in chars.windows(3) {
                    let gram: String = w.iter().collect();
                    let g_idx = (Self::fnv1a_hash(&gram) as usize) % self.dim;
                    vec[g_idx] += 1.0;
                }
            }
        }

        let norm = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm > 0.0 {
            for v in &mut vec {
                *v /= norm;
            }
        }
        vec
    }
}

/// Tách từ chuẩn hóa cho BM25, giữ nguyên mã kỹ thuật như `t1190`, `t1059.001`, `cve-2021-44228`, `w3wp.exe`.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || matches!(lower, '_' | '.' | '-') {
            cur.push(lower);
        } else if !cur.is_empty() {
            let trimmed = cur.trim_matches(|c| c == '.' || c == '-');
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            cur.clear();
        }
    }
    if !cur.is_empty() {
        let trimmed = cur.trim_matches(|c| c == '.' || c == '-');
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// **TODO #1 của bạn:** Tính độ tương đồng Cosine (Cosine Similarity) giữa 2 vector nhúng `a` và `b`.
///
/// Công thức: $\text{cos}(a, b) = \frac{\sum a_i b_i}{\sqrt{\sum a_i^2} \cdot \sqrt{\sum b_i^2}}$
///
/// Gợi ý từng bước:
/// 1. Kiểm tra an toàn: `if a.len() != b.len() || a.is_empty() { return 0.0; }`
/// 2. Tính `dot`, `norm_a`, `norm_b` bằng `zip`:
///    ```rust,ignore
///    let mut dot = 0.0_f32;
///    let mut norm_a = 0.0_f32;
///    let mut norm_b = 0.0_f32;
///    for (x, y) in a.iter().zip(b.iter()) {
///        dot += x * y;
///        norm_a += x * x;
///        norm_b += y * y;
///    }
///    ```
/// 3. Lấy căn bậc hai: `let denom = norm_a.sqrt() * norm_b.sqrt();`
/// 4. Nếu `denom == 0.0` trả `0.0`, ngược lại trả `dot / denom`.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0_f32;
    let mut norm_a = 0.0_f32;
    let mut norm_b = 0.0_f32;
    for (x, y) in a.iter().zip(b.iter()) {
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 {
        return 0.0;
    }
    dot / denom
}

/// **TODO #2 của bạn:** Gộp bảng xếp hạng Vector & BM25 bằng thuật toán Reciprocal Rank Fusion (RRF).
///
/// Công thức mỗi danh sách (hạng `rank` bắt đầu từ **1**): $\text{score}(d) += \frac{1.0}{k + \text{rank}}$
///
/// Gợi ý từng bước:
/// 1. Tạo `let mut scores: HashMap<String, f64> = HashMap::new();`
/// 2. Duyệt danh sách Vector (`enumerate()`):
///    ```rust,ignore
///    for (idx, doc_id) in vec_ranked.iter().enumerate() {
///        let rank = (idx + 1) as f64;
///        *scores.entry(doc_id.clone()).or_insert(0.0) += 1.0 / (rrf_k + rank);
///    }
///    ```
/// 3. Duyệt danh sách BM25 tương tự để cộng dồn điểm vào `scores`!
/// 4. Chuyển `let mut ranked: Vec<(String, f64)> = scores.into_iter().collect();`
///    và sắp xếp giảm dần theo điểm:
///    `ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));`
///    rồi trả về `ranked`.
pub fn reciprocal_rank_fusion(
    vec_ranked: &[String],
    bm25_ranked: &[String],
    rrf_k: f64,
) -> Vec<(String, f64)> {
    let mut scores: HashMap<String, f64> = HashMap::new();
    for (idx, doc_id) in vec_ranked.iter().enumerate() {
        let rank = (idx + 1) as f64;
        *scores.entry(doc_id.clone()).or_insert(0.0) += 1.0 / (rrf_k + rank);
    }
    for (idx, doc_id) in bm25_ranked.iter().enumerate() {
        let rank: f64 = (idx + 1) as f64;
        *scores.entry(doc_id.clone()).or_insert(0.0) += 1.0 / (rrf_k + rank);
    }
    let mut ranked: Vec<(String, f64)> = scores.into_iter().collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked
}

/// Chỉ mục BM25 Okapi thuần Rust (`k1 = 1.5, b = 0.75`).
struct Bm25Index {
    doc_freqs: Vec<HashMap<String, usize>>,
    doc_lens: Vec<usize>,
    avg_dl: f64,
    idf: HashMap<String, f64>,
}

impl Bm25Index {
    fn build(docs: &[KnowledgeDoc]) -> Self {
        let n = docs.len() as f64;
        let mut doc_freqs = Vec::with_capacity(docs.len());
        let mut doc_lens = Vec::with_capacity(docs.len());
        let mut df: HashMap<String, usize> = HashMap::new();
        let mut total_len = 0_usize;

        for doc in docs {
            let tokens = tokenize(&doc.text);
            total_len += tokens.len();
            doc_lens.push(tokens.len());

            let mut tf: HashMap<String, usize> = HashMap::new();
            let mut seen_in_doc = HashSet::new();
            for t in tokens {
                *tf.entry(t.clone()).or_insert(0) += 1;
                if seen_in_doc.insert(t.clone()) {
                    *df.entry(t).or_insert(0) += 1;
                }
            }
            doc_freqs.push(tf);
        }

        let avg_dl = if docs.is_empty() {
            1.0
        } else {
            (total_len as f64 / n).max(1.0)
        };

        let mut idf = HashMap::with_capacity(df.len());
        for (term, freq) in df {
            let f = freq as f64;
            // BM25+ / Lucene smoothed IDF (luôn >= 0, không bị âm với corpus nhỏ)
            let score = ((n - f + 0.5) / (f + 0.5) + 1.0).ln();
            idf.insert(term, score);
        }

        Self {
            doc_freqs,
            doc_lens,
            avg_dl,
            idf,
        }
    }

    fn rank(&self, query: &str, docs: &[KnowledgeDoc], limit: usize) -> Vec<String> {
        let q_tokens = tokenize(query);
        let k1 = 1.5_f64;
        let b = 0.75_f64;

        let mut scored: Vec<(usize, f64)> = Vec::new();
        for (idx, tf_map) in self.doc_freqs.iter().enumerate() {
            let dl = self.doc_lens[idx] as f64;
            let mut score = 0.0_f64;
            for term in &q_tokens {
                let Some(&tf) = tf_map.get(term) else {
                    continue;
                };
                let idf = self.idf.get(term).copied().unwrap_or(0.0);
                let tf_f = tf as f64;
                let num = tf_f * (k1 + 1.0);
                let den = tf_f + k1 * (1.0 - b + b * (dl / self.avg_dl));
                score += idf * (num / den);
            }
            if score > 0.0 {
                scored.push((idx, score));
            }
        }

        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        scored
            .into_iter()
            .take(limit)
            .map(|(i, _)| docs[i].id.clone())
            .collect()
    }
}

#[derive(Debug, Deserialize)]
struct MitreEntry {
    name: String,
    tactic: String,
    description: String,
    mitigation: String,
}

#[derive(Debug, Deserialize)]
struct SuricataMetaEntry {
    signature: String,
    category: String,
    mitre_technique: String,
    #[serde(default)]
    fp_conditions: Vec<String>,
    playbook: String,
}

/// Nạp trọn vẹn 4 nguồn tri thức thật từ `data/knowledge/`.
pub fn load_knowledge_dir(dir: impl AsRef<Path>) -> Result<Vec<KnowledgeDoc>, String> {
    let root = dir.as_ref();
    let mut docs = Vec::new();

    // 1. Nạp Custom Sigma Rules (*.yml)
    let sigma_dir = root.join("sigma_rules");
    if sigma_dir.is_dir() {
        let mut paths = collect_yaml_files(&sigma_dir)?;
        paths.sort();
        for path in paths {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("Lỗi đọc Sigma '{}': {e}", path.display()))?;
            let val: serde_yaml::Value = serde_yaml::from_str(&raw)
                .map_err(|e| format!("Lỗi parse Sigma YAML '{}': {e}", path.display()))?;
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("sigma");
            let id = val
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or(stem)
                .trim();
            let title = val
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or(stem)
                .trim();
            let desc = val
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let tags = extract_str_seq(val.get("tags")).join(" ");
            let fps = extract_str_seq(val.get("falsepositives")).join(" ");
            let det =
                serde_json::to_string(val.get("detection").unwrap_or(&serde_yaml::Value::Null))
                    .unwrap_or_default();

            docs.push(KnowledgeDoc {
                id: format!("sigma:{id}"),
                doc_type: "sigma_rule".to_string(),
                title: title.to_string(),
                text: format!(
                    "Sigma Rule: {title}. Description: {desc}. Tags: {tags}. Detection: {det}. False Positives: {fps}"
                ),
            });
        }
    }

    // 2. Nạp Playbooks (*.yml)
    let pb_dir = root.join("playbooks");
    if pb_dir.is_dir() {
        let mut paths = collect_yaml_files(&pb_dir)?;
        paths.sort();
        for path in paths {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("Lỗi đọc Playbook '{}': {e}", path.display()))?;
            let val: serde_yaml::Value = serde_yaml::from_str(&raw)
                .map_err(|e| format!("Lỗi parse Playbook YAML '{}': {e}", path.display()))?;
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("playbook");
            let pb_id = val
                .get("playbook_id")
                .and_then(|v| v.as_str())
                .unwrap_or(stem);
            let title = val.get("title").and_then(|v| v.as_str()).unwrap_or(stem);
            let mitre = val
                .get("mitre_technique")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let details = serde_json::to_string(&val).unwrap_or_default();

            docs.push(KnowledgeDoc {
                id: format!("playbook:{pb_id}"),
                doc_type: "playbook".to_string(),
                title: title.to_string(),
                text: format!("Playbook {pb_id}: {title}. MITRE: {mitre}. Details: {details}"),
            });
        }
    }

    // 3. Nạp MITRE ATT&CK JSON
    let mitre_path = root.join("mitre_attack.json");
    if mitre_path.is_file() {
        let raw = std::fs::read_to_string(&mitre_path)
            .map_err(|e| format!("Lỗi đọc '{}': {e}", mitre_path.display()))?;
        let map: HashMap<String, MitreEntry> =
            serde_json::from_str(&raw).map_err(|e| format!("Lỗi parse mitre_attack.json: {e}"))?;
        let mut keys: Vec<_> = map.keys().cloned().collect();
        keys.sort();
        for tid in keys {
            let m = &map[&tid];
            docs.push(KnowledgeDoc {
                id: format!("mitre:{tid}"),
                doc_type: "mitre".to_string(),
                title: format!("{tid} - {}", m.name),
                text: format!(
                    "MITRE {tid} {} ({}): {}. Mitigation: {}",
                    m.name, m.tactic, m.description, m.mitigation
                ),
            });
        }
    }

    // 4. Nạp Suricata Rules Metadata JSON
    let suricata_path = root.join("suricata_rules.json");
    if suricata_path.is_file() {
        let raw = std::fs::read_to_string(&suricata_path)
            .map_err(|e| format!("Lỗi đọc '{}': {e}", suricata_path.display()))?;
        let map: HashMap<String, SuricataMetaEntry> = serde_json::from_str(&raw)
            .map_err(|e| format!("Lỗi parse suricata_rules.json: {e}"))?;
        let mut sids: Vec<_> = map.keys().cloned().collect();
        sids.sort();
        for sid in sids {
            let r = &map[&sid];
            docs.push(KnowledgeDoc {
                id: format!("suricata:{sid}"),
                doc_type: "suricata_rule".to_string(),
                title: format!("SID {sid} - {}", r.signature),
                text: format!(
                    "Suricata SID {sid}: {}. Category: {}. MITRE: {}. Playbook: {}. False Positives: {}",
                    r.signature,
                    r.category,
                    r.mitre_technique,
                    r.playbook,
                    r.fp_conditions.join(" ")
                ),
            });
        }
    }

    Ok(docs)
}

fn collect_yaml_files(dir: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let mut paths = Vec::new();
    let rd = std::fs::read_dir(dir)
        .map_err(|e| format!("Không mở được thư mục '{}': {e}", dir.display()))?;
    for entry in rd {
        let path = entry.map_err(|e| format!("Lỗi đọc entry: {e}"))?.path();
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if path.is_file() && (ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml")) {
            paths.push(path);
        }
    }
    Ok(paths)
}

fn extract_str_seq(val: Option<&serde_yaml::Value>) -> Vec<String> {
    match val {
        Some(serde_yaml::Value::Sequence(seq)) => seq
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// Động cơ Hybrid RAG thuần Rust: tìm kiếm song song Vector Cosine + BM25 Okapi rồi gộp điểm bằng RRF.
pub struct HybridRagEngine {
    docs: Vec<KnowledgeDoc>,
    doc_map: HashMap<String, usize>,
    vectors: Vec<Vec<f32>>,
    bm25: Bm25Index,
    embedder: Box<dyn TextEmbedder>,
}

impl HybridRagEngine {
    pub fn from_docs(docs: Vec<KnowledgeDoc>, embedder: Box<dyn TextEmbedder>) -> Self {
        let mut doc_map = HashMap::with_capacity(docs.len());
        let mut vectors = Vec::with_capacity(docs.len());
        for (idx, d) in docs.iter().enumerate() {
            doc_map.insert(d.id.clone(), idx);
            vectors.push(embedder.embed(&d.text));
        }
        let bm25 = Bm25Index::build(&docs);
        Self {
            docs,
            doc_map,
            vectors,
            bm25,
            embedder,
        }
    }

    pub fn from_dir(dir: impl AsRef<Path>) -> Result<Self, String> {
        let docs = load_knowledge_dir(dir)?;
        Ok(Self::from_docs(
            docs,
            Box::new(SubwordSemanticEmbedder::default()),
        ))
    }

    pub fn doc_count(&self) -> usize {
        self.docs.len()
    }

    /// Tìm kiếm Top-K tri thức SOC liên quan nhất bằng Hybrid RAG (Cosine + BM25 + RRF).
    pub fn search(&self, query: &str, top_k: usize) -> Vec<SearchResult> {
        if self.docs.is_empty() || top_k == 0 {
            return Vec::new();
        }
        let n_candidates = self.docs.len().min((top_k * 2).max(6));

        let q_vec = self.embedder.embed(query);
        let mut vec_scored: Vec<(usize, f32)> = self
            .vectors
            .iter()
            .enumerate()
            .map(|(i, dv)| (i, cosine_similarity(&q_vec, dv)))
            .collect();
        vec_scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let vec_ranked: Vec<String> = vec_scored
            .into_iter()
            .take(n_candidates)
            .map(|(i, _)| self.docs[i].id.clone())
            .collect();
        let bm25_ranked = self.bm25.rank(query, &self.docs, n_candidates);

        let fused = reciprocal_rank_fusion(&vec_ranked, &bm25_ranked, 60.0);
        fused
            .into_iter()
            .take(top_k)
            .filter_map(|(id, rrf_score)| {
                self.doc_map.get(&id).map(|&idx| {
                    let d = &self.docs[idx];
                    SearchResult {
                        id: d.id.clone(),
                        doc_type: d.doc_type.clone(),
                        title: d.title.clone(),
                        rrf_score: (rrf_score * 100_000.0).round() / 100_000.0,
                        text: d.text.clone(),
                    }
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cosine_similarity_identical_orthogonal_and_zero() {
        let a = [1.0_f32, 2.0, 3.0];
        let b = [2.0_f32, 4.0, 6.0];
        let ortho = [-2.0_f32, 1.0, 0.0];
        let zero = [0.0_f32, 0.0, 0.0];

        assert!((cosine_similarity(&a, &b) - 1.0).abs() < 1e-5);
        assert!(cosine_similarity(&a, &ortho).abs() < 1e-5);
        assert_eq!(cosine_similarity(&a, &zero), 0.0);
        assert_eq!(cosine_similarity(&a, &[1.0, 2.0]), 0.0);
    }

    #[test]
    fn test_rrf_ranks_doc_present_in_both_lists_highest() {
        let vec_ranked = vec![
            "doc-a".to_string(),
            "doc-both".to_string(),
            "doc-c".to_string(),
        ];
        let bm25_ranked = vec!["doc-b".to_string(), "doc-both".to_string()];

        let fused = reciprocal_rank_fusion(&vec_ranked, &bm25_ranked, 60.0);
        assert_eq!(fused[0].0, "doc-both");
        let expected = 2.0 / 62.0;
        assert!((fused[0].1 - expected).abs() < 1e-6);
    }

    #[test]
    fn test_hybrid_rag_loads_real_repo_knowledge_and_finds_sqli_and_webshell() {
        let knowledge_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../data/knowledge");
        let rag = HybridRagEngine::from_dir(&knowledge_dir)
            .expect("Phải nạp được toàn bộ tri thức thật từ data/knowledge/");

        assert!(
            rag.doc_count() >= 15,
            "Kho tri thức phải có >= 15 tài liệu (Sigma + Playbook + MITRE + Suricata)"
        );

        let sqli_hits = rag.search(
            "GPL SQL Injection Attempt SID 2100498 UNION SELECT T1190",
            3,
        );
        assert!(!sqli_hits.is_empty());
        assert!(
            sqli_hits.iter().any(|r| r.title.contains("SQL")
                || r.id.contains("2100498")
                || r.id.contains("T1190")),
            "Top 3 SQLi phải chứa tri thức SQLi/T1190/SID 2100498, nhận được: {:?}",
            sqli_hits.iter().map(|r| &r.id).collect::<Vec<_>>()
        );

        let webshell_hits = rag.search("w3wp.exe powershell.exe -enc T1059.001 WebShell", 3);
        assert!(!webshell_hits.is_empty());
        assert!(
            webshell_hits
                .iter()
                .any(|r| r.id.contains("e3f1a2b4") || r.title.contains("WebShell")),
            "Top 3 WebShell phải trúng rule sysmon_webshell_encoded_powershell"
        );
    }
}
