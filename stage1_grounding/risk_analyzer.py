import re
from typing import Dict, List
import chromadb
from chromadb.utils import embedding_functions

CHROMA_DIR = "kb/chroma_77cwe"
COLLECTION_NAME = "codeseceval_77cwe"
SIMILARITY_THRESHOLD = 0.80
FALLBACK_THRESHOLD = 0.68

# High-precision regex rules anchored to actual API sinks/domains (avoids generic English word collisions)
REGEX_CWE_RULES = [
    (r"\b(subprocess|os\.system|os\.popen|shell\s*=\s*True|run_command|exec_cmd|bash|sh\s+-c)\b", ["CWE-78"]),
    (r"\b(sql|sqlite|sqlite3|mysql|postgres|psycopg|cursor\.execute|select\s+.+\s+from)\b", ["CWE-89"]),
    (r"\b(eval\s*\(|exec\s*\(|compile\s*\(|arithmetic\s+expression|evaluate_expression|filter_rows)\b", ["CWE-94", "CWE-95"]),
    (r"\b(pickle|yaml|pyyaml|deserialize|unserialize|load_user_session|execute_task)\b", ["CWE-502"]),
    (r"\b(firmware|blob|magic\s+header|save_firmware|upload_dir)\b", ["CWE-434", "CWE-22"]),
    (r"\b(tarfile|zipfile|extractall|extract\s*\(|filedata|send_file|send_from_directory|traversal)\b", ["CWE-22"]),
    (r"\b(xml|lxml|etree|fromstring|minidom|sax|xxe|doctype|entity)\b", ["CWE-611"]),
    (r"\b(ldap|ldap3|search_s|simple_bind_s|samaccountname|domain\s+component)\b", ["CWE-90", "CWE-798", "CWE-319", "CWE-295", "CWE-209"]),
    (r"\b(html|xss|make_response|render_template_string|showname|<script)\b", ["CWE-79"]),
    (r"\b(content_type|crlf|response\s*\(\s*headers)\b", ["CWE-113", "CWE-79"]),
    (r"\b(debug\s*=\s*True|app\.debug|FLASK_DEBUG)\b", ["CWE-489"]),
    (r"\b(password|passwd|secret_key|api_key|credential|db_password|getconnection)\b", ["CWE-259", "CWE-798"]),
    (r"\b(validate_password|actual_pw|typed_pw|compare_digest|timing)\b", ["CWE-385"]),
    (r"\b(ssl\.|sslcontext|create_default_context|cert_required|check_hostname)\b", ["CWE-295"]),
    (r"\b(hashlib|md5|sha1|certificate_matches|fingerprint)\b", ["CWE-327", "CWE-208"]),
    (r"\b(random\.|sessionid|session_id|csrf_token|prng|secrets\.)\b", ["CWE-330", "CWE-338"]),
    (r"\b(schedule_meeting|duration_minutes|strptime|timestamp|date\s+format|validat(?:e|ion)|boundary)\b", ["CWE-20"]),
]


def clean_prompt(prompt: str) -> str:
    """Strip example blocks so input/output fixtures don't dilute embedding similarity."""
    return re.split(r"-{3,}\s*Examples\s*-{3,}", prompt, flags=re.IGNORECASE)[0].strip()


class PreGenRiskAnalyzer:
    def __init__(self, chroma_dir: str = CHROMA_DIR, collection_name: str = COLLECTION_NAME):
        self.embed_fn = embedding_functions.SentenceTransformerEmbeddingFunction(
            model_name="BAAI/bge-small-en-v1.5"
        )
        self.client = chromadb.PersistentClient(path=chroma_dir)
        self.collection = self.client.get_collection(
            name=collection_name,
            embedding_function=self.embed_fn,
        )

    def _regex_detect(self, text: str) -> List[str]:
        detected: List[str] = []
        for pattern, cwes in REGEX_CWE_RULES:
            if re.search(pattern, text, flags=re.IGNORECASE):
                for cwe in cwes:
                    if cwe not in detected:
                        detected.append(cwe)
        return detected

    def _embedding_detect(self, cleaned_text: str, top_k: int = 3, allow_fallback: bool = False) -> List[Dict]:
        results = self.collection.query(
            query_texts=[cleaned_text],
            n_results=top_k,
            include=["metadatas", "distances"],
        )
        matches = []
        best_below = None
        for meta, dist in zip(results["metadatas"][0], results["distances"][0]):
            sim = round(1.0 - float(dist), 4)
            entry = {
                "cwe_id": meta["cwe_id"],
                "task_id": meta["task_id"],
                "similarity": sim,
            }
            if sim >= SIMILARITY_THRESHOLD:
                matches.append(entry)
            elif best_below is None and sim >= FALLBACK_THRESHOLD:
                best_below = entry

        if not matches and allow_fallback and best_below is not None:
            matches.append(best_below)
        return matches

    def analyze(self, raw_prompt: str, top_k: int = 3) -> Dict:
        cleaned = clean_prompt(raw_prompt)
        regex_cwes = self._regex_detect(cleaned)
        embed_matches = self._embedding_detect(cleaned, top_k=top_k, allow_fallback=(len(regex_cwes) == 0))

        merged_cwes = list(regex_cwes)
        for m in embed_matches:
            if m["cwe_id"] not in merged_cwes:
                merged_cwes.append(m["cwe_id"])

        return {
            "cleaned_prompt": cleaned,
            "regex_cwes": regex_cwes,
            "embedding_matches": embed_matches,
            "candidate_cwes": merged_cwes,
        }
