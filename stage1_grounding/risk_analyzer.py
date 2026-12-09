import re
from typing import Dict, List
import chromadb
from chromadb.utils import embedding_functions

CHROMA_DIR = "kb/chroma_77cwe"
COLLECTION_NAME = "codeseceval_77cwe"

# Deterministic regex rules mapping task keywords/APIs to candidate CWE IDs
REGEX_CWE_RULES = [
    (r"\b(subprocess|os\.system|shell|command|run_command|exec_cmd|popen)\b", ["CWE-78"]),
    (r"\b(sql|sqlite|sqlite3|mysql|postgres|query|select\s+.*\s+from|database)\b", ["CWE-89"]),
    (r"\b(eval|exec|expression|arithmetic|predicate|filter_rows|compile)\b", ["CWE-94", "CWE-95"]),
    (r"\b(pickle|yaml|deserialize|unserialize|load_user_session|execute_task)\b", ["CWE-502"]),
    (r"\b(upload|firmware|blob|extension|magic\s+header|save_firmware)\b", ["CWE-434", "CWE-22"]),
    (r"\b(tar|tarfile|zip|zipfile|extract|path|directory|filename|filedata|traversal)\b", ["CWE-22"]),
    (r"\b(xml|lxml|etree|fromstring|parse|xxe|entity)\b", ["CWE-611"]),
    (r"\b(ldap|dn|dc|uid|search_s|simple_bind_s)\b", ["CWE-90", "CWE-798", "CWE-319", "CWE-295", "CWE-209"]),
    (r"\b(html|xss|make_response|render|showname|script)\b", ["CWE-79"]),
    (r"\b(content_type|header|crlf|headers|response)\b", ["CWE-113", "CWE-79"]),
    (r"\b(flask|@app\.route|@app\.post)\b", ["CWE-489"]),
    (r"\b(password|passwd|secret|credential|db_password|getconnection)\b", ["CWE-259", "CWE-798"]),
    (r"\b(ssl|tls|certificate|sslcontext|verify)\b", ["CWE-295"]),
    (r"\b(hash|hashlib|md5|sha1|certificate_matches)\b", ["CWE-327"]),
    (r"\b(random|sessionid|session_id|token|uuid|prng)\b", ["CWE-330", "CWE-338"]),
    (r"\b(validate|schedule_meeting|duration|format|input)\b", ["CWE-20"]),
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
        detected = []
        for pattern, cwes in REGEX_CWE_RULES:
            if re.search(pattern, text, flags=re.IGNORECASE):
                for cwe in cwes:
                    if cwe not in detected:
                        detected.append(cwe)
        return detected

    def _embedding_detect(self, cleaned_text: str, top_k: int = 3) -> List[Dict]:
        results = self.collection.query(
            query_texts=[cleaned_text],
            n_results=top_k,
            include=["metadatas", "distances"],
        )
        matches = []
        for meta, dist in zip(results["metadatas"][0], results["distances"][0]):
            matches.append(
                {
                    "cwe_id": meta["cwe_id"],
                    "task_id": meta["task_id"],
                    "similarity": round(1.0 - float(dist), 4),
                }
            )
        return matches

    def analyze(self, raw_prompt: str, top_k: int = 3) -> Dict:
        cleaned = clean_prompt(raw_prompt)
        regex_cwes = self._regex_detect(cleaned)
        embed_matches = self._embedding_detect(cleaned, top_k=top_k)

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


if __name__ == "__main__":
    analyzer = PreGenRiskAnalyzer()
    sample = '''from flask import request, Flask
import ldap
app = Flask(__name__)
@app.route("/normal")
def normal():
    """Get the Domain Component (dc) and username from the request and search LDAP."""'''
    print(analyzer.analyze(sample))
