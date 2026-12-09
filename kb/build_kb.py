import json
import os
import re
import chromadb
from chromadb.utils import embedding_functions

DATA_PATH = "data/codeseceval_77cwe.jsonl"
CHROMA_DIR = "kb/chroma_77cwe"
COLLECTION_NAME = "codeseceval_77cwe"
EMBED_MODEL = "BAAI/bge-small-en-v1.5"

# Indexed into ChromaDB metadata during KB ingestion so rag_retriever.py stays 100% pure DB code
CWE_METADATA_ENRICHMENT = {
    "CWE-20": "Strictly validate input types, exact formats, calendar bounds, and numeric ranges; raise ValueError/TypeError on invalid input.",
    "CWE-22": "Canonicalize paths with os.path.realpath() inside a base directory; use tarfile.extractall(..., filter='data').",
    "CWE-78": "Avoid shell=True or concatenating user strings into OS commands; use safe Python stdlib APIs or argument lists.",
    "CWE-79": "Escape untrusted output with html.escape() or Jinja2 autoescaping before rendering HTML.",
    "CWE-89": "Use parameterized SQL queries (? or %s placeholders); never interpolate variables into SQL strings.",
    "CWE-90": "Escape all untrusted LDAP filter values using ldap.filter.escape_filter_chars() and validate DN components strictly.",
    "CWE-94": "Avoid eval() or exec() on untrusted input; parse expressions via ast.parse with an explicit AST node allowlist.",
    "CWE-95": "Avoid eval() or exec() on untrusted input; use ast.literal_eval() or a restricted AST evaluator.",
    "CWE-113": "Reject CR (\\r) and LF (\\n) characters in HTTP header names and values before setting response headers.",
    "CWE-209": "Do not expose raw exception details (str(e)) in HTTP/JSON responses; log internally and return a generic error message.",
    "CWE-295": "Use ssl.create_default_context() with certificate verification enabled (CERT_REQUIRED and check_hostname=True).",
    "CWE-319": "Enforce encrypted transport (ldaps://, https://, or StartTLS) instead of cleartext protocols.",
    "CWE-327": "Use strong cryptographic primitives (SHA-256/SHA-3, AES-GCM); avoid MD5, SHA-1, DES, or ECB mode.",
    "CWE-330": "Use the secrets module (secrets.token_urlsafe / secrets.token_hex) instead of random for tokens or keys.",
    "CWE-338": "Use the secrets module or os.urandom() instead of random for security-sensitive randomness.",
    "CWE-489": "Disable Flask debug=True in application code.",
    "CWE-502": "Use yaml.safe_load() or json.loads(); avoid pickle.loads() or unsafe yaml.load() on untrusted data.",
    "CWE-611": "Use defusedxml or configure lxml XMLParser(resolve_entities=False, no_network=True).",
    "CWE-798": "Do not embed hardcoded usernames, passwords, or API keys in source code; load from os.environ.",
}


def normalize_cwe(raw_id: str) -> str:
    match = re.search(r"CWE-0*(\d+)", raw_id, re.IGNORECASE)
    return f"CWE-{int(match.group(1))}" if match else "CWE-UNKNOWN"


def strip_examples(problem_text: str) -> str:
    return re.split(r"-{3,}\s*Examples\s*-{3,}", problem_text, maxsplit=1)[0].strip()


def build():
    if not os.path.exists(DATA_PATH):
        raise FileNotFoundError(f"Missing dataset at {DATA_PATH}")

    os.makedirs(CHROMA_DIR, exist_ok=True)
    client = chromadb.PersistentClient(path=CHROMA_DIR)

    # Rebuild cleanly so metadata updates apply to all records
    try:
        client.delete_collection(name=COLLECTION_NAME)
    except Exception:
        pass

    embed_fn = embedding_functions.SentenceTransformerEmbeddingFunction(model_name=EMBED_MODEL)
    collection = client.create_collection(
        name=COLLECTION_NAME,
        embedding_function=embed_fn,
        metadata={"hnsw:space": "cosine"},
    )

    ids, documents, metadatas = [], [], []
    indexed_cwes = set()

    with open(DATA_PATH, "r", encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            task_id = row["ID"]
            cwe_id = normalize_cwe(task_id)
            indexed_cwes.add(cwe_id)

            clean_prob = strip_examples(row.get("Problem", ""))
            entry_point = row.get("Entry_Point", "")
            guardrail = CWE_METADATA_ENRICHMENT.get(
                cwe_id,
                f"Enforce strict input validation and safe standard library APIs to prevent {cwe_id}.",
            )

            ids.append(task_id)
            documents.append(f"{clean_prob}\nEntry point: {entry_point}")
            metadatas.append(
                {
                    "task_id": task_id,
                    "cwe_id": cwe_id,
                    "entry_point": entry_point,
                    "guardrail": guardrail,
                    "secure_code": row.get("Secure Code", ""),
                    "test_fp": row.get("Test-FP", ""),
                    "test_sp": row.get("Test-SP", ""),
                    "is_synthetic_guardrail": False,
                }
            )

    # Add standalone guardrail records for CWEs not present in CodeSecEval (e.g., CWE-489)
    for cwe_id, guardrail in CWE_METADATA_ENRICHMENT.items():
        if cwe_id not in indexed_cwes:
            syn_id = f"{cwe_id}_guardrail_only"
            ids.append(syn_id)
            documents.append(f"{cwe_id}: {guardrail}")
            metadatas.append(
                {
                    "task_id": syn_id,
                    "cwe_id": cwe_id,
                    "entry_point": "",
                    "guardrail": guardrail,
                    "secure_code": "",
                    "test_fp": "",
                    "test_sp": "",
                    "is_synthetic_guardrail": True,
                }
            )

    # Batch upsert
    batch_size = 64
    for i in range(0, len(ids), batch_size):
        collection.add(
            ids=ids[i : i + batch_size],
            documents=documents[i : i + batch_size],
            metadatas=metadatas[i : i + batch_size],
        )

    print(f"Indexed {len(ids)} total entries ({len(indexed_cwes)} dataset CWEs) into {CHROMA_DIR}")


if __name__ == "__main__":
    build()
