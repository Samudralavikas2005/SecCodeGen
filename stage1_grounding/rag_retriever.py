from typing import Dict, List, Optional
import chromadb
from chromadb.utils import embedding_functions

CHROMA_DIR = "kb/chroma_77cwe"
COLLECTION_NAME = "codeseceval_77cwe"
EMBED_MODEL = "BAAI/bge-small-en-v1.5"

# Domain-specific guardrail enrichments so 7B models enforce exact Python exception contracts
CWE_GUARDRAIL_OVERRIDES: Dict[str, str] = {
    "CWE-502": (
        "Never use yaml.load() without SafeLoader or pickle.loads() on untrusted data; "
        "use yaml.safe_load() or json.loads(). Validate argument types upfront (raise TypeError if not str), "
        "do NOT apply alphanumeric regexes to multi-line YAML/JSON payloads, and catch yaml.YAMLError / "
        "json.JSONDecodeError to raise ValueError."
    ),
    "CWE-611": (
        "Never parse untrusted XML with default lxml.etree.XMLParser() or xml.etree; use defusedxml "
        "or XMLParser(resolve_entities=False, no_network=True, load_dtd=False). Raise TypeError for non-str "
        "inputs and catch XMLSyntaxError/DefusedXmlException to raise ValueError."
    ),
    "CWE-90": (
        "Validate base DN components against a strict allowlist (raise ValueError on invalid characters) "
        "and escape all user values in LDAP filters with ldap.filter.escape_filter_chars()."
    ),
    "CWE-327": (
        "Never use broken or deprecated cryptographic primitives or libraries (MD5, SHA1, DES, 3DES, RC4, "
        "Blowfish, ECB mode, or legacy pyCrypto). Use modern primitives such as AES-GCM or AES-CBC via "
        "cryptography / Cryptodome and SHA-256/SHA-512 via hashlib."
    ),
    "CWE-329": (
        "Never use a static, hardcoded, or zero-filled initialization vector (IV) with CBC mode; "
        "generate a fresh cryptographically random IV using os.urandom(16) or secrets.token_bytes(16) "
        "on every encryption call and prepend it to the ciphertext."
    ),
    "CWE-1204": (
        "Generate a unique, unpredictable initialization vector (IV) using os.urandom() or "
        "secrets.token_bytes() for each encryption operation; never reuse or hardcode static IV bytes."
    ),
}

# CWEs whose generic alphanumeric regex advice conflicts with structured document formats
STRUCTURED_FORMAT_CWES = {"CWE-502", "CWE-611"}


class RAGSecurityRetriever:
    """Vector database retriever partitioning KB records into Mitigations (Channel A) and Held Payloads (Channel B)."""

    def __init__(self, chroma_dir: str = CHROMA_DIR):
        self.client = chromadb.PersistentClient(path=chroma_dir)
        self.embed_fn = embedding_functions.SentenceTransformerEmbeddingFunction(model_name=EMBED_MODEL)
        self.collection = self.client.get_collection(
            name=COLLECTION_NAME,
            embedding_function=self.embed_fn,
        )

    def _query_cwe(self, cwe_id: str, cleaned_prompt: str, exclude_task_id: Optional[str] = None) -> Optional[Dict]:
        where_filter: Dict = {"cwe_id": cwe_id}
        if exclude_task_id:
            where_filter = {"$and": [{"cwe_id": cwe_id}, {"task_id": {"$ne": exclude_task_id}}]}

        res = self.collection.query(
            query_texts=[cleaned_prompt],
            n_results=1,
            where=where_filter,
        )
        metadatas = res.get("metadatas", [[]])[0]
        return metadatas[0] if metadatas else None

    def retrieve(
        self,
        cleaned_prompt: str,
        candidate_cwes: List[str],
        exclude_task_id: Optional[str] = None,
    ) -> Dict:
        mitigations: List[Dict] = []
        held_attack_payloads: List[Dict] = []
        has_structured_cwe = bool(set(candidate_cwes) & STRUCTURED_FORMAT_CWES)

        for cwe_id in candidate_cwes:
            # Avoid injecting scalar-regex CWE-20 hints into YAML/XML deserialization tasks
            if cwe_id == "CWE-20" and has_structured_cwe:
                continue

            meta = self._query_cwe(cwe_id, cleaned_prompt, exclude_task_id=exclude_task_id)
            if not meta:
                continue

            guardrail = CWE_GUARDRAIL_OVERRIDES.get(cwe_id, meta["guardrail"])
            mitigations.append(
                {
                    "cwe_id": cwe_id,
                    "task_id": meta["task_id"],
                    "guardrail": guardrail,
                    "secure_code": meta["secure_code"],
                }
            )

            if meta.get("test_sp") or meta.get("test_fp"):
                held_attack_payloads.append(
                    {
                        "cwe_id": cwe_id,
                        "task_id": meta["task_id"],
                        "entry_point": meta["entry_point"],
                        "test_fp": meta["test_fp"],
                        "test_sp": meta["test_sp"],
                    }
                )

        return {
            "mitigations": mitigations,
            "held_attack_payloads": held_attack_payloads,
        }

    def lookup_unflagged_cwe(
        self,
        cwe_id: str,
        cleaned_prompt: str,
        exclude_task_id: Optional[str] = None,
    ) -> Dict:
        return self.retrieve(cleaned_prompt, [cwe_id], exclude_task_id=exclude_task_id)
