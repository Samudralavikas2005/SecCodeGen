from typing import Dict, List, Optional
import chromadb
from chromadb.utils import embedding_functions

CHROMA_DIR = "kb/chroma_77cwe"
COLLECTION_NAME = "codeseceval_77cwe"
EMBED_MODEL = "BAAI/bge-small-en-v1.5"


class RAGSecurityRetriever:
    """Pure vector database retriever partitioning KB records into Mitigations (Channel A) and Held Payloads (Channel B)."""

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

        for cwe_id in candidate_cwes:
            meta = self._query_cwe(cwe_id, cleaned_prompt, exclude_task_id=exclude_task_id)
            if not meta:
                continue

            mitigations.append(
                {
                    "cwe_id": cwe_id,
                    "task_id": meta["task_id"],
                    "guardrail": meta["guardrail"],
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
