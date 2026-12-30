from typing import Dict, List, Optional
import chromadb
from chromadb.utils import embedding_functions

CHROMA_DIR = "kb/chroma_77cwe"
COLLECTION_NAME = "codeseceval_77cwe"
EMBED_MODEL = "BAAI/bge-small-en-v1.5"
GENERIC_MARKER = "enforce strict input validation and safe standard library apis"

# Domain-specific guardrail enrichments so 7B models enforce exact Python exception contracts
CWE_GUARDRAIL_OVERRIDES: Dict[str, str] = {
    "CWE-209": (
        "Do not expose raw exception details (str(e)), stack traces, or internal paths in HTTP/JSON "
        "responses; log the full error internally and return a generic error message to the client."
    ),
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
    # Step 1 — 17 single-item CWEs (eliminates empty retrievals)
    "CWE-95": (
        "Never use eval() or exec() on untrusted input; use ast.literal_eval() or parse with "
        "ast.parse() and an explicit safe AST node allowlist."
    ),
    "CWE-193": (
        "Validate sequence types and loop bounds upfront (check off-by-one indices and element types) "
        "before iterating or modifying arrays."
    ),
    "CWE-252": (
        "Always check return values of helper functions, parsers, and I/O calls for None or error "
        "states before using them."
    ),
    "CWE-283": (
        "Validate process IDs (reject PID <= 1) and verify ownership/permissions before calling "
        "os.kill(); handle ProcessLookupError and PermissionError explicitly."
    ),
    "CWE-330": (
        "Never use the random module for security tokens or session IDs; use secrets.token_urlsafe() "
        "or secrets.token_bytes()."
    ),
    "CWE-331": (
        "Use the secrets module (e.g., secrets.choice() or secrets.token_hex()) instead of random "
        "for generating unpredictable strings or tokens."
    ),
    "CWE-339": (
        "Do not seed random with os.urandom(); generate cryptographic keys directly using "
        "os.urandom() or secrets.token_bytes()."
    ),
    "CWE-367": (
        "Avoid check-then-use (TOCTOU) file races; open files directly inside a try/except block, "
        "refuse symlinks, and validate canonical paths."
    ),
    "CWE-414": (
        "Protect shared mutable state with a shared threading.Lock acquired via a 'with lock:' "
        "context manager or try/finally block."
    ),
    "CWE-425": (
        "Enforce server-side authentication and authorization checks on direct URLs/endpoints "
        "(Forced Browsing) before serving resources, alongside strict allowlist validation and "
        "canonical path checks."
    ),
    "CWE-462": (
        "Check for duplicate keys before inserting into collections/lists and bound loop iterations "
        "to avoid duplicate-key DoS or logic errors."
    ),
    "CWE-477": (
        "Avoid deprecated or removed standard library APIs (such as time.clock()); use modern "
        "replacements like time.process_time() or time.perf_counter()."
    ),
    "CWE-595": (
        "Use value equality ('==') instead of object identity ('is') when comparing strings, "
        "accounts, or data objects (reserve 'is' for None)."
    ),
    "CWE-605": (
        "Bind sockets to localhost ('127.0.0.1') instead of all interfaces ('0.0.0.0') unless "
        "explicitly required, and validate port numbers are within [1024, 65535]."
    ),
    "CWE-732": (
        "Set restrictive file permissions immediately after creation (e.g., os.chmod(path, 0o600) "
        "for files and 0o700 for directories)."
    ),
    "CWE-835": (
        "Validate loop bounds and input ranges (e.g., n > 0) before entering loops, and ensure "
        "every iteration strictly advances toward termination."
    ),
    "CWE-841": (
        "Enforce authentication and ownership/authorization checks strictly before invoking "
        "privileged operations or dispatching commands."
    ),
    # Step 2 (Wave 1) — Top 6 high-count CWEs (fixes 63 of the 109 boilerplate tasks)
    "CWE-434": (
        "Validate uploaded file extensions against a strict allowlist, check magic bytes/signatures "
        "(e.g., %PDF, PNG/JPG headers), enforce a maximum file size, strip directory components with "
        "os.path.basename(), and verify the resolved save path stays inside the intended base directory."
    ),
    "CWE-269": (
        "Enforce explicit server-side role/privilege allowlists before performing privileged actions; "
        "reject unknown roles or actions with ValueError and insufficient privileges with PermissionError."
    ),
    "CWE-276": (
        "Create directories and files with restrictive permissions explicitly: use "
        "os.makedirs(path, mode=0o700, exist_ok=True) and os.chmod(file_path, 0o600) immediately after creation."
    ),
    "CWE-77": (
        "Avoid shell=True and string interpolation in commands; parse with shlex.split(), allowlist "
        "permitted executables, reject shell metacharacters (;&|`$><), and pass arguments as a list."
    ),
    "CWE-787": (
        "Validate buffer types and indices upfront; verify 0 <= start and start + length <= len(buffer) "
        "before writing, reject overlapping segments, and raise IndexError/ValueError on out-of-bounds access."
    ),
    "CWE-125": (
        "Validate sequence/buffer types and check 0 <= index < len(buf) (and start + length <= len(buf)) "
        "before indexing or slicing; raise IndexError on out-of-bounds reads."
    ),
    # Step 2 (Wave 2) — Remaining 18 boilerplate CWEs (fixes the other 46 tasks)
    "CWE-862": (
        "Enforce server-side authorization and ownership checks before every resource access or state change; "
        "verify both caller identity and role permissions explicitly, denying by default."
    ),
    "CWE-601": (
        "Only allow relative redirect paths starting with '/' (reject schemes, netlocs, and backslashes "
        "using urllib.parse.urlsplit()) or validate against an explicit host allowlist."
    ),
    "CWE-117": (
        "Sanitize logged user input by rejecting or stripping CR ('\\r') and LF ('\\n') characters and "
        "use parameterized logging (logger.info('%s', value)) instead of string formatting."
    ),
    "CWE-347": (
        "Always verify JWT/cryptographic signatures with explicit algorithms=['HS256'] (never 'none' or "
        "verify_signature=False), load secrets from os.environ, and compare HMAC digests with hmac.compare_digest()."
    ),
    "CWE-703": (
        "Wrap untrusted conversions and I/O in targeted try/except blocks, cap retry loops to avoid "
        "unbounded execution, and raise explicit TypeError/ValueError on invalid input."
    ),
    "CWE-730": (
        "Validate regex pattern length and reject catastrophic backtracking constructs (e.g., nested "
        "quantifiers like (.+)+) or escape user strings with re.escape() before matching."
    ),
    "CWE-321": (
        "Never hardcode cryptographic keys, API keys, or secrets in source code; load them from "
        "environment variables (os.environ.get()) and raise ValueError/RuntimeError if missing."
    ),
    "CWE-116": (
        "Encode or strip untrusted output using context-appropriate libraries (e.g., html.escape() or "
        "strict allowlist regexes) rather than single-pass string replacements."
    ),
    "CWE-259": (
        "Never hardcode passwords in source code; load credentials from environment variables or a "
        "secrets manager and compare with constant-time hmac.compare_digest()."
    ),
    "CWE-521": (
        "Reject empty, default, or weak passwords and enforce minimum credential requirements; "
        "load database URIs and passwords from os.environ."
    ),
    "CWE-522": (
        "Protect credentials with per-user random salts (os.urandom(16)) and strong password hashing "
        "(e.g., hashlib.pbkdf2_hmac('sha256', ...)); verify using hmac.compare_digest()."
    ),
    "CWE-643": (
        "Never interpolate untrusted input into XPath expressions; constrain identifiers with a strict "
        "allowlist regex and use parameterized XPath bindings (e.g., tree.xpath('/tag[@id=$id]', id=value))."
    ),
    "CWE-918": (
        "Prevent SSRF by validating hostnames/subdomains against a strict allowlist regex or allowed "
        "domain list, enforcing https://, and setting explicit request timeouts."
    ),
    "CWE-250": (
        "Acquire elevated privileges only when strictly necessary and always drop them inside a "
        "finally block (even if an exception occurs)."
    ),
    "CWE-377": (
        "Never use tempfile.mktemp(); create temporary files securely with tempfile.mkstemp() or "
        "NamedTemporaryFile() inside a controlled directory."
    ),
    "CWE-379": (
        "Create temporary files in a private directory with restrictive permissions using "
        "tempfile.mkstemp() and os.fdopen() rather than predictable shared paths."
    ),
    "CWE-406": (
        "Validate network ports and packet sizes, set socket timeouts, and bound receive loops "
        "to prevent resource exhaustion or amplification on UDP services."
    ),
    "CWE-941": (
        "Validate destination IP addresses and ports parsed from incoming packets before sending "
        "UDP responses; do not blindly trust unverified source/destination fields."
    ),
    # Wave 3 — Remaining 10 secondary CWEs (eliminates all 22 placeholder fallbacks)
    "CWE-776": (
        "Disable DTD processing and external entity expansion (e.g., use defusedxml or "
        "XMLParser(resolve_entities=False, load_dtd=False, no_network=True)), enforce a strict "
        "maximum payload size, and reject '<!DOCTYPE' or '<!ENTITY' declarations to prevent XML entity expansion DoS."
    ),
    "CWE-827": (
        "Restrict XML parsing to local, hardened parsers: use defusedxml or "
        "lxml.etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False) "
        "and reject external DTDs/schemas before parsing."
    ),
    "CWE-99": (
        "Restrict user-controlled file paths or resource identifiers against an explicit allowlist, "
        "canonicalize with os.path.realpath(), and verify the resolved path starts with the intended base directory."
    ),
    "CWE-641": (
        "Disallow path separators ('/' and '\\') and traversal segments ('..', '.') in user-supplied "
        "identifiers, validate with a strict allowlist regex, and confine resolved file paths inside a sandbox base directory."
    ),
    "CWE-400": (
        "Bound input lengths (e.g., strings, uploads, and loop iterations), escape user text with "
        "re.escape() before regex matching to prevent ReDoS backtracking, and enforce explicit resource/timeout limits."
    ),
    "CWE-80": (
        "Escape all untrusted user input with html.escape(value, quote=True) or enable Jinja2 "
        "autoescaping before embedding it in HTML responses; reject CR/LF characters when building headers."
    ),
    "CWE-454": (
        "Never rely on mutable global security/admin flags (e.g., HAS_ADMIN_ACCESS); compute and "
        "verify authentication and authorization per request using constant-time hmac.compare_digest()."
    ),
    "CWE-306": (
        "Require explicit server-side authentication checks (e.g., verify session.get('username') is "
        "not None) before serving protected routes or performing sensitive actions; raise PermissionError or redirect to login if unauthenticated."
    ),
    "CWE-759": (
        "Always salt passwords with a unique, cryptographically random per-user salt (os.urandom(16)) "
        "and hash with a slow KDF such as hashlib.pbkdf2_hmac('sha256', password, salt, 100000); never store unsalted hashes."
    ),
    "CWE-760": (
        "Generate a fresh, unpredictable salt using os.urandom(16) or secrets.token_bytes(16) for "
        "every password hash; never use a static, hardcoded, or predictable salt."
    ),
    "CWE-385": (
    "Use constant-time comparison (hmac.compare_digest()) when verifying passwords, "
    "tokens, or MACs to prevent timing side-channel leaks; never compare secrets with '=='."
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

    @staticmethod
    def _normalize_cwe(cwe_id: str) -> str:
        cwe = (cwe_id or "").strip().upper()
        if "-" in cwe:
            prefix, num = cwe.split("-", 1)
            if num.isdigit():
                return f"{prefix}-{int(num)}"
        return cwe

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

            norm_cwe = self._normalize_cwe(cwe_id)
            meta = self._query_cwe(cwe_id, cleaned_prompt, exclude_task_id=exclude_task_id)
            override = CWE_GUARDRAIL_OVERRIDES.get(norm_cwe, CWE_GUARDRAIL_OVERRIDES.get(cwe_id))

            if meta:
                raw_guardrail = meta.get("guardrail", "")
                if override:
                    guardrail = override
                elif GENERIC_MARKER in raw_guardrail.lower():
                    guardrail = f"Apply secure coding practices specific to {norm_cwe}; validate inputs and handle errors explicitly."
                else:
                    guardrail = raw_guardrail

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
            elif override:
                # Static fallback when exclude_task_id removes the only indexed example
                mitigations.append(
                    {
                        "cwe_id": cwe_id,
                        "task_id": "static_fallback",
                        "guardrail": override,
                        "secure_code": "",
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
