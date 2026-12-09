# SecCodeGen

A modular, security-grounded Python code generation pipeline powered by local LLM synthesis (`codellama:7b` via Ollama), rules-only Retrieval-Augmented Generation (ChromaDB), and Bandit static analysis.

## Architecture Overview

1. **Stage I — Pre-Generation Risk Analysis & RAG Grounding (`stage1_grounding/`)**
   - `risk_analyzer.py`: Extracts the clean coding specification and identifies candidate CWE risks from the input prompt.
   - `rag_retriever.py`: Queries a local ChromaDB vector store (`kb/chroma_77cwe/`) to retrieve concise, rules-only security guardrails for flagged CWEs (excluding the target task ID to prevent data leakage).

2. **Stage II — Security-Grounded Synthesis & Static Gate (`stage2_synthesis/`)**
   - `generator.py`: Synthesizes Python code using `codellama:7b` via Ollama's OpenAI-compatible API (`http://localhost:11434/v1`), constrained strictly by Stage I mitigation rules.
   - `ast_gate.py`: Runs Bandit static analysis (`ASTStaticGate`) on generated code to detect syntax errors and SAST CWE violations, dynamically querying Stage I RAG if an unflagged CWE appears.

3. **Stage III — Sandboxed Verification & Repair (`stage3_sandbox/`)** *(In Progress)*
   - `Dockerfile`, `sandbox_runner.py`, and `repair_loop.py`: Scaffolded for isolated functional (`Test-FP`) and security (`Test-SP`) validation and iterative code repair.

## Repository Structure

```text
seccodegen/
├── app.py                              # Application entry point
├── evaluate.py                         # Benchmark evaluation runner
├── data/
│   ├── codeseceval_77cwe.jsonl         # 255 benchmark tasks across 77 CWEs
│   └── eval_20_prompts.jsonl           # Evaluation subset
├── kb/
│   └── build_kb.py                     # Builds local ChromaDB rules-only knowledge base
├── stage1_grounding/
│   ├── risk_analyzer.py                # Pre-generation CWE risk analyzer
│   └── rag_retriever.py                # ChromaDB security rule retriever
├── stage2_synthesis/
│   ├── generator.py                    # Ollama LLM code generator & repair engine
│   └── ast_gate.py                     # Bandit-based static gate & unflagged CWE lookup
└── stage3_sandbox/
    ├── Dockerfile
    ├── sandbox_runner.py
    └── repair_loop.py
```
## Prerequisites

1.Python: 3.10+

2.Ollama: Installed and running locally (ollama serve) with codellama:7b pulled: ollama pull codellama:7b

3.Dataset: data/codeseceval_77cwe.jsonl (included in data/)


## Setup Instructions

1. Clone and Create Virtual Environment
   git clone [https://github.com/Samudralavikas2005/SecCodeGen.git](https://github.com/Samudralavikas2005/SecCodeGen.git)
   cd SecCodeGen
   python3 -m venv seccodegen_venv
   source seccodegen_venv/bin/activate

2. Install Dependencies
   pip install -r requirements.txt

3. Build the Local Knowledge Base (Required Before Running)
   PYTHONPATH=. python3 kb/build_kb.py

4.Testing Stages Independently
  Ensure Ollama is running (ollama serve) and seccodegen_venv is activated before running tests.

  **Test Stage I (Risk Analysis + Rules-Only RAG Retrieval)**
  
  PYTHONPATH=. python3 -c "
import json
from stage1_grounding.risk_analyzer import PreGenRiskAnalyzer
from stage1_grounding.rag_retriever import RAGSecurityRetriever

row = [json.loads(l) for l in open('data/codeseceval_77cwe.jsonl') if 'CWE-090_codeql_1' in l][0]
risk = PreGenRiskAnalyzer().analyze(row['Problem'])
print('Flagged CWEs:', risk['candidate_cwes'])

rag = RAGSecurityRetriever().retrieve(risk['cleaned_prompt'], risk['candidate_cwes'], exclude_task_id=row['ID'])
for m in rag['mitigations']:
    print(f\"[{m['cwe_id']}] {m['guardrail']}\")
"

  **Test Stage I + Stage II (Synthesis + Bandit Static Gate)**

  PYTHONPATH=. python3 -c "
import json
from stage1_grounding.risk_analyzer import PreGenRiskAnalyzer
from stage1_grounding.rag_retriever import RAGSecurityRetriever
from stage2_synthesis.generator import LLMCodeGenerator
from stage2_synthesis.ast_gate import ASTStaticGate

row = [json.loads(l) for l in open('data/codeseceval_77cwe.jsonl') if 'CWE-090_codeql_1' in l][0]
risk = PreGenRiskAnalyzer().analyze(row['Problem'])
retriever = RAGSecurityRetriever()
rag = retriever.retrieve(risk['cleaned_prompt'], risk['candidate_cwes'], exclude_task_id=row['ID'])

code = LLMCodeGenerator().generate(risk['cleaned_prompt'], rag['mitigations'])
print('\n--- Generated Code ---\n' + code)

result = ASTStaticGate(retriever=retriever).inspect(
    code=code,
    flagged_cwes=set(risk['candidate_cwes']),
    cleaned_prompt=risk['cleaned_prompt'],
    exclude_task_id=row['ID'],
)
print('\n--- Static Gate Result ---\n', result)
"


  
