# Local Qwen3 embedding smoke

This small Linux x86-64 proof covers the llama.cpp adapter in [ADR-0004](https://github.com/Cephalon-Labs/Cehpalon-Engine-Docs/blob/main/internal/adr/ADR-0004-ai-retrieval-profile.md) for [#16](https://github.com/Cephalon-Labs/Cehpalon-Engine/issues/16) and [#17](https://github.com/Cephalon-Labs/Cehpalon-Engine/issues/17). The [retrieval workload](https://github.com/Cephalon-Labs/Cehpalon-Engine-Docs/blob/main/internal/validation/ai-retrieval-workload.md) defines the full evaluation. Ollama remains the primary provider in the ADR. This smoke exercises one local provider and leaves model quality, full corpus evaluation, tenant isolation, Qdrant integration, provider equivalence, and performance open. Runtime maturity remains M0.

## Offline checks

From the Samples root, use Python 3.10 or newer with the standard library.

```bash
python3 -B -m unittest discover -s ai-retrieval/embedding -p 'test_*.py'
```

These tests use synthetic responses and launch no model. They cover query rendering, input limits, truncation, response validation, normalization, pin failure, redirects and process cleanup.

## Local model

Use a trusted, private Linux directory containing the three existing [W0 artifacts](https://github.com/Cephalon-Labs/Cehpalon-Engine-Docs/tree/main/internal/evidence/w0/artifacts). The adapter verifies SHA-256 for each file and the extracted server against the pins in [adapter.py](adapter.py). It makes no downloads or system changes. Keep binaries, weights and reports outside the checkout or under ignored `.local`.

| Artifact | Source in W0 |
| --- | --- |
| `Qwen3-Embedding-0.6B-Q8_0.gguf` | `model-artifacts.json`, revision `370f27d7550e0def9b39c1f16d3fbaa13aa67728` |
| `llama-b11669-bin-ubuntu-x64.tar.gz` | `inference-binaries.json` and `llama-cpp.runtime-inspection.json`, build 11669 |
| `libgomp.so.1` | `llama-cpp-local-dependency.json`, app-local Ubuntu library |

Set `artifacts` to that directory. Use a fresh output directory for every attempt.

```bash
umask 077
python3 -B ai-retrieval/embedding/smoke.py \
  --model "$artifacts/Qwen3-Embedding-0.6B-Q8_0.gguf" \
  --archive "$artifacts/llama-b11669-bin-ubuntu-x64.tar.gz" \
  --libgomp "$artifacts/libgomp.so.1" \
  --output "$HOME/.local/share/embedding/attempt-01"
```

The runner starts one offline CPU server on a random IPv4 loopback port using a disposable key. The web UI is disabled and RPC components are excluded from extraction. The client uses plain loopback HTTP with no proxy or redirects. Use only on a trusted local machine. The context manager stops the child and removes the temporary runtime and key on exit.

Expect exit zero and `report.json` with `status=passed`, artifact and prefix hashes, four token counts and three boundary results. The smoke checks English and Thai document and question pairs, exact tokenizer round trips, distinct finite vectors, and L2 normalization. It embeds one 256-token document and rejects a 257-token document and a question exceeding the limit after prefixing. Raw text, keys and vectors stay out of the report.

## Adapter contract

Import `local_server` from `adapter.py` with this directory on the Python import path. Pass an existing private scratch directory as `work`.

```python
from adapter import local_server

with local_server(model, archive, libgomp, work) as client:
    tokens = client.tokenize(document)
    restored = client.detokenize(tokens)
    document_vector = client.embed_document(chunk)
    query_vector = client.embed_query(question)
```

Tokenization uses the loaded GGUF with both `add_special` and `parse_special` disabled. It accepts nonblank input up to 16,384 UTF-8 bytes so a caller can tokenize a longer source document before chunking. Check round trips at chunk boundaries, especially for multibyte text. Chunking and overlap belong to the corpus generator.

Documents have no prefix. Queries use the exact UTF-8 template below with a single LF between lines.

```text
Instruct: Given a question, retrieve relevant tenant policy passages.
Query: {question}
```

Both embedding methods enforce a 256-token limit on the complete rendered input. The adapter sends the checked token IDs with `truncate: false` and verifies the returned prompt count independently. It rejects explicit truncation, missing counts, invalid dimensions, nonfinite values and zero norms. Last-token pooling and L2 normalization produce 1,024 values for cosine comparison. A successful smoke cannot establish whether the server honors the truncation flag on its own.
