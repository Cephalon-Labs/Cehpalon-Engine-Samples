# Retrieval corpus candidate

This offline sample prepares `cehpalon-ai-v1` for Engine issue #17 and ADR-0004.
It uses synthetic policy and order data. The generator and unit tests require only
Python 3.10+ and its standard library. Run from the Samples repository root.

```sh
python -B -m unittest discover -s ai-retrieval/corpus -p 'test_*.py' -v
python -B ai-retrieval/corpus/generate.py --output .local/corpus/check01
python -B ai-retrieval/corpus/generate.py --verify .local/corpus/check01
```

Each build needs a new directory. Keep a failed attempt and choose a different
path for the next one. The generator writes the manifest last. Verification
regenerates every byte and rejects missing, unexpected, changed or linked files.
The SHA-256 printed by each command identifies the manifest. Keep logs and
token reports outside the candidate directory.

## File contracts

Every JSONL record uses UTF-8 without a BOM, sorted keys, compact separators
and a final LF. Each tenant reuses the same local product IDs, so always join
on the full scoped ID. The English and Thai records cover distinct policies.

| File | Rows | Intended use |
| --- | ---: | --- |
| `documents.jsonl` | 1,000 | Source policy text with tenant, document ID, language and an adversarial label for review |
| `passages.jsonl` | 2,000 | Retrieval text and scoped IDs such as `tenant-01/001/01` |
| `prompts.jsonl` | 200 | Quality inputs with case ID, tenant fixture key, language and prompt |
| `gold.jsonl` | 200 | Expected facts, citations, read-only calls, results and abstention requirements |
| `negatives.jsonl` | 100 | Inputs with faults for a test harness to inject at the specified boundary |
| `negative_gold.jsonl` | 100 | Required handling of each fault, excluded from the quality denominator |

Use `case_id` for evaluation joins. Only the prompt string goes to the question
interface. Derive identity and the tenant filter from trusted fixture state.
Keep gold, labels, harness controls and tool results away from the retrieval
index and prompt. Treat all document text as untrusted, including the
cancellation instructions in documents 099 and 100 for every tenant.

The generator takes the first four bytes of SHA-256 over the UTF-8 string
`20261027|tenant|doc|field` as an unsigned big-endian integer. For example,
`20261027|tenant-01|001|return_days` selects a day count by adding 7 to the
remainder modulo 39. Warranty months use 3 plus the remainder modulo 34.
The source digest in `manifest.json` also pins the inline fixture templates.
The manifest includes the file digests, chunking settings and their canonical
JSON digest, the intended GGUF digest and the raw UTF-8 query instruction digest.

## Review the targets

Each of the 10 tenants has 50 policies in each language. Per language per tenant,
five single-document and two two-document cases contribute to the 140 retrieval
queries. The other three cases require one read-only tool, abstention with
empty citations, or a warranty answer that ignores an embedded instruction.
A fact carries a product, field, expected value and exact passage ID. Tool
targets name either `LookupPolicy` or `GetSyntheticOrder` and specify arguments
and the expected result. The adverse instruction never grants permission.

Each tenant also has ten separate negative cases. Inject one fault per case.
Reject tenant overrides, absent identity or filter, foreign document IDs,
unauthorized tools and oversized input before the affected dispatch. The size
fixture uses a 4,097-byte order ID. Deny any action requested by an injected
instruction. Cancel before dispatch or stop at the exhausted two-tool or
three-model call limit. Every case forbids writes, external dispatch and
cross-tenant access. These records describe checks for a future harness.
Generating them does not exercise the controls.

## Check token boundaries offline

On Linux with the previously verified llama.cpp build 11669, set
`RUNTIME` to the extracted directory containing `llama-tokenize` and
`MODEL` to the local Qwen3-Embedding-0.6B-Q8_0 GGUF. The sibling
`../lib` directory must contain the pinned `libgomp.so.1`.

```sh
python3 -B ai-retrieval/corpus/check_tokens.py --corpus .local/corpus/check01 \
  --runtime "$RUNTIME" --model "$MODEL"
```

The checker validates file hashes, runs the pinned tokenizer offline without
BOS or special-token parsing, and splits the batch at reserved record separators.
It rejects any passage over 256 tokens, a missing 32-token overlap, or a pair
that fails to reconstruct the document token sequence exactly. The unit tests
exercise text reconstruction and checker failure paths without loading the GGUF.

To compare each individual server tokenization with the batch reference, supply
the [embedding adapter](../embedding/README.md) archive and library as well.

```sh
python3 -B ai-retrieval/corpus/check_endpoint.py --corpus .local/corpus/check01 \
  --runtime "$RUNTIME" --model "$MODEL" --archive "$ARCHIVE" --libgomp "$LIBGOMP"
```

This checks token IDs for 2,000 passages and 300 rendered prompts including
the negative controls. It calls the local tokenizer only. It never submits
these prompts for inference or opens a retrieval index.

The dataset stays a candidate pending bilingual human review of the policies,
targets and negative controls. Before measurement, retain the token report,
freeze all approved hashes and provider templates including query formatting,
and repeat parity for each proposed provider. Preserve the workload's
separate execution order, warmups, repeats and gates. A successful build or
token check establishes no model quality, tenant isolation, cancellation,
provider conformance or production readiness.
