# RuleGen OSS Audit Benchmarks (5 Real High-Star AI Repositories)

End-to-end `rulegen scan` + independent `rulegen verify` Lean 4 kernel audits executed on **5 real open-source AI repositories** (**606,396** combined live GitHub stars verified via GitHub API on `2026-12-09`) using cartridge `ai-cloud-arteries@1.0.0` (45 official-doc `.morph` rules) and compiled Lean 4 `RuleGen` kernel.

## 1. Executive Evidence Table

| Repository | Live Stars | Commit SHA | Raw Findings | Top Verified 5-Step Chain | Monthly Cost (`growth` preset) | Savings | Lean 4 Kernel Audit (`#print axioms`) |
|---|---:|---|---:|---|---:|---:|---|
| [`langgenius/dify`](https://github.com/langgenius/dify/tree/47cdb3b70b84dea7bdc1ba224e537d1eedd0e71e) | 162,673 | `47cdb3b70b` | 164 | AWS × GCP × Anthropic (5-Step Cross-Artery Chain) | $9,125.00 -> $220.80 | -97.58% ($8,904.20/mo) | PASS (40/40 decls, 0 `sorryAx`, `Quot.sound, propext`, `89b0bc5a27eb`) |
| [`open-webui/open-webui`](https://github.com/open-webui/open-webui/tree/f8e9e6cef585b4bb83029d717ac4bef47ddb2a28) | 160,558 | `f8e9e6cef5` | 27 | AWS × Azure × OpenAI (5-Step Cross-Artery Chain) | $7,625.00 -> $515.45 | -93.24% ($7,109.55/mo) | PASS (40/40 decls, 0 `sorryAx`, `Quot.sound, propext`, `f286dc541c07`) |
| [`BerriAI/litellm`](https://github.com/BerriAI/litellm/tree/a894a45733569ab016db0ee12591558048cd7b41) | 64,766 | `a894a45733` | 1,448 | AWS × GCP × Anthropic (5-Step Cross-Artery Chain) | $9,125.00 -> $220.80 | -97.58% ($8,904.20/mo) | PASS (40/40 decls, 0 `sorryAx`, `Quot.sound, propext`, `c08b98b5556c`) |
| [`infiniflow/ragflow`](https://github.com/infiniflow/ragflow/tree/e978d9a75751564a3cf1b88d28413ad94cd5cd72) | 95,327 | `e978d9a757` | 76 | AWS × Azure × Anthropic (5-Step Cross-Artery Chain) | $7,625.00 -> $220.80 | -97.10% ($7,404.20/mo) | PASS (40/40 decls, 0 `sorryAx`, `Quot.sound, propext`, `090e2af816eb`) |
| [`browser-use/browser-use`](https://github.com/browser-use/browser-use/tree/6cc0b70b6d20d43d41d20fd9c30e4e4888c78feb) | 123,072 | `6cc0b70b6d` | 13 | AWS × Anthropic (5-Step Cross-Artery Chain) | $7,625.00 -> $220.80 | -97.10% ($7,404.20/mo) | PASS (40/40 decls, 0 `sorryAx`, `Quot.sound, propext`, `ec3edb0d8130`) |

**Totals:** 5/5 real repositories audited | **1,728** total static findings | **5/5** Lean 4 certificates independently verified (`exit 0`, **0 `sorryAx`**, **0 `sorry`**, **0 disallowed axioms**).

## 2. Methodology & Anti-Saccharine Caveats

1. **Cost model (`--workload-preset growth`)**: Open-source repositories do not publish private AWS/GCP/Azure/LLM billing CSVs. Dollar figures above evaluate each repository's statically detected cloud + LLM arteries against RuleGen's deterministic `growth` workload profile (`50,000 GB/mo` object egress, `25,000 GB/mo` NAT processing, `40,000 GB/mo` cross-AZ traffic, `800M` input tokens/mo, `160M` output tokens/mo, `85%` cacheable prefix ratio, `60%` batch-eligible ratio, `residency=US`). Supplying `--billing-csv <export.csv>` replaces the preset with exact billed volumes.
2. **Static regex precision**: Every finding count in the table above is the unmodified output of `rulegen scan`. Static regexes intentionally surface candidate lines for human/CI review and include false positives—most notably `long_context_200k_cliff_risk` matching non-token numeric literals like `1_000_000` (microseconds/retries) alongside real model context windows (`"context_length": 1000000`, `"context_window": 500000`). Per-repo notes below call out scanner noise explicitly.
3. **What the Lean 4 certificate actually proves**: Each `certificate.lean` formally proves, inside the Lean 4 kernel (`#print axioms` restricted to `propext`, `Quot.sound`, `Classical.choice`; zero `sorryAx`), that the composed 5-step morphism chain preserves data residency (`US`), satisfies `tosCompliant = true` on every rule, is monotone and cost-nonincreasing (`optimizedUnitMicroUsd <= baselineUnitMicroUsd`), and binds every rule to its official-doc SHA-256 snapshot digest. It does **not** prove runtime traffic volumes.

## 3. Per-Repository Verified `file:line` Findings

### `langgenius/dify` (`162,673` stars | commit `47cdb3b70b84dea7bdc1ba224e537d1eedd0e71e`)

- **Scan summary:** `164` raw findings | Top chain: `AWS × GCP × Anthropic (5-Step Cross-Artery Chain)` | Alper gap detected: `True`
- **Monthly projection (`growth`):** `$9,125.00` -> `$220.80` (saves `$8,904.20/mo`, `-97.58%`)
- **Chain morphs:** `aws_nat_to_dynamodb_gateway_endpoint -> gcp_gcs_egress_to_private_google_access_vertex -> gcp_inter_zone_to_same_zone -> anthropic_haiku55_long_context_100k_to_standard -> anthropic_sonnet_cache_plus_batch_stacked`
- **Lean 4 certificate:** [`dify/certificate.lean`](dify/certificate.lean) (SHA-256 `89b0bc5a27eb6c025116eae5f43d401bca83eec4c1efbb5e50ae164f8f29dc48`, `40` declarations, verified in `22.096s`, axioms `['Quot.sound', 'propext']`, **0 `sorryAx`**)
- **Artifacts:** [`scan_report.json`](dify/scan_report.json) | [`verify_receipt.json`](dify/verify_receipt.json)
- **Signal vs. noise note:** 147 of 164 raw static hits are numeric `long_context_200k_cliff_risk` regex matches (including nanosecond/timestamp constants alongside `context_tokens` bounds); 17 hits are direct cloud-storage/Bedrock/prompt-config matches.

| Verified `file:line` | Pattern(s) | Exact Source Excerpt (Verified at Commit SHA) |
|---|---|---|
| [`api/configs/middleware/storage/amazon_s3_storage_config.py:13`](https://github.com/langgenius/dify/blob/47cdb3b70b84dea7bdc1ba224e537d1eedd0e71e/api/configs/middleware/storage/amazon_s3_storage_config.py#L13) | `aws_missing_s3_vpc_gateway_endpoint`, `aws_s3_internet_egress` | `description="URL of the S3-compatible storage endpoint (e.g., 'https://s3.amazonaws.com')",` |
| [`api/extensions/storage/azure_blob_storage.py:7`](https://github.com/langgenius/dify/blob/47cdb3b70b84dea7bdc1ba224e537d1eedd0e71e/api/extensions/storage/azure_blob_storage.py#L7) | `azure_blob_egress` | `from azure.storage.blob import AccountSasPermissions, BlobServiceClient, ResourceTypes, generate_account_sas` |
| [`api/configs/middleware/storage/azure_blob_storage_config.py:26`](https://github.com/langgenius/dify/blob/47cdb3b70b84dea7bdc1ba224e537d1eedd0e71e/api/configs/middleware/storage/azure_blob_storage_config.py#L26) | `azure_blob_egress` | `description="URL of the Azure Blob storage endpoint (e.g., 'https://mystorageaccount.blob.core.windows.net')",` |
| [`api/.env.example:237`](https://github.com/langgenius/dify/blob/47cdb3b70b84dea7bdc1ba224e537d1eedd0e71e/api/.env.example#L237) | `azure_blob_egress` | `AZURE_BLOB_ACCOUNT_URL=https://<your_account_name>.blob.core.windows.net` |
| [`api/core/tools/builtin_tool/tool.py:44`](https://github.com/langgenius/dify/blob/47cdb3b70b84dea7bdc1ba224e537d1eedd0e71e/api/core/tools/builtin_tool/tool.py#L44) | `aws_bedrock_uncached_inference` | `def invoke_model(self, user_id: str, prompt_messages: list[PromptMessage], stop: list[str]) -> LLMResult:` |
| [`api/core/plugin/entities/request.py:258`](https://github.com/langgenius/dify/blob/47cdb3b70b84dea7bdc1ba224e537d1eedd0e71e/api/core/plugin/entities/request.py#L258) | `long_context_200k_cliff_risk` | `context_tokens: int \| None = Field(default=None, gt=0, le=1_000_000_000)` |
| [`api/tests/unit_tests/extensions/storage/test_cloud_storage_delete.py:8`](https://github.com/langgenius/dify/blob/47cdb3b70b84dea7bdc1ba224e537d1eedd0e71e/api/tests/unit_tests/extensions/storage/test_cloud_storage_delete.py#L8) | `gcp_gcs_egress` | `from google.cloud.storage import Client` |
| [`api/tests/unit_tests/services/retention/workflow_run/test_bundle_archive_maintenance.py:988`](https://github.com/langgenius/dify/blob/47cdb3b70b84dea7bdc1ba224e537d1eedd0e71e/api/tests/unit_tests/services/retention/workflow_run/test_bundle_archive_maintenance.py#L988) | `aws_s3_internet_egress` | `client = boto3.client("s3", aws_access_key_id="test-access", aws_secret_access_key="test-secret")` |

### `open-webui/open-webui` (`160,558` stars | commit `f8e9e6cef585b4bb83029d717ac4bef47ddb2a28`)

- **Scan summary:** `27` raw findings | Top chain: `AWS × Azure × OpenAI (5-Step Cross-Artery Chain)` | Alper gap detected: `True`
- **Monthly projection (`growth`):** `$7,625.00` -> `$515.45` (saves `$7,109.55/mo`, `-93.24%`)
- **Chain morphs:** `aws_nat_to_s3_gateway_endpoint -> azure_blob_egress_to_private_endpoint -> aws_cross_az_to_same_az -> openai_gpt41_uncached_to_prompt_cache -> openai_o3_sync_to_flex_processing`
- **Lean 4 certificate:** [`open-webui/certificate.lean`](open-webui/certificate.lean) (SHA-256 `f286dc541c0778cd3282f35ad95451ca4a6865761a2710933e880663709ed08c`, `40` declarations, verified in `23.656s`, axioms `['Quot.sound', 'propext']`, **0 `sorryAx`**)
- **Artifacts:** [`scan_report.json`](open-webui/scan_report.json) | [`verify_receipt.json`](open-webui/verify_receipt.json)
- **Signal vs. noise note:** 23 of 27 raw hits match `long_context_200k_cliff_risk` (including numeric constants alongside `TOKEN_RANGES` up to `1000000`); `utils/anthropic.py:433` matches a comment line mentioning OpenAI conversion, while `storage/provider.py:38`, `utils/aws.py:14`, and `models/prompts.py:633` are live backend code.

| Verified `file:line` | Pattern(s) | Exact Source Excerpt (Verified at Commit SHA) |
|---|---|---|
| [`backend/open_webui/storage/provider.py:38`](https://github.com/open-webui/open-webui/blob/f8e9e6cef585b4bb83029d717ac4bef47ddb2a28/backend/open_webui/storage/provider.py#L38) | `azure_blob_egress` | `from azure.storage.blob import BlobServiceClient` |
| [`backend/open_webui/utils/aws.py:14`](https://github.com/open-webui/open-webui/blob/f8e9e6cef585b4bb83029d717ac4bef47ddb2a28/backend/open_webui/utils/aws.py#L14) | `aws_bedrock_uncached_inference` | `r'(?:^\|\.)(bedrock-runtime\|bedrock-mantle)(?:-fips)?\.([a-z0-9-]+)\.'` |
| [`backend/open_webui/models/prompts.py:633`](https://github.com/open-webui/open-webui/blob/f8e9e6cef585b4bb83029d717ac4bef47ddb2a28/backend/open_webui/models/prompts.py#L633) | `cache_busting_volatile_system_prompt` | `prompt.updated_at = int(time.time())` |
| [`backend/open_webui/utils/anthropic.py:433`](https://github.com/open-webui/open-webui/blob/f8e9e6cef585b4bb83029d717ac4bef47ddb2a28/backend/open_webui/utils/anthropic.py#L433) | `openai_uncached_sync_inference` | `# Tools conversion: Anthropic → OpenAI (backends reject an empty tools array)` |
| [`backend/open_webui/models/analytics_sessions.py:176`](https://github.com/open-webui/open-webui/blob/f8e9e6cef585b4bb83029d717ac4bef47ddb2a28/backend/open_webui/models/analytics_sessions.py#L176) | `long_context_200k_cliff_risk` | `TOKEN_RANGES = [(0, 1), (1, 1000), (1000, 10000), (10000, 100000), (100000, 1000000), (1000000, None)]` |

### `BerriAI/litellm` (`64,766` stars | commit `a894a45733569ab016db0ee12591558048cd7b41`)

- **Scan summary:** `1448` raw findings | Top chain: `AWS × GCP × Anthropic (5-Step Cross-Artery Chain)` | Alper gap detected: `True`
- **Monthly projection (`growth`):** `$9,125.00` -> `$220.80` (saves `$8,904.20/mo`, `-97.58%`)
- **Chain morphs:** `aws_nat_to_dynamodb_gateway_endpoint -> gcp_gcs_egress_to_private_google_access_vertex -> gcp_inter_zone_to_same_zone -> anthropic_haiku55_long_context_100k_to_standard -> anthropic_sonnet_cache_plus_batch_stacked`
- **Lean 4 certificate:** [`litellm/certificate.lean`](litellm/certificate.lean) (SHA-256 `c08b98b5556c8000594504af8b8e8d05a7e63d67e53ed61506ec2f5356dcaa1c`, `40` declarations, verified in `6.994s`, axioms `['Quot.sound', 'propext']`, **0 `sorryAx`**)
- **Artifacts:** [`scan_report.json`](litellm/scan_report.json) | [`verify_receipt.json`](litellm/verify_receipt.json)
- **Signal vs. noise note:** Highest-density target (1,448 raw findings across 11 patterns), combining real Terraform AWS NAT/S3/GCP GCS IaC, production S3/GCS/Azure caching & FinOps exports, OpenAI/Anthropic/Gemini/Bedrock SDK paths, and 500K-1M model context windows.

| Verified `file:line` | Pattern(s) | Exact Source Excerpt (Verified at Commit SHA) |
|---|---|---|
| [`litellm/deploy/terraform/litellm/aws/network.tf:60`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/deploy/terraform/litellm/aws/network.tf#L60) | `aws_nat_gateway_egress` | `resource "aws_nat_gateway" "this" {` |
| [`litellm/deploy/terraform/litellm/aws/ecs.tf:196`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/deploy/terraform/litellm/aws/ecs.tf#L196) | `aws_missing_s3_vpc_gateway_endpoint`, `aws_s3_internet_egress` | `proxy_config_fetch_cmd = "python -c \"import os, boto3; boto3.client('s3', region_name=os.environ['AWS_REGI...` |
| [`litellm/deploy/terraform/litellm/gcp/gcs.tf:9`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/deploy/terraform/litellm/gcp/gcs.tf#L9) | `gcp_gcs_egress` | `resource "google_storage_bucket" "this" {` |
| [`litellm/caching/gcs_cache.py:53`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/caching/gcs_cache.py#L53) | `gcp_gcs_egress` | `url = f"https://storage.googleapis.com/upload/storage/v1/b/{bucket_name}/o?uploadType=media&name={quote(obj...` |
| [`litellm/caching/azure_blob_cache.py:34`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/caching/azure_blob_cache.py#L34) | `azure_blob_egress` | `from azure.storage.blob import BlobServiceClient` |
| [`litellm/integrations/focus/destinations/s3_destination.py:79`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/integrations/focus/destinations/s3_destination.py#L79) | `aws_s3_internet_egress` | `s3_client: Final = boto3.client("s3", **self._client_kwargs())` |
| [`litellm/integrations/SlackAlerting/slack_alerting.py:1151`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/integrations/SlackAlerting/slack_alerting.py#L1151) | `openai_uncached_sync_inference` | `client = openai.OpenAI(` |
| [`litellm/llms/azure/common_utils.py:924`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/llms/azure/common_utils.py#L924) | `openai_uncached_sync_inference` | `openai_client = AsyncOpenAI(**v1_params)` |
| [`litellm/llms/openai/workload_identity.py:187`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/llms/openai/workload_identity.py#L187) | `openai_uncached_sync_inference` | `return OpenAI(` |
| [`litellm/llms/bedrock/base_aws_llm.py:1556`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/llms/bedrock/base_aws_llm.py#L1556) | `aws_bedrock_uncached_inference` | `Default endpoint url is https://bedrock-runtime.{aws_region_name}.{partition dns suffix}` |
| [`litellm/proxy/common_utils/codex_bedrock_runtime_models_0.166.0.json:345`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/proxy/common_utils/codex_bedrock_runtime_models_0.166.0.json#L345) | `long_context_200k_cliff_risk` | `"context_window": 500000,` |
| [`litellm/llms/typesafe/decisions/transformation.py:23`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/llms/typesafe/decisions/transformation.py#L23) | `long_context_200k_cliff_risk` | `_LONG_CONTEXT_HEADER: Final = f"{TYPESAFE_DANGER_ZONE_HEADER_PREFIX}long-context"` |
| [`litellm/caching/valkey_semantic_cache.py:201`](https://github.com/BerriAI/litellm/blob/a894a45733569ab016db0ee12591558048cd7b41/litellm/caching/valkey_semantic_cache.py#L201) | `cache_busting_volatile_system_prompt` | `return f"{self.key_prefix}{self._scope_tag(key)}:{uuid.uuid4()}"` |

### `infiniflow/ragflow` (`95,327` stars | commit `e978d9a75751564a3cf1b88d28413ad94cd5cd72`)

- **Scan summary:** `76` raw findings | Top chain: `AWS × Azure × Anthropic (5-Step Cross-Artery Chain)` | Alper gap detected: `True`
- **Monthly projection (`growth`):** `$7,625.00` -> `$220.80` (saves `$7,404.20/mo`, `-97.10%`)
- **Chain morphs:** `aws_nat_to_dynamodb_gateway_endpoint -> azure_blob_egress_to_private_endpoint -> aws_s3_cross_region_to_same_region_bedrock -> anthropic_haiku55_long_context_100k_to_standard -> anthropic_sonnet_cache_plus_batch_stacked`
- **Lean 4 certificate:** [`ragflow/certificate.lean`](ragflow/certificate.lean) (SHA-256 `090e2af816eb21aaf0a6f2856d2b8a63ee528b754b21691e9d87767a62dda91f`, `40` declarations, verified in `9.252s`, axioms `['Quot.sound', 'propext']`, **0 `sorryAx`**)
- **Artifacts:** [`scan_report.json`](ragflow/scan_report.json) | [`verify_receipt.json`](ragflow/verify_receipt.json)
- **Signal vs. noise note:** 45 of 62 `long_context_200k_cliff_risk` hits are real model catalog `context_length` / `max_tokens` definitions (`200000`–`1000000`) in `conf/models/*.json`; the `cache_busting_volatile_system_prompt` hit is in vendored `web/public/pdfjs-dist/pdf.worker.min.js:22`.

| Verified `file:line` | Pattern(s) | Exact Source Excerpt (Verified at Commit SHA) |
|---|---|---|
| [`conf/models/anthropic.json:15`](https://github.com/infiniflow/ragflow/blob/e978d9a75751564a3cf1b88d28413ad94cd5cd72/conf/models/anthropic.json#L15) | `long_context_200k_cliff_risk` | `"context_length": 1000000,` |
| [`conf/models/bedrock.json:12`](https://github.com/infiniflow/ragflow/blob/e978d9a75751564a3cf1b88d28413ad94cd5cd72/conf/models/bedrock.json#L12) | `long_context_200k_cliff_risk` | `"context_length": 200000,` |
| [`conf/all_models.json:66`](https://github.com/infiniflow/ragflow/blob/e978d9a75751564a3cf1b88d28413ad94cd5cd72/conf/all_models.json#L66) | `long_context_200k_cliff_risk` | `"max_completion_tokens": 200000,` |
| [`conf/llm_factories.json:28`](https://github.com/infiniflow/ragflow/blob/e978d9a75751564a3cf1b88d28413ad94cd5cd72/conf/llm_factories.json#L28) | `long_context_200k_cliff_risk` | `"max_tokens": 1000000,` |
| [`deps/download_deps.py:88`](https://github.com/infiniflow/ragflow/blob/e978d9a75751564a3cf1b88d28413ad94cd5cd72/deps/download_deps.py#L88) | `azure_blob_egress` | `return "https://openaipublic.blob.core.windows.net/encodings/cl100k_base.tiktoken"` |
| [`web/src/pages/user-setting/data-source/constant/index.tsx:842`](https://github.com/infiniflow/ragflow/blob/e978d9a75751564a3cf1b88d28413ad94cd5cd72/web/src/pages/user-setting/data-source/constant/index.tsx#L842) | `azure_blob_egress` | `placeholder: 'https://account.blob.core.windows.net/container',` |

### `browser-use/browser-use` (`123,072` stars | commit `6cc0b70b6d20d43d41d20fd9c30e4e4888c78feb`)

- **Scan summary:** `13` raw findings | Top chain: `AWS × Anthropic (5-Step Cross-Artery Chain)` | Alper gap detected: `True`
- **Monthly projection (`growth`):** `$7,625.00` -> `$220.80` (saves `$7,404.20/mo`, `-97.10%`)
- **Chain morphs:** `aws_nat_to_s3_gateway_endpoint -> aws_s3_egress_to_express_one_zone_same_az -> aws_s3_cross_region_to_same_region_bedrock -> anthropic_haiku55_long_context_100k_to_standard -> anthropic_sonnet_cache_plus_batch_stacked`
- **Lean 4 certificate:** [`browser-use/certificate.lean`](browser-use/certificate.lean) (SHA-256 `ec3edb0d81304cf1abfd88a90d1cc7697f7a5732fd96f0abb7bd7e4a0af55673`, `40` declarations, verified in `20.595s`, axioms `['Quot.sound', 'propext']`, **0 `sorryAx`**)
- **Artifacts:** [`scan_report.json`](browser-use/scan_report.json) | [`verify_receipt.json`](browser-use/verify_receipt.json)
- **Signal vs. noise note:** Production LLM client wrappers in `browser-use` already configure `cache_control` (suppressed by scanner); the 4 uncached SDK findings (`AsyncAnthropic`, `genai.Client`, `AsyncOpenAI`) and the 1M-window compaction fixture occur in `tests/ci/`, while 3 non-test numeric hits are `1_000_000` constants.

| Verified `file:line` | Pattern(s) | Exact Source Excerpt (Verified at Commit SHA) |
|---|---|---|
| [`tests/ci/test_browser.py:287`](https://github.com/browser-use/browser-use/blob/6cc0b70b6d20d43d41d20fd9c30e4e4888c78feb/tests/ci/test_browser.py#L287) | `anthropic_missing_prompt_cache` | `token = AnthropicModel('claude-haiku-4-5', provider=AnthropicProvider(anthropic_client=AsyncAnthropic(auth_...` |
| [`tests/ci/test_browser.py:284`](https://github.com/browser-use/browser-use/blob/6cc0b70b6d20d43d41d20fd9c30e4e4888c78feb/tests/ci/test_browser.py#L284) | `gemini_missing_context_cache` | `proxy = genai.Client(api_key='proxy-key', http_options=types.HttpOptions(base_url='https://llm-proxy.exampl...` |
| [`tests/ci/test_llm.py:1280`](https://github.com/browser-use/browser-use/blob/6cc0b70b6d20d43d41d20fd9c30e4e4888c78feb/tests/ci/test_llm.py#L1280) | `openai_uncached_sync_inference` | `'anthropic/claude-sonnet-4.6', provider=OpenRouterProvider(openai_client=AsyncOpenAI(base_url=url, api_key=...` |
| [`tests/ci/test_loop.py:377`](https://github.com/browser-use/browser-use/blob/6cc0b70b6d20d43d41d20fd9c30e4e4888c78feb/tests/ci/test_loop.py#L377) | `anthropic_missing_prompt_cache` | `anthropic = AsyncAnthropic(api_key='fake-test-key', http_client=client)` |
| [`tests/ci/test_compaction.py:112`](https://github.com/browser-use/browser-use/blob/6cc0b70b6d20d43d41d20fd9c30e4e4888c78feb/tests/ci/test_compaction.py#L112) | `long_context_200k_cliff_risk` | `@pytest.mark.parametrize('kw', [{'window': 1_000_000}, {'max_context_chars': 1_000_000}])` |

## 4. Official `.morph` Rules Invoked Across the 5 Certified Chains

| Morph ID | Vendor | Semantic Class | Pricing Transform | Official Source & Snapshot SHA-256 |
|---|---|---|---|---|
| `anthropic_haiku55_long_context_100k_to_standard` | Anthropic | `EQUIVALENT_CHUNKED_REDUCE` | Claude Haiku 5.5 >100K prompt tier ($0.50/1M input, $2.50/1M output) -> <=100K tier ($0.10/1M input, $0.50/1M output; eliminates 5x cliff!) | [https://platform.claude.com/docs/en/about-claude/pricing](https://platform.claude.com/docs/en/about-claude/pricing) (`58e9aca16b84`) |
| `anthropic_sonnet_cache_plus_batch_stacked` | Anthropic | `EQUIVALENT_CACHE_PREFIX` | Claude Sonnet 4.6 Batch uncached ($1.50/1M) -> Batch + 1h Prompt Cache stacked ($0.15/1M read = 0.5 x 0.1 x $3.00 = 95% off base!) | [https://platform.claude.com/docs/en/build-with-claude/batch-processing](https://platform.claude.com/docs/en/build-with-claude/batch-processing) (`77b404b7cf60`) |
| `aws_cross_az_to_same_az` | AWS | `EXACT_BITWISE` | AWS Cross-AZ regional data transfer ($0.01/GB out + $0.01/GB in = $0.02/GB) -> Same-AZ private IP co-location ($0.00/GB) | [https://aws.amazon.com/ec2/pricing/on-demand/](https://aws.amazon.com/ec2/pricing/on-demand/) (`cf2c52432116`) |
| `aws_nat_to_dynamodb_gateway_endpoint` | AWS | `EXACT_BITWISE` | AWS NAT Gateway data processing ($0.045/GB) -> DynamoDB Gateway VPC Endpoint ($0.00/GB) | [https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html) (`769f6da17e02`) |
| `aws_nat_to_s3_gateway_endpoint` | AWS | `EXACT_BITWISE` | AWS NAT Gateway data processing ($0.045/GB) -> S3 Gateway VPC Endpoint ($0.00/GB) | [https://aws.amazon.com/vpc/pricing/](https://aws.amazon.com/vpc/pricing/) (`3bd7cdbed3cb`) |
| `aws_s3_cross_region_to_same_region_bedrock` | AWS | `EXACT_BITWISE` | AWS S3 Inter-Region Data Transfer OUT ($0.02/GB US-West to US-East) -> Same-Region S3 to AWS service/Bedrock ($0.00/GB) | [https://aws.amazon.com/s3/pricing/](https://aws.amazon.com/s3/pricing/) (`486e9700c4e0`) |
| `aws_s3_egress_to_express_one_zone_same_az` | AWS | `EXACT_BITWISE` | AWS S3 Standard Internet Egress ($0.09/GB) -> S3 Express One Zone co-located Same-AZ compute ($0.00/GB egress) | [https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-one-zone.html](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-one-zone.html) (`d11fbfeca621`) |
| `azure_blob_egress_to_private_endpoint` | Azure | `EXACT_BITWISE` | Azure Zone 1 Internet Data Transfer Out ($0.087/GB) -> Same-Region Azure Private Endpoint / Compute ($0.00/GB) | [https://azure.microsoft.com/en-us/pricing/details/bandwidth/](https://azure.microsoft.com/en-us/pricing/details/bandwidth/) (`842f4125c718`) |
| `gcp_gcs_egress_to_private_google_access_vertex` | GCP | `EXACT_BITWISE` | GCP Cloud Storage General Network Usage NA/EU ($0.12/GiB) -> Same-Region Private Google Access / Vertex AI ($0.00/GiB) | [https://cloud.google.com/storage/pricing](https://cloud.google.com/storage/pricing) (`322c3051d5ed`) |
| `gcp_inter_zone_to_same_zone` | GCP | `EXACT_BITWISE` | GCP Inter-Zone VM-to-VM data transfer ($0.01/GiB) -> Same-Zone internal IP co-location ($0.00/GiB) | [https://cloud.google.com/vpc/network-pricing](https://cloud.google.com/vpc/network-pricing) (`c5577348a3ce`) |
| `openai_gpt41_uncached_to_prompt_cache` | OpenAI | `EQUIVALENT_CACHE_PREFIX` | OpenAI gpt-4.1 uncached input ($2.00/1M) -> cached input ($0.50/1M; 75% discount, zero write fee) | [https://developers.openai.com/api/docs/pricing](https://developers.openai.com/api/docs/pricing) (`6ec0fe334002`) |
| `openai_o3_sync_to_flex_processing` | OpenAI | `EQUIVALENT_ASYNC_BATCH` | OpenAI o3 Standard ($2.00 input / $0.50 cached / $8.00 output) -> Flex Processing ($1.00 input / $0.25 cached / $4.00 output; 50% off stacking with cache) | [https://developers.openai.com/api/docs/pricing](https://developers.openai.com/api/docs/pricing) (`b3c78b063915`) |

## 5. Independent Reproduction Commands

Re-verify all 5 committed Lean 4 certificates directly against the compiled `lean/` kernel (requires zero network access):

```bash
uv run rulegen verify benchmarks/oss-audits/dify/certificate.lean --lean-dir lean
uv run rulegen verify benchmarks/oss-audits/open-webui/certificate.lean --lean-dir lean
uv run rulegen verify benchmarks/oss-audits/litellm/certificate.lean --lean-dir lean
uv run rulegen verify benchmarks/oss-audits/ragflow/certificate.lean --lean-dir lean
uv run rulegen verify benchmarks/oss-audits/browser-use/certificate.lean --lean-dir lean
```

Re-run any full scan from scratch (optionally `git checkout <commit_sha>` on a full clone to pin the exact audited commit):

```bash
git clone --depth 1 https://github.com/langgenius/dify.git /tmp/rg_dify && uv run rulegen scan /tmp/rg_dify --cartridge cartridges/ai-cloud-arteries --lean-dir lean --workload-preset growth
git clone --depth 1 https://github.com/open-webui/open-webui.git /tmp/rg_open-webui && uv run rulegen scan /tmp/rg_open-webui --cartridge cartridges/ai-cloud-arteries --lean-dir lean --workload-preset growth
git clone --depth 1 https://github.com/BerriAI/litellm.git /tmp/rg_litellm && uv run rulegen scan /tmp/rg_litellm --cartridge cartridges/ai-cloud-arteries --lean-dir lean --workload-preset growth
git clone --depth 1 https://github.com/infiniflow/ragflow.git /tmp/rg_ragflow && uv run rulegen scan /tmp/rg_ragflow --cartridge cartridges/ai-cloud-arteries --lean-dir lean --workload-preset growth
git clone --depth 1 https://github.com/browser-use/browser-use.git /tmp/rg_browser-use && uv run rulegen scan /tmp/rg_browser-use --cartridge cartridges/ai-cloud-arteries --lean-dir lean --workload-preset growth
```
