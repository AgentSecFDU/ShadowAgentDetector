# Third-party material

The product identity catalog in `src/shadow_agent_detector/fingerprints.json`
contains adapted entries from Uber ADR, copyright its contributors, licensed
under Apache License 2.0. Original catalog:

https://github.com/uber/ADR/blob/6b33dffecd719708c435f772c9e93f1210944e31/Discovery/adr_discovery/catalog/catalog.json

Adaptations: preserve existing product IDs, combine Copilot CLI/plugin product
identity, select CLI/app/VS Code extension targets, omit generic IDE hosts and
model runtimes, and add local platform aliases. Each adapted entry records its
upstream commit. No upstream runtime or benchmark package is imported.

The collector architecture follows ADR Discovery's separation of collection,
identity, policy, and coverage. The implementation in this project is independent.

The full upstream Apache-2.0 license is in `licenses/ADR-Apache-2.0.txt`.

## Arthur AI ai-detection-spec

ai-detection-spec
Copyright 2026 Arthur AI, Inc.

The catalog contains adapted identities and rule semantics from
https://github.com/arthur-ai/ai-detection-spec/tree/da41b1ee645a018120478ee50dba82f43fc1e1b1
under Apache-2.0. Its required notice is retained verbatim in
`licenses/Arthur-NOTICE.txt`, and its full license in `licenses/Arthur-Apache-2.0.txt`.

Adaptations: map existing product IDs (Codex/Copilot/Grok and Kilo CLI), split
collection channels into native Python installation collectors, retain upstream
platform/lifecycle/proof records, and use state directories only for review.
Current imported routes and unsupported route counts are recorded in
`src/shadow_agent_detector/catalog_sources.json`. The importer accepts the upstream
strict JSON export; neither osquery nor the upstream matcher/telemetry is bundled
or executed on endpoints. This is an adapted inventory, not a claim of complete
ai-detection-spec conformance. Upstream CI observations are provenance for the
identifiers, not real-install validation of our collectors.
