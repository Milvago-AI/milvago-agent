# Unsigned code-verifier manufacturing phase

The build and independent transport-verification workers accept the closed role
`code-verifier` in addition to their historical default `agent`. The verifier
always builds `milvago-code-verifier` from the edition's endpoint manifest, with
source-owned features. Its metadata, sandbox-only entitlements, paths and phase
markers are distinct from the Agent. They share the complete frozen release,
resource set and reservation inputs; none is obtained from the resulting binary.

Use `--role code-verifier` on both workers. The build candidate has three files:

- `Helpers/code-verifier/<target>/milvago-code-verifier`
- `Signing/code-verifier.entitlements`
- `UNSIGNED_CODE_VERIFIER_PHASE.json`

The two bounded transport leaves retain their historical names `agent.bin` and
`resources.json`; these names confer no role. The carrier must instead have the
exact marker `unsigned-code-verifier-resource-carrier`, exact helper file set,
source-bound metadata and recomputed phase receipt. A carrier from another role,
a changed capture or extra permission is rejected independently in the second
sandbox. No carrier is interpreted on the host.

Before manufacturing a real release, the coordinator must check global version
availability, reserve a unique version and freeze the Agent, extension, helper
sources and identities together. Tests using empty-main version 9.99.1 are format
fixtures and do not satisfy that release gate. Returned JSON is not source or
signer attestation. This phase neither signs nor installs; true signing, independent
post-sign capture, native signature inspection, bundle assembly and qualification
are subsequent required steps. Review, network-provider and containing-app phases
remain separate work.
