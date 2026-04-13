# Sigstore Signing Tooling for Claude Code

This project provides Claude Code extensibility components for signing, verifying, and attesting container images using Sigstore/Trusted Artifact Signer (TAS) on OpenShift.

## Components

| Component | Location | Purpose |
|-----------|----------|---------|
| MCP Server | `mcp-server/` | 7 tools for cosign operations and GitLab CI generation |
| Skill | `.claude/skills/sigstore-sign/` | `/sigstore-sign` command for guided signing workflows |
| Agent | `.claude/agents/sigstore-advisor.md` | Analyzes pipelines and advises on signing integration |
| MCP Config | `.mcp.json` | Wires the MCP server into Claude Code |

## Setup

1. **Prerequisites**: `oc` CLI (logged into OpenShift), `cosign` CLI, `uv` (Python package manager)
2. The MCP server starts automatically via `uv` when Claude Code launches (configured in `.mcp.json`)
3. Verify with `/mcp` in Claude Code -- `sigstore-tas` should appear

## Usage

- `/sigstore-sign config` -- Fetch TAS service URLs from the cluster
- `/sigstore-sign sign <image@sha256:...>` -- Sign a container image
- `/sigstore-sign verify <image> --identity <email>` -- Verify a signed image
- `/sigstore-sign attest <image@sha256:...> --predicate <file> --type <uri>` -- Attest an image
- `/sigstore-sign pipeline` -- Generate a GitLab CI signing job

## Key Rules

- Always use image digests (`@sha256:`), never tags
- Run `cosign initialize` before any signing operation
- In GitLab CI, OIDC tokens come from `id_tokens.SIGSTORE_ID_TOKEN`, not browser auth
- The TAS OIDC client ID is `trusted-artifact-signer`
