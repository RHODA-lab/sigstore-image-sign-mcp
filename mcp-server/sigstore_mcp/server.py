"""Sigstore MCP Server - Tools for signing, verifying, and attesting container images."""

import os
import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sigstore-tas")


def _run_command(
    args: list[str],
    extra_env: dict[str, str] | None = None,
    timeout: int = 60,
) -> dict:
    """Run a shell command and return structured output."""
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        output = result.stdout.strip()
        if result.returncode != 0:
            error_msg = result.stderr.strip() or output
            return {"success": False, "error": error_msg}
        return {"success": True, "output": output}
    except FileNotFoundError:
        return {"success": False, "error": f"Command not found: {args[0]}. Ensure it is installed and on PATH."}
    except subprocess.TimeoutExpired:
        return {"success": False, "error": f"Command timed out after {timeout}s"}


def _build_sigstore_env(
    tuf_url: str | None = None,
    fulcio_url: str | None = None,
    rekor_url: str | None = None,
    oidc_issuer: str | None = None,
) -> dict[str, str]:
    """Build environment variables dict for Sigstore/cosign commands."""
    env = {"COSIGN_YES": "true"}
    if tuf_url:
        env["COSIGN_MIRROR"] = tuf_url
        env["COSIGN_ROOT"] = f"{tuf_url}/root.json"
    if fulcio_url:
        env["COSIGN_FULCIO_URL"] = fulcio_url
        env["SIGSTORE_FULCIO_URL"] = fulcio_url
    if rekor_url:
        env["COSIGN_REKOR_URL"] = rekor_url
        env["SIGSTORE_REKOR_URL"] = rekor_url
        env["REKOR_REKOR_SERVER"] = rekor_url
    if oidc_issuer:
        env["COSIGN_OIDC_ISSUER"] = oidc_issuer
        env["COSIGN_CERTIFICATE_OIDC_ISSUER"] = oidc_issuer
        env["SIGSTORE_OIDC_ISSUER"] = oidc_issuer
    return env


# ---------------------------------------------------------------------------
# Tool: get_sigstore_config
# ---------------------------------------------------------------------------
@mcp.tool()
def get_sigstore_config(namespace: str = "trusted-artifact-signer") -> dict:
    """Fetch Sigstore service URLs (TUF, Fulcio, Rekor, OIDC) from an OpenShift cluster.

    Requires: `oc` CLI logged into the cluster.

    Args:
        namespace: OpenShift namespace where TAS is deployed (default: trusted-artifact-signer)
    """
    config = {}

    # TUF URL
    res = _run_command([
        "oc", "get", "tuf",
        "-o", "jsonpath={.items[0].status.url}",
        "-n", namespace,
    ])
    if not res["success"]:
        return {"success": False, "error": f"Failed to get TUF URL: {res['error']}. Are you logged into the cluster? Run: oc login"}
    config["TUF_URL"] = res["output"]

    # Fulcio URL
    res = _run_command([
        "oc", "get", "fulcio",
        "-o", "jsonpath={.items[0].status.url}",
        "-n", namespace,
    ])
    if not res["success"]:
        return {"success": False, "error": f"Failed to get Fulcio URL: {res['error']}"}
    config["COSIGN_FULCIO_URL"] = res["output"]

    # Rekor URL
    res = _run_command([
        "oc", "get", "rekor",
        "-o", "jsonpath={.items[0].status.url}",
        "-n", namespace,
    ])
    if not res["success"]:
        return {"success": False, "error": f"Failed to get Rekor URL: {res['error']}"}
    config["COSIGN_REKOR_URL"] = res["output"]

    # OIDC Issuer from Keycloak route
    res = _run_command([
        "oc", "get", "route", "keycloak",
        "-n", "keycloak-system",
        "-o", "jsonpath={.spec.host}",
    ])
    if not res["success"]:
        return {"success": False, "error": f"Failed to get Keycloak route: {res['error']}"}
    keycloak_host = res["output"]
    config["OIDC_ISSUER_URL"] = f"https://{keycloak_host}/auth/realms/trusted-artifact-signer"

    # Derived values
    config["COSIGN_MIRROR"] = config["TUF_URL"]
    config["COSIGN_ROOT"] = f"{config['TUF_URL']}/root.json"
    config["COSIGN_YES"] = "true"
    config["SIGSTORE_FULCIO_URL"] = config["COSIGN_FULCIO_URL"]
    config["SIGSTORE_REKOR_URL"] = config["COSIGN_REKOR_URL"]
    config["REKOR_REKOR_SERVER"] = config["COSIGN_REKOR_URL"]
    config["COSIGN_OIDC_CLIENT_ID"] = "trusted-artifact-signer"
    config["COSIGN_OIDC_ISSUER"] = config["OIDC_ISSUER_URL"]
    config["COSIGN_CERTIFICATE_OIDC_ISSUER"] = config["OIDC_ISSUER_URL"]
    config["SIGSTORE_OIDC_ISSUER"] = config["OIDC_ISSUER_URL"]

    # Shell export block for convenience
    export_lines = [f"export {k}={v}" for k, v in config.items()]
    config["_shell_exports"] = "\n".join(export_lines)

    return {"success": True, "config": config}


# ---------------------------------------------------------------------------
# Tool: cosign_initialize
# ---------------------------------------------------------------------------
@mcp.tool()
def cosign_initialize(tuf_url: str) -> dict:
    """Initialize the local cosign trust root from a TUF server.

    This writes to ~/.sigstore and must be run before signing/verifying.

    Args:
        tuf_url: The TUF server URL (e.g., from get_sigstore_config)
    """
    env = _build_sigstore_env(tuf_url=tuf_url)
    res = _run_command(["cosign", "initialize"], extra_env=env)
    if not res["success"]:
        return {"success": False, "error": f"cosign initialize failed: {res['error']}"}
    return {"success": True, "output": res["output"], "note": "Trust root initialized at ~/.sigstore"}


# ---------------------------------------------------------------------------
# Tool: cosign_sign
# ---------------------------------------------------------------------------
@mcp.tool()
def cosign_sign(
    image: str,
    fulcio_url: str | None = None,
    rekor_url: str | None = None,
    oidc_issuer: str | None = None,
    identity_token_env: str | None = None,
) -> dict:
    """Sign a container image using cosign with keyless (Fulcio) signing.

    The image MUST be referenced by digest (e.g., quay.io/org/image@sha256:abc123),
    not by tag. Tags are mutable and cannot be signed securely.

    Args:
        image: Container image reference with SHA256 digest (must contain @sha256:)
        fulcio_url: Fulcio server URL (optional, uses env/config if not set)
        rekor_url: Rekor transparency log URL (optional)
        oidc_issuer: OIDC issuer URL for identity (optional)
        identity_token_env: Name of env var holding OIDC token (for CI pipelines, e.g., SIGSTORE_ID_TOKEN)
    """
    if "@sha256:" not in image:
        return {
            "success": False,
            "error": f"Image must use a digest reference (@sha256:...), not a tag. Got: {image}",
        }

    env = _build_sigstore_env(fulcio_url=fulcio_url, rekor_url=rekor_url, oidc_issuer=oidc_issuer)

    if identity_token_env:
        token = os.environ.get(identity_token_env)
        if not token:
            return {"success": False, "error": f"Environment variable {identity_token_env} is not set"}
        env["SIGSTORE_ID_TOKEN"] = token

    res = _run_command(["cosign", "sign", "-y", image], extra_env=env, timeout=120)
    if not res["success"]:
        return {"success": False, "error": f"cosign sign failed: {res['error']}"}
    return {"success": True, "output": res["output"], "image": image}


# ---------------------------------------------------------------------------
# Tool: cosign_verify
# ---------------------------------------------------------------------------
@mcp.tool()
def cosign_verify(
    image: str,
    certificate_identity: str,
    oidc_issuer: str | None = None,
    rekor_url: str | None = None,
) -> dict:
    """Verify a signed container image using cosign.

    Args:
        image: Container image reference (with digest preferred)
        certificate_identity: Email or URI identity in the signing certificate (e.g., jdoe@redhat.com)
        oidc_issuer: OIDC issuer URL that issued the signing identity (optional)
        rekor_url: Rekor transparency log URL (optional)
    """
    env = _build_sigstore_env(rekor_url=rekor_url, oidc_issuer=oidc_issuer)

    cmd = ["cosign", "verify", f"--certificate-identity={certificate_identity}"]
    if oidc_issuer:
        cmd.append(f"--certificate-oidc-issuer={oidc_issuer}")
    cmd.append(image)

    res = _run_command(cmd, extra_env=env, timeout=60)
    if not res["success"]:
        return {"success": False, "error": f"Verification failed: {res['error']}", "image": image}
    return {"success": True, "output": res["output"], "image": image, "identity": certificate_identity}


# ---------------------------------------------------------------------------
# Tool: cosign_attest
# ---------------------------------------------------------------------------
@mcp.tool()
def cosign_attest(
    image: str,
    predicate_file: str,
    predicate_type: str,
    fulcio_url: str | None = None,
    rekor_url: str | None = None,
    oidc_issuer: str | None = None,
) -> dict:
    """Attest a container image with a predicate (e.g., SLSA provenance or SBOM).

    The image MUST be referenced by digest.

    Args:
        image: Container image reference with SHA256 digest (must contain @sha256:)
        predicate_file: Path to the predicate JSON file
        predicate_type: Predicate type URI (e.g., https://slsa.dev/provenance/v1 or https://cyclonedx.org/bom)
        fulcio_url: Fulcio server URL (optional)
        rekor_url: Rekor transparency log URL (optional)
        oidc_issuer: OIDC issuer URL (optional)
    """
    if "@sha256:" not in image:
        return {
            "success": False,
            "error": f"Image must use a digest reference (@sha256:...), not a tag. Got: {image}",
        }

    if not os.path.isfile(predicate_file):
        return {"success": False, "error": f"Predicate file not found: {predicate_file}"}

    env = _build_sigstore_env(fulcio_url=fulcio_url, rekor_url=rekor_url, oidc_issuer=oidc_issuer)

    res = _run_command(
        ["cosign", "attest", "--predicate", predicate_file, "--type", predicate_type, image],
        extra_env=env,
        timeout=120,
    )
    if not res["success"]:
        return {"success": False, "error": f"cosign attest failed: {res['error']}"}
    return {"success": True, "output": res["output"], "image": image, "predicate_type": predicate_type}


# ---------------------------------------------------------------------------
# Tool: cosign_tree
# ---------------------------------------------------------------------------
@mcp.tool()
def cosign_tree(image: str) -> dict:
    """Show the supply chain security artifacts (signatures, attestations) attached to an image.

    Args:
        image: Container image reference
    """
    res = _run_command(["cosign", "tree", image], timeout=30)
    if not res["success"]:
        return {"success": False, "error": f"cosign tree failed: {res['error']}"}
    return {"success": True, "output": res["output"], "image": image}


# ---------------------------------------------------------------------------
# Tool: generate_gitlab_signing_job
# ---------------------------------------------------------------------------
@mcp.tool()
def generate_gitlab_signing_job(
    apps_domain: str,
    image_name: str = "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA",
    include_provenance: bool = True,
    include_sbom: bool = True,
    oidc_audience: str = "sigstore",
    stage_name: str = "secure",
    needs_jobs: list[str] | None = None,
) -> dict:
    """Generate a GitLab CI job YAML snippet for signing and attesting container images.

    Produces a complete job definition that downloads cosign from the TAS CLI server,
    initializes the trust root, signs the image, and optionally attests with SLSA
    provenance and CycloneDX SBOM.

    Args:
        apps_domain: OpenShift apps domain (e.g., apps.cluster.example.com)
        image_name: Container image reference (default: $CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA)
        include_provenance: Include SLSA provenance attestation (default: True)
        include_sbom: Include CycloneDX SBOM attestation (default: True)
        oidc_audience: OIDC token audience for Sigstore (default: sigstore)
        stage_name: GitLab CI stage name (default: secure)
        needs_jobs: List of job names this job depends on (optional)
    """
    lines = ["sign-and-attest:"]

    # Needs section
    if needs_jobs:
        lines.append("  needs:")
        for job in needs_jobs:
            lines.append(f"    - job: {job}")
            lines.append("      artifacts: true")

    # Image and stage
    lines.append("  image:")
    lines.append("    name: docker:cli")
    lines.append(f"  stage: {stage_name}")

    # Variables
    lines.append("  variables:")
    lines.append(f"    DOCKER_IMAGE_NAME: {image_name}")
    lines.append('    COSIGN_YES: "true"')
    lines.append(f"    COSIGN_FULCIO_URL: https://fulcio-server-trusted-artifact-signer.{apps_domain}")
    lines.append(f"    COSIGN_REKOR_URL: https://rekor-server-trusted-artifact-signer.{apps_domain}")
    lines.append(f"    COSIGN_MIRROR: https://tuf-trusted-artifact-signer.{apps_domain}")
    lines.append(f"    COSIGN_ROOT: https://tuf-trusted-artifact-signer.{apps_domain}/root.json")
    lines.append(f"    COSIGN_OIDC_ISSUER: https://keycloak-keycloak-system.{apps_domain}/auth/realms/trusted-artifact-signer")
    lines.append(f"    COSIGN_CERTIFICATE_OIDC_ISSUER: https://keycloak-keycloak-system.{apps_domain}/auth/realms/trusted-artifact-signer")

    # OIDC id_tokens
    lines.append("  id_tokens:")
    lines.append("    SIGSTORE_ID_TOKEN:")
    lines.append(f'      aud: "{oidc_audience}"')

    # before_script
    lines.append("  before_script:")
    lines.append("    - apk add --no-cache curl")
    lines.append("    - >")
    lines.append(f"      curl -Lks -o cosign.gz")
    lines.append(f"      https://cli-server-trusted-artifact-signer.{apps_domain}/clients/linux/cosign-amd64.gz")
    lines.append("    - gzip -f -d cosign.gz")
    lines.append("    - rm -f cosign.gz")
    lines.append("    - chmod +x cosign")
    lines.append('    - ./cosign login "$CI_REGISTRY" -u "$CI_REGISTRY_USER" -p "$CI_REGISTRY_PASSWORD"')
    lines.append("    - ./cosign initialize")

    # script
    lines.append("  script:")
    lines.append("    - ./cosign sign ${DOCKER_IMAGE_NAME}")
    if include_provenance:
        lines.append("    - ./cosign attest --predicate predicate.json --type https://slsa.dev/provenance/v1 ${DOCKER_IMAGE_NAME}")
    if include_sbom:
        lines.append("    - ./cosign attest --predicate syft.cdx.json --type https://cyclonedx.org/bom ${DOCKER_IMAGE_NAME}")

    yaml_output = "\n".join(lines) + "\n"

    return {
        "success": True,
        "yaml": yaml_output,
        "note": "Add this job to your .gitlab-ci.yml. Ensure the 'secure' stage is defined in your stages list.",
    }


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main():
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
