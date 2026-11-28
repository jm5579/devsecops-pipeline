# Secure Python Application Pipeline: GitHub Actions, Supply Chain Security and Kubernetes

A DevSecOps pipeline for a Python Flask app. Every change goes through SAST, dependency, infrastructure-as-code, Kubernetes manifest, container and DAST gates. Only an image that passes all of them is published, signed and attested. That signed digest is then deployed to a throwaway Kubernetes cluster, where admission policies refuse anything unsigned or unhardened.

![Pipeline Status](https://img.shields.io/github/actions/workflow/status/jm5579/devsecops-pipeline/devsecops-pipeline.yml?branch=main&label=pipeline)
![Security Gates](https://img.shields.io/badge/gates-CodeQL%20%7C%20pip--audit%20%7C%20checkov%20%7C%20Trivy%20%7C%20ZAP%20%7C%20Kyverno-blue)
![License](https://img.shields.io/github/license/jm5579/devsecops-pipeline)

---

## Table of contents

- [Architecture](#architecture)
- [Security gates](#security-gates)
- [Security findings examples](#security-findings-examples)
- [Supply chain security](#supply-chain-security)
- [Kubernetes deployment](#kubernetes-deployment)
- [Policy as code with Kyverno](#policy-as-code-with-kyverno)
- [Terraform infrastructure](#terraform-infrastructure)
- [EC2 deployment status](#ec2-deployment-status)
- [Running the pipeline on your own fork](#running-the-pipeline-on-your-own-fork)
- [Future improvements](#future-improvements)
- [Repository topics](#repository-topics)
- [License](#license)

---

## Architecture

```mermaid
flowchart TD
    A[Push or PR to main, or manual run] --> B[Setup and unit tests]
    B --> C[CodeQL SAST]
    B --> D[pip-audit dependency scan]
    B --> E[checkov Terraform scan]
    B --> F[Kubernetes manifests<br/>kubeconform, checkov, kyverno test]
    B --> G[Docker build<br/>Syft CycloneDX SBOM]
    G --> H[Trivy image scan]
    H --> I[OWASP ZAP baseline scan]
    G --> T[EC2 rollout test<br/>real deploy script + systemd unit<br/>local registry, no AWS]
    C --> J{All gates passed?}
    D --> J
    E --> J
    F --> J
    I --> J
    J -- No --> K[Pipeline stops<br/>nothing is published]
    J -- Yes --> L[Push image to GHCR<br/>referenced by digest]
    L --> M[cosign keyless signature<br/>signed SBOM attestation<br/>SLSA build provenance]
    M --> N[Verify signature and attestations]
    N --> O[kind cluster<br/>Kyverno + Pod Security Admission]
    O --> P[Deploy signed digest<br/>smoke and NetworkPolicy tests]
    P --> Q[Admission tests<br/>3 deploys that must be refused]
    J -. "main push with EC2_DEPLOY_ENABLED=true (currently off)" .-> R[ECR push + SSM deploy to EC2<br/>waits for the result]
    T -.-> R

    style K fill:#f8d7da,stroke:#dc3545
    style Q fill:#d4edda,stroke:#28a745
    style R stroke-dasharray: 5 5
```

Every job feeding the "All gates passed?" decision is a hard gate. `publish-sign` lists all of them in its `needs:`, and GitHub Actions only starts a job when every job it needs has succeeded. If any gate fails, no image is pushed, nothing is signed and nothing is deployed. The same applies to the EC2 `deploy` job.

The workflow is [`.github/workflows/devsecops-pipeline.yml`](.github/workflows/devsecops-pipeline.yml). It runs on pushes and pull requests to `main` and on manual dispatch.

## Security gates

| Gate | Tool | What it checks | Fails the pipeline on | Where accepted exceptions live |
|---|---|---|---|---|
| SAST | CodeQL, `security-extended` queries | Python source | Any finding with GitHub security severity 7.0 or higher (high, critical). CodeQL itself never fails a job, so a gate step reads the SARIF output | None in use |
| Dependencies | pip-audit 2.10.1 | Every package resolved from `requirements.txt`, including transitive ones, against the PyPI and OSV advisory databases | Any known vulnerability | `--ignore-vuln` flags in the workflow (none in use) |
| Infrastructure as code | checkov 3.4.11, `terraform fmt`, `terraform validate` | Everything under `terraform/` | Any failed check, formatting drift or invalid configuration | Inline `#checkov:skip=<ID>:<reason>` on the resource (16, each with a written reason) |
| Kubernetes manifests | kubeconform 0.8.0, checkov, Kyverno CLI | The rendered CI overlay, test manifests and policy unit tests | Schema errors against the Kubernetes 1.37 API, failed checkov checks, failed policy tests | None in use |
| Container image | Trivy 0.76.2 | OS and Python packages in the built image | HIGH or CRITICAL vulnerabilities that have a fix available | None in use |
| DAST | OWASP ZAP baseline (passive) | The running container over HTTP | Any alert | [`.zap/rules.tsv`](.zap/rules.tsv) IGNORE entries with reasons (2) |
| Admission control | Kyverno 1.20, Pod Security Admission | Every pod created in the kind cluster | Unsigned images, missing SBOM attestation, hardening violations, host namespaces | None in use |
| Secrets | GitHub secret scanning with push protection | Every push to the repository | Push rejected before it reaches CI | - |

Scanner binaries and actions are pinned: actions by commit SHA, Trivy by version, and kubeconform and the Kyverno CLI by SHA-256 checksum.

Snyk was the original dependency scanner, but the current Snyk plan doesn't provide an API token for CI, so the job only printed "skipped". It was replaced by pip-audit, which needs no account.

## Security findings examples

These are real pipeline runs on this repository. The gates were made blocking first and the findings fixed afterwards, so each gate has a run where it stopped the pipeline.

| Run | What happened |
|---|---|
| [46081692729](https://github.com/jm5579/devsecops-pipeline/actions/runs/46081692729) | First run with blocking gates. **CodeQL** blocked `py/command-line-injection` (security severity 9.8) in the old `/diagnostics` endpoint. **pip-audit** blocked 9 known vulnerabilities in Flask 3.1.2 and Werkzeug 3.1.3. **Trivy** blocked 60 HIGH and CRITICAL OS vulnerabilities in the July base image. |
| [46081981809](https://github.com/jm5579/devsecops-pipeline/actions/runs/46081981809) | CodeQL and pip-audit pass after the fixes. Trivy still blocked one HIGH (`libzstd1` CVE-2026-124851), fixed in Debian after the pinned base image was built. |
| [46082225451](https://github.com/jm5579/devsecops-pipeline/actions/runs/46082225451) | First **checkov** run blocked on 28 failed Terraform checks. **ZAP** blocked on 6 informational alerts. |
| [46083789076](https://github.com/jm5579/devsecops-pipeline/actions/runs/46083789076) | First run with every gate passing. |
| [46083943824](https://github.com/jm5579/devsecops-pipeline/actions/runs/46083943824) | First image published, signed, attested and verified. |
| [46084404123](https://github.com/jm5579/devsecops-pipeline/actions/runs/46084404123) | Full pipeline: signed image deployed to kind under Kyverno, and three deploys refused (see [Policy as code](#policy-as-code-with-kyverno)). |

### CodeQL: command injection

The removed `/diagnostics` endpoint built a shell command from a query parameter:

```python
command = f"ping -c 1 {host}"
result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=5)
```

A request like `/diagnostics?host=127.0.0.1;cat%20/etc/passwd` would run a second command after the semicolon. The gate step failed the job with:

```
##[error]CodeQL py/command-line-injection (security severity 9.8) blocks this build
```

The fix was to delete the endpoint. `/lookup` already does the safe equivalent with `socket.gethostbyname()`, which never starts a shell. A regression test asserts that `/diagnostics` returns 404. The general rule: avoid `shell=True`, and pass arguments as a list (`subprocess.run(["ping", "-c", "1", host])`) so no shell ever re-parses the input.

### pip-audit: vulnerable dependencies

```
Found 9 known vulnerabilities in 2 packages
```

The two packages were Flask 3.1.2 and Werkzeug 3.1.3. Because every dependency is pinned to an exact version, the fix was a reviewed change to `requirements.txt`, which moved all pins to their current releases.

### Trivy: stale base image

```
secure-python-app:afeefbf... (debian 13.5)
Total: 60 (HIGH: 57, CRITICAL: 3)
```

Moving the pinned base image digest to the current `python:3.12-slim` build cleared 59 of them. The last one (`libzstd1`) was fixed by applying Debian security updates in the runtime stage. pip is also uninstalled from the runtime image, because it is only needed at build time.

### checkov: Terraform misconfigurations

Of the 28 failed checks, 9 were fixed:
- abort incomplete multipart uploads (both buckets)
- one-year flow log retention
- KMS encryption for ECR
- explicit EBS optimization
- remove an unused data source
- no automatic public IPs in the public subnets (both)
- lock down the VPC's default security group

Three more were fixed later by giving both S3 KMS keys explicit key policies and encrypting the CloudTrail trail with its bucket's key. The remaining 16 are skipped inline, each with a reason written next to the resource. Most are cross-region replication, extra customer-managed KMS keys and monitoring add-ons that cost money at portfolio scale. Skipped checks still appear as warnings under **Security > Code scanning**, which keeps the accepted risks visible.

### ZAP: informational alerts

ZAP found no high, medium or low risk alerts. Of the 6 informational ones, two were real and fixed:
- Responses could be cached by a shared proxy, so the app now sends `Cache-Control: no-store`.
- A developer HTML comment in the template was sent to every browser. It's now a Jinja comment, stripped on the server.

The remaining two rules are accepted in `.zap/rules.tsv` with reasons. `Sec-Fetch-*` are request headers that ZAP's client doesn't send. 10049 is an informational cacheability label that fires on every response.

## Supply chain security

**SBOM.** Syft generates a CycloneDX 1.7 SBOM of every built image. It lists 87 Debian packages, 8 Python packages and the Python runtime, each with a package URL. It is kept as a workflow artifact for 90 days and attached to the published image as a signed attestation. When a new CVE is announced, the SBOM answers "are we affected?" without rebuilding anything.

**Keyless signing.** After every gate passes, `publish-sign` pushes the image to `ghcr.io/jm5579/devsecops-pipeline` and refers to it only by digest from then on. Signing works like this:
1. cosign exchanges the job's GitHub OIDC token for a signing certificate from Sigstore's Fulcio CA. The certificate is valid for about ten minutes and names this workflow as its identity.
2. cosign signs the image with it.
3. The signature is recorded in the public Rekor transparency log.

There is no private key to store, rotate or leak.

**Build provenance.** `actions/attest-build-provenance` adds a signed SLSA provenance attestation. It records the repository, commit, workflow and run that produced the digest.

**Verification in CI.** The same job runs `cosign verify`, `cosign verify-attestation` and `gh attestation verify` against the expected signer identity, and fails if any of them fails.

**Pinning and updates.**
- Actions are pinned to full commit SHAs. Tags can be moved: in March 2026 an attacker force-pushed 76 of the 77 tags in `aquasecurity/trivy-action`.
- Python packages are pinned to exact versions and to the SHA-256 hashes of their files (165 hashes across 8 packages). The image and CI install with `pip install --require-hashes`, so a substituted file with the same version number, or any unlisted dependency, fails the build.
- The base image is pinned by digest.
- The Terraform provider is pinned with checksums in the committed `.terraform.lock.hcl`.
- [Dependabot](.github/dependabot.yml) opens weekly update pull requests for all four, and every update goes through the same gates.

**Verify it yourself.** Every run's job summary prints the digest it signed. For example, the image from run 46084404123:

```bash
IMAGE=ghcr.io/jm5579/devsecops-pipeline@sha256:3c3f29cc2807a837b390bd5dfc14352217ce9c56bc188b9473a3f9ce0446ed6c

cosign verify "$IMAGE" \
  --certificate-identity-regexp '^https://github\.com/jm5579/devsecops-pipeline/\.github/workflows/devsecops-pipeline\.yml@refs/.+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify "oci://$IMAGE" --repo jm5579/devsecops-pipeline
```

## Kubernetes deployment

The manifests live in [`k8s/`](k8s/): a Kustomize base plus an overlay for CI.

| Control | Where |
|---|---|
| Pod Security Admission `restricted`, version pinned to v1.37 | Namespace labels in `k8s/base/namespace.yaml` |
| Runs as UID 10001 with `runAsNonRoot` (the Dockerfile uses a numeric `USER` so Kubernetes can verify it) | Pod `securityContext` |
| No privilege escalation, read-only root filesystem, all Linux capabilities dropped, `RuntimeDefault` seccomp | Container `securityContext` |
| CPU and memory requests and limits, readiness and liveness probes on `/healthz` | Container spec |
| Dedicated service account with no API token mounted | `k8s/base/serviceaccount.yaml` |
| The Flask secret is a read-only file (mode 0440) from a Secret volume, not an environment variable, so it isn't visible in the pod's environment or to child processes | `FLASK_SECRET_KEY_FILE` in the Deployment |
| Only writable path is a 16Mi in-memory `/tmp` (Gunicorn needs one) | `emptyDir` volume |
| Default deny for ingress and egress. The base allows only DNS to the cluster DNS pods; the CI overlay allows one labelled smoke-test client | `k8s/base/networkpolicy.yaml`, `k8s/overlays/ci/` |
| Image reference is an all-zero digest until CI sets the signed one, so a forgotten step fails closed | `k8s/base/kustomization.yaml` |

**Why Kustomize instead of Helm:** the manifests stay plain YAML, so the file a reviewer reads is the file checkov scans and the cluster applies. Kustomize is built into `kubectl`. Helm is used to install Kyverno.

**What CI does on every run** (`k8s-deploy-kind`):
1. Creates a Kubernetes 1.37 cluster with kind on the runner. It costs nothing and disappears with the runner.
2. Installs Kyverno and applies the policies before the app.
3. Deploys the signed digest and creates the Flask secret from a random value piped through stdin, so it never appears on a command line.
4. Runs four checks from inside the cluster. `/healthz` must answer, the security headers must be present, `/lookup` must resolve a cluster name (this exercises the DNS egress rule), and `/diagnostics` must return 404.
5. Proves the NetworkPolicies are enforced. A pod without the allowed label times out connecting to the app, and the app pod times out connecting to `1.1.1.1:443`.

**Why kind instead of k3d:** kind runs upstream Kubernetes (k3d runs k3s, a trimmed distribution), and it's what the Kubernetes project uses for its own CI. Its built-in network plugin enforces NetworkPolicy, which the negative tests confirm.

## Policy as code with Kyverno

Two Kyverno 1.20 policies in [`policies/`](policies/), written as CEL-based `policies.kyverno.io/v1` types:

- **`require-pod-hardening`** (`ValidatingPolicy`) applies everywhere except system namespaces. It refuses pods that:
  - can run as root
  - allow privilege escalation
  - have a writable root filesystem
  - keep any Linux capability
  - lack CPU and memory limits

  Autogen extends it to Deployment and Job pod templates, so a bad Deployment is refused at `kubectl apply` time.
- **`verify-image-signatures`** (`ImageValidatingPolicy`) applies in the app namespace. It refuses any image unless it has both of these, signed by this repository's workflow:
  - a cosign keyless signature
  - a signed CycloneDX SBOM attestation

  It fails closed: if Kyverno can't verify, the pod is refused.

`kyverno test policies/tests` unit-tests the hardening policy on every run. One pod passes, and five pods each break exactly one rule.

**Blocked-deploy evidence.** Every run tries three deploys that must be refused, each by exactly one control. The step fails if any of them is admitted. From [run 46084404123](https://github.com/jm5579/devsecops-pipeline/actions/runs/46084404123):

```
--- unsigned-image  (hardened pod, image not signed by this repo)
admission webhook "ivpol.validate.kyverno.svc-fail-finegrained-verify-image-signatures" denied the request:
Policy verify-image-signatures failed: Images must be signed (cosign keyless) by the
jm5579/devsecops-pipeline GitHub Actions workflow.

--- root-pod  (runs as root, no limits, namespace without Pod Security labels)
admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy require-pod-hardening
failed: Containers must run as non-root (securityContext.runAsNonRoot true on the pod or on every container).

--- host-network  (the app's signed image, but with hostNetwork: true)
pods "host-network" is forbidden: violates PodSecurity "restricted:v1.37": host namespaces (hostNetwork=true)
```

The third case shows why both layers exist. Pod Security Admission catches host namespaces, which the Kyverno policy doesn't check. Kyverno catches unsigned images, writable filesystems and missing limits, which Pod Security Admission doesn't check, and it applies in namespaces without Pod Security labels.

**Why Kyverno instead of OPA Gatekeeper:** Kyverno verifies cosign signatures natively. Gatekeeper needs an external data provider such as Ratify for that. Kyverno policies are YAML with CEL expressions instead of Rego, and the Kyverno CLI tests them in CI without a cluster.

The signature policy accepts this workflow on any ref, so pull request builds can be tested. A production cluster would pin the identity to `refs/heads/main`.

## Terraform infrastructure

```mermaid
flowchart TB
    subgraph AWS Account
        subgraph VPC["VPC 10.0.0.0/16"]
            subgraph Public["Public subnets"]
                NAT[NAT Gateway]
                IGW[Internet Gateway]
            end
            subgraph Private["Private subnets"]
                EC2[EC2 instance<br/>secure-python-app<br/>no public IP, no SSH key, IMDSv2 only]
            end
        end
        ECR[(ECR repository<br/>immutable tags, KMS)]
        S3A[(S3: app artifacts<br/>KMS encrypted, versioned)]
        S3T[(S3: CloudTrail logs<br/>KMS encrypted, versioned)]
        SSM[SSM Parameter Store<br/>Flask secret - SecureString]
        CT[CloudTrail<br/>multi-region trail]
        IAMR[IAM role: EC2 instance<br/>least privilege + conditions]
        IAMG[IAM role: GitHub OIDC deploy<br/>scoped to repo + production environment]
    end

    GH[GitHub Actions] -- OIDC AssumeRole --> IAMG
    IAMG -- push image --> ECR
    IAMG -- SSM SendCommand --> EC2
    EC2 -- pulls image --> ECR
    EC2 -- assumes --> IAMR
    IAMR -- read SecureString --> SSM
    IAMR -- read/write app-logs/* --> S3A
    EC2 -- outbound only --> NAT --> IGW
    CT -- delivers logs --> S3T
```

```
terraform/
├── bootstrap/            # one-time: remote state S3 bucket + DynamoDB lock table
├── backend.tf            # S3 backend (values supplied via backend.hcl)
├── main.tf               # wires the modules together, ECR, SSM parameter
├── .terraform.lock.hcl   # provider version + checksums (committed)
└── modules/
    ├── vpc/              # VPC, subnets, NAT, flow logs, locked default security group
    ├── s3/               # encrypted, versioned, public-access-blocked bucket
    ├── iam/              # EC2 instance role + GitHub OIDC deploy role
    └── ec2/              # instance, security group, CloudTrail trail
```

The pipeline scans and validates this code on every run, but never applies it. `terraform validate` runs with `-backend=false`, so CI needs no AWS credentials for it. Applying is a manual step.

## EC2 deployment status

The AWS stack is torn down to avoid paying for it while it isn't needed: roughly $50 a month, mostly the NAT gateway. The `deploy` job is therefore skipped unless the repository variable `EC2_DEPLOY_ENABLED` is `true`.

**Four bugs in the original rollout were fixed.** Each one alone would have stopped a new image from running:

1. The systemd unit ran `secure-python-app:latest`, which was never pulled or tagged.
2. The instance never logged in to ECR.
3. The ECR pull permission required `aws:SourceVpc`, which AWS only sets for requests through a VPC endpoint, and the VPC has none.
4. `aws ssm send-command` returned as soon as the command was queued, so the job reported success either way.

**How the rollout works now.** The `deploy` job pushes to ECR and finds the instance. It sends [`deploy/ec2/deploy.sh`](deploy/ec2/deploy.sh) over SSM Run Command, base64-encoded, then waits for the command's real result and fails unless it succeeded. On the instance, the script does this:
1. Logs in to ECR with the instance role.
2. Pulls the image by digest.
3. Refreshes the Flask secret from SSM Parameter Store into a 0400 file owned by the container user.
4. Points [`deploy/ec2/secure-python-app.service`](deploy/ec2/secure-python-app.service) at the new digest and restarts it.
5. Health-checks the app, and rolls back to the previous image if the new one never becomes healthy.

The unit runs the container with the same hardening as the Kubernetes pods: read-only root filesystem, all capabilities dropped, no privilege escalation, non-root UID, resource limits, and the secret as a read-only file. Terraform's user data installs that exact unit file.

**What's tested, at no cost.** The `ec2-rollout-test` job runs the same script and unit on every pipeline run. It uses the systemd-based GitHub runner and a local registry in place of ECR, with only the ECR login and the SSM secret fetch stubbed. It checks three things:
- A good deploy runs the right digest, hardened, with the secret as a file.
- A broken image fails the deploy and is rolled back automatically.
- An image referenced by tag instead of digest is refused.

The real `deploy` job depends on this test passing.

**What's not tested** without paying for the stack: SSM delivery, the IAM permissions, and ECR authentication. A local `terraform plan` against the real account (no apply) on 2026-11-27 planned 53 resources with no errors.

**To turn it on:**
1. Apply the Terraform.
2. Overwrite the SSM placeholder secret.
3. Add the `AWS_DEPLOY_ROLE_ARN` secret.
4. Set the repository variable `EC2_DEPLOY_ENABLED=true`.

To stop paying, run `terraform -chdir=terraform destroy`. Empty the S3 buckets first, including all object versions, because they aren't set to delete their contents.

## Running the pipeline on your own fork

1. Fork the repository and enable GitHub Actions.
2. Add one repository secret, `CI_TEST_FLASK_SECRET_KEY`, set to any random string (`openssl rand -hex 32`). Publishing to GHCR uses the workflow's own `GITHUB_TOKEN`, and signing is keyless, so neither needs a secret. See [`docs/SECRETS.md`](docs/SECRETS.md).
3. Change `jm5579/devsecops-pipeline` in the workflow (`GHCR_IMAGE`, `CERT_IDENTITY_REGEXP`), in `k8s/base/kustomization.yaml` and in `policies/verify-image-signatures.yaml` to your own `owner/repo`.
4. Run the workflow from the **Actions** tab (**Run workflow**), or push to `main`.

The EC2 path additionally needs the Terraform stack applied, the `AWS_DEPLOY_ROLE_ARN` secret and the `EC2_DEPLOY_ENABLED` variable. It costs money while the stack is up; see [EC2 deployment status](#ec2-deployment-status).

## Future improvements

1. **EKS deployment through Terraform**, to run the same manifests and policies on a managed cluster (the EKS control plane costs about $73 a month, so it would be applied and destroyed on demand).
2. **External Secrets Operator with AWS Secrets Manager**, so the Flask secret comes from AWS instead of being created in CI.
3. **Falco** for runtime alerts, such as a shell spawned in a container.
4. **Customer-managed KMS keys for the flow log group and the SSM parameter** (two of the checkov skips). Each adds about $1 a month and a key policy for the logs service or the instance role.
5. **Run the EC2 rollout once against real AWS** (apply, deploy, destroy on the same day) to cover SSM delivery, IAM and ECR authentication, which the CI test stubs.
6. **Alerting on CloudTrail events**, through CloudWatch Logs and SNS.
7. **Multi-AZ NAT gateways, an ALB with AWS WAF, and an Auto Scaling Group** for the EC2 path.

## Repository topics

`devsecops` `ci-cd` `github-actions` `supply-chain-security` `sbom` `cyclonedx` `sigstore` `cosign` `slsa` `kubernetes` `kustomize` `kyverno` `policy-as-code` `kind` `terraform` `checkov` `codeql` `trivy` `owasp-zap` `pip-audit` `aws` `python` `flask` `docker` `cloud-security`

## License

Released under the [MIT License](LICENSE).
