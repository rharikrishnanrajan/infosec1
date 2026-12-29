# Prompt: Organize the Infoveri project and build the deployment (Docker, Kubernetes, Jenkins)

Paste everything below into your AI coding tool (Claude Code, Cursor, Copilot Chat or similar) with **`D:\Infoveri`** open as the workspace root. Run this prompt **after** the backend and frontend prompts have produced working code (or run it in parallel and test the images as soon as the apps exist).

---

## Role and goal

You are a senior DevOps engineer. Build the deployment for **Infoveri**: Dockerfiles, `.dockerignore` files, Kubernetes manifests and a Jenkinsfile, **all kept outside the `frontend` and `backend` folders**, and tidy the repository so the parts work together. Do not change application behavior. Work step by step and explain each change.

## Project layout

```
D:\Infoveri\
  backend\        Rust (Axum) backend, Cargo crate infoveri-backend
  frontend\       Rust (Leptos, Trunk) app
  docs\           DESIGN.md, API_CONTRACT.md, DEPLOYMENT.md (you write the last one)
  legal\          TERMS_AND_CONDITIONS.md, PRIVACY_POLICY.md (do not edit)
  prompts\        build prompts (do not edit)
  sql\            SQL files (do not edit)
  .env            REAL secrets and keys. Git-ignored. NEVER open, print, copy or commit it.
  .env.example    names only, empty values (you create it)
  .gitignore  .gitattributes  .editorconfig  .dockerignore  README.md  docker-compose.yml
  deploy\
    docker\    backend.Dockerfile  backend.Dockerfile.dockerignore
               frontend.Dockerfile frontend.Dockerfile.dockerignore  nginx.conf
    k8s\       base\  overlays\prod\   (Kustomize)
    jenkins\   Jenkinsfile.backend
    scripts\   dev.ps1  build-all.ps1  create-secrets.ps1  create-secrets.sh  deploy-frontend.sh
```

**Do not put deployment files inside `backend\` or `frontend\`.** Both images are built with the **repository root as the build context** (`docker build -f deploy/docker/backend.Dockerfile .`), so the Dockerfiles copy from `backend/...`, `frontend/...` and `legal/...`.

## What the system is

- **Frontend:** Leptos (WebAssembly) single-page app that talks only to the backend API. It never talks to Supabase.
- **Backend:** Axum REST API under `/api` with JWT login. It uses **Supabase** Postgres (through the pooler) and a private Storage bucket. Files are **encrypted by the backend** with keys from environment variables before they are stored. The schema comes from `sql/infoveri_supabase.sql` (Supabase project `cobiuuizvfloffsapjeq`); do not change it.
- **Hosting target:** AWS **EKS**. Existing infrastructure from my earlier project, to follow as a pattern and to confirm with me before assuming: cluster `EKS-1` in `us-east-1`, managed node group of `t3.medium` nodes (2 to 4), namespace `webapps`; Jenkins on an Amazon Linux 2 EC2 instance; SonarQube as a container on port 9000; GitLab webhooks; Docker Hub as the registry; Slack notifications; Prometheus and Grafana installed with Helm. Put every cluster, registry, namespace and credential name in one clearly marked place as placeholders where unsure.

## Step 0: inspect first (no changes yet)

Read both folders and report: framework, Rust and Trunk versions, how the frontend sets the API base URL, the backend base path and health endpoints, the `APP_ENV` modes, and the environment variable names the backend reads. Compare the frontend API modules with the backend controllers against `docs/API_CONTRACT.md` and list every mismatch. List anything that blocks containerizing (hardcoded `localhost`, secrets in files, missing health endpoints, toolchain mismatch). Check that **no secret is tracked by Git**; if one is, tell me and explain how to remove it from history.

## Part A: Repository hygiene

1. **Root `.gitignore`:** `dist/`, `target/`, `.env`, `.env.*` (keep `*.example`), `frontend/.env.local`, `frontend/public/legal/` (generated), IDE folders, OS files, logs, real Kubernetes secret files (`deploy/k8s/**/secret.yaml`, `*.secret.yaml`), kubeconfig files.
2. **`.gitattributes`:** `* text=auto`, `*.sh text eol=lf`, `Jenkinsfile* text eol=lf`, `*.yaml text eol=lf`, `*.cmd text eol=crlf`, so Windows line endings never break Docker or Jenkins on Linux.
3. **`.editorconfig`**, **root `README.md`** (what Infoveri is, folder map, prerequisites Rust, Trunk, Docker, how to run each part, how to run both with Compose, the variables table, how to deploy), and **`.env.example`** with every variable name below, empty values, one comment each.
4. **Toolchain:** pin the Rust version and the wasm32 target in `rust-toolchain.toml`.

### Environment variables (one list, used everywhere)

| Variable | Used by | Notes |
|---|---|---|
| `APP_ENV` | backend | `dev` locally, `prod` in Kubernetes |
| `DATABASE_URL` | backend | Supabase Session pooler with `sslmode=require` |
| `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, `SUPABASE_BUCKET` | backend | the secret key is server-side only |
| `JWT_SECRET` | backend | base64, at least 32 bytes |
| `FILE_ENCRYPTION_ACTIVE_KEY_ID`, `FILE_ENCRYPTION_KEY_<ID>` | backend | 32-byte base64 keys; losing a key makes its files unrecoverable |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | backend | first run only, then remove |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `MAIL_FROM` | backend | optional in dev |
| `APP_FRONTEND_URL`, `APP_CORS_ALLOWED_ORIGINS` | backend | email links and CORS |
| `APP_LEGAL_TERMS_VERSION`, `APP_LEGAL_PRIVACY_VERSION` | backend | for example `1.0` |
| `API_BASE_URL` | frontend, **build time** | default `/api`; never a secret |

The root `.env` holds backend values only. The frontend gets only `API_BASE_URL`. `SUPABASE_PUBLISHABLE_KEY` is not used.

## Part B: Local development

- **`docker-compose.yml`** at the root: `backend` (port 8080, `env_file: .env`) and `frontend` (Nginx, mapped to port 8081 or 5173), built with the root context and the files in `deploy/docker/`. No database container: the database is Supabase. Add `tmpfs` or a volume for the backend's `/tmp` (encrypted uploads are staged there).
- **`deploy/scripts/`:** `dev.ps1` (starts backend with `cargo run` from `backend` and the frontend with `trunk serve`), `build-all.ps1` (builds and tests both), and the helpers named in Parts D and E. Keep scripts short and commented, with PowerShell and bash versions where they are needed.

## Part C: Docker (`deploy/docker/`)

### `backend.Dockerfile` and `backend.Dockerfile.dockerignore`
- Multi-stage. Build stage: pinned `rust:<version>-slim`, cache dependencies from `Cargo.toml` and `Cargo.lock`, then `cargo build --release --locked`. Runtime: pinned `debian:<stable>-slim` with CA certificates and only the binary.
- Non-root user, `EXPOSE 8080`, a `HEALTHCHECK` that runs `infoveri-backend healthcheck` (implement that subcommand), a writable `/tmp`.
- The per-Dockerfile ignore file (BuildKit) excludes everything except `backend/`: `frontend/`, `deploy/`, `docs/`, `legal/`, `prompts/`, `sql/`, `.git`, `.env*`, `**/target`, `**/dist`, IDE folders, logs.

### `frontend.Dockerfile`, `frontend.Dockerfile.dockerignore`, `nginx.conf`
- Multi-stage. Build stage: pinned Rust image with the wasm32 target and a pinned Trunk, copy `frontend/` and `legal/`, `trunk build --release` with `API_BASE_URL` as a build argument. Runtime: pinned **`nginxinc/nginx-unprivileged`** on port 8080. The CSP needs `'wasm-unsafe-eval'` and the SHA-256 hash of Trunk's inline loader script (compute it at build).
- `nginx.conf`: fallback to `index.html` for client routes, long cache for hashed assets and no cache for `index.html`, gzip, security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, a sensible `Content-Security-Policy` for same-origin API calls, `Permissions-Policy`), and `/healthz` returning 200.
- The ignore file excludes everything except `frontend/` and `legal/`, plus `node_modules`, `dist`, `.env*`.
- A root `.dockerignore` as a safe baseline (`.env*`, `.git`, `**/dist`, `**/target`) for Docker versions without BuildKit; note in the docs that `DOCKER_BUILDKIT=1` should be on in Jenkins.

### Rules for both images
No secrets in images, build args or layers. Pin base image tags (no `latest`). Keep images small. Build and run both locally, confirm they run as non-root and pass the health checks, and report the image sizes.

## Part D: Kubernetes (`deploy/k8s/`)

Use **Kustomize**: `base/` and `overlays/prod/` (plus an optional `dev` overlay). Namespace `webapps` (confirm with me).

**Backend** (`infoveri-backend`): Deployment with 2 replicas, rolling update with `maxUnavailable: 0`, port 8080, `envFrom` a ConfigMap and the Secret, `APP_ENV=prod`. Readiness probe `/actuator/health/readiness`, liveness probe `/actuator/health/liveness`, and a startup probe. Resources suited to `t3.medium` nodes (for example requests 250m CPU and 512Mi, limits 1 CPU and 1Gi; raise memory if uploads need more). Security context: non-root, `allowPrivilegeEscalation: false`, drop all capabilities, `readOnlyRootFilesystem: true` with an `emptyDir` for `/tmp` and a `sizeLimit` of at least 256Mi (encrypted uploads are staged there). ClusterIP Service (80 to 8080), HorizontalPodAutoscaler (2 to 4 replicas, 70% CPU), PodDisruptionBudget, Prometheus scrape annotations for `/actuator/prometheus`.

**Frontend** (`infoveri-frontend`): Deployment with 2 replicas, port 8080, probe on `/healthz`, small requests, the same hardened security context with `emptyDir` volumes for Nginx's writable paths, and a ClusterIP Service.

**Ingress:** one Ingress with path routing: `/api` to the backend and `/` to the frontend, so the browser uses one origin and production needs no CORS. Use the **AWS Load Balancer Controller** (ALB) annotations with an HTTPS listener, an ACM certificate ARN placeholder, and an HTTP to HTTPS redirect. Add a short comment on the quick-demo fallback (a Service of type `LoadBalancer` for the frontend).

**Config and secrets**
- ConfigMap `infoveri-config`: non-secret values only (`APP_ENV`, `SUPABASE_URL`, `SUPABASE_BUCKET`, `APP_FRONTEND_URL`, `APP_CORS_ALLOWED_ORIGINS`, `MAIL_FROM`, `APP_LEGAL_*`, `FILE_ENCRYPTION_ACTIVE_KEY_ID`).
- Secret `infoveri-secrets`: **never committed with real values.** Provide `secrets.example.yaml` with empty placeholders for `DATABASE_URL`, `SUPABASE_SECRET_KEY`, `JWT_SECRET`, `FILE_ENCRYPTION_KEY_*`, `SMTP_*`. Write `create-secrets.ps1` and `create-secrets.sh` that build the Secret from the root `.env` **by an explicit allow-list of names** (never the whole file, never printing values) with `kubectl create secret generic ... --dry-run=client -o yaml | kubectl apply -f -`.
- In `docs/DEPLOYMENT.md`, explain that the encryption keys are the most important secrets: back them up offline outside Git, enable EKS secrets encryption with a KMS key, restrict who can read the Secret (RBAC), and plan a move to AWS Secrets Manager or KMS envelope encryption later.
- Optional **NetworkPolicy** (default deny; allow the ingress controller to the pods; allow the backend egress to 443 and the Supabase pooler and SMTP ports). Include it only if it will not break outbound access to Supabase, and explain the choice.

Validate with `kubectl kustomize deploy/k8s/overlays/prod` and `kubectl apply --dry-run=client -k deploy/k8s/overlays/prod`. Images and tags are set through Kustomize `images:` so the pipeline only changes a tag.

## Part E: Jenkins (backend only)

**File:** `deploy/jenkins/Jenkinsfile.backend` (declarative). Jenkins job: *Pipeline from SCM* on the repository root, **Script Path `deploy/jenkins/Jenkinsfile.backend`**. It covers **only the backend**; the frontend is not part of this pipeline.

- **Trigger:** the GitLab webhook (Generic Webhook Trigger or the GitLab plugin, as in my earlier setup). Run only when files under `backend/**` (or `deploy/docker/backend.*`, `deploy/k8s/**` or this Jenkinsfile) changed; otherwise log "no backend changes" and stop.
- **Variables to fill in (an `environment` block):** `REGISTRY` (Docker Hub user or org), `IMAGE_NAME=infoveri-backend`, `K8S_NAMESPACE=webapps`, `AWS_REGION=us-east-1`, `EKS_CLUSTER=EKS-1`, `SONAR_PROJECT_KEY=infoveri-backend`. Image tag: `${BUILD_NUMBER}-${GIT_COMMIT.take(7)}`.
- **Stages:** (1) checkout and print what changed; (2) build and test: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo nextest run` (publish JUnit) and `cargo audit` inside `backend/`; (3) SonarQube analysis (version with Rust support) and a quality gate that fails the build; (4) Docker build with `DOCKER_BUILDKIT=1`, `-f deploy/docker/backend.Dockerfile`, context `.`; (5) Trivy scan of the image, fail on HIGH or CRITICAL (allow reviewed exceptions through a `.trivyignore`); (6) push to the registry with Jenkins credentials (`dockerhub-credentials`), tag `latest` only on `main`; (7) deploy to EKS on `main`: `aws eks update-kubeconfig`, set the image tag with Kustomize, `kubectl apply -k deploy/k8s/overlays/prod`, then `kubectl rollout status deployment/infoveri-backend --timeout=300s`, and on failure `kubectl rollout undo` and fail the build; (8) smoke test the health endpoint through the ingress or a port-forward; (9) Slack notification (credentials id `slack-token`) on success, failure and unstable with the build URL and image tag, then clean the workspace and local images.
- **Rules:** `sh` steps (Jenkins runs on Linux); no secrets in the file; use `withCredentials`, never echo them, `set +x` around secret use; `options { timestamps(); disableConcurrentBuilds(); buildDiscarder(logRotator(numToKeepStr: '20')) }` and a pipeline timeout. The Jenkins user is in the `docker` group (never `chmod 777 /var/run/docker.sock`). AWS access for deploys is a scoped IAM role limited to the needed cluster and registry actions, **not** AdministratorAccess, with Kubernetes RBAC limited to the `webapps` namespace. Do not give Jenkins the encryption keys; the Kubernetes Secret is created separately by an administrator.
- **Frontend deployment (manual for now):** write `deploy/scripts/deploy-frontend.sh` that builds the frontend image, pushes it, sets the tag in the prod overlay and applies it, and document it. **Do not create a frontend Jenkinsfile.** In `docs/DEPLOYMENT.md` add a short section "Adding the frontend to CI later".

## Part F: Documentation (`docs/DEPLOYMENT.md`)

Write it for someone who has not seen the project: a text architecture diagram, prerequisites, one-time cluster setup (namespace, Secret from `.env`, ingress controller, certificate), first deployment, normal deployment through Jenkins, manual frontend deployment, rollback, reading logs and metrics (Prometheus and Grafana), common errors and fixes, and a **security checklist**: secrets and keys (including the encryption key backup), IAM scope, security groups and open ports (no public Jenkins, SonarQube or Prometheus ports; restrict to my IP or a VPN), HTTPS everywhere, image scanning, keeping dependencies updated, and cost (scale down or delete the cluster after demos).

## Order of work

1. **Step 0 report.** Continue unless it finds a blocker.
2. **Part A** and **Part B**.
3. **Part C**: build and run both images locally and report.
4. **Part D** with dry-run validation.
5. **Part E**: the backend Jenkinsfile and the frontend deploy script.
6. **Part F**.

After each step: run the relevant checks (`trunk build --release`, `cargo test`, `docker build`, `kubectl kustomize`), show the results, and summarize what changed and what I must do by hand (Jenkins credentials, the ACM certificate, creating the Secret). Stop and ask me if something conflicts with what I described, rather than guessing silently.

## Rules

- Config and deployment files only. Do not change application code or the database, except the small fixes listed in the Step 0 report that I approve.
- **Never open, print, log or commit `D:\Infoveri\.env`**, any key, token or password. Do not put values in scripts, manifests, docs or the chat.
- No `latest` tags for base images or deployments.
- Keep Windows (PowerShell) and Linux (bash) instructions both correct.
- Naming: `infoveri-backend`, `infoveri-frontend`, `infoveri-config`, `infoveri-secrets`, namespace `webapps`.
- If you are unsure about a value (registry name, account ID, certificate ARN, cluster name), use a clearly marked placeholder and list it in a "Fill these in" table at the end of your report.

## Done when

- `trunk build --release` (in `frontend`) and `cargo test` (in `backend`) pass from a clean checkout.
- `docker compose up --build` runs both services and I can log in through the frontend.
- Both images build from the repository root, run as non-root, and pass health checks; the `.dockerignore` files keep secrets and build output out of the images.
- `kubectl kustomize deploy/k8s/overlays/prod` renders valid manifests and the dry-run apply succeeds.
- `deploy/jenkins/Jenkinsfile.backend` runs the full backend flow and triggers only for backend changes.
- The frontend can be deployed with the documented script; no Jenkins stage exists for it.
- No secret or key appears in any tracked file, image or log, and `docs/DEPLOYMENT.md` and the "Fill these in" table let a new person set everything up.
