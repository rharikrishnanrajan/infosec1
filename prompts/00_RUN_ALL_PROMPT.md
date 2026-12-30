# Master prompt: build Infosec

You are building **Infosec**, a secure document management system for legal and investigation records, in the workspace `D:\infosec`. Backend: Rust (Axum, SQLx). Frontend: Rust (Leptos, Trunk). Database and storage: Supabase project `cobiuuizvfloffsapjeq`.

## Before writing code
1. Read `README.md`, every file in `prompts/`, `docs/API_CONTRACT.md`, `docs/DESIGN.md` and `legal/`.
2. If any of these is missing, list it and stop. Do not invent its contents.
3. Where those documents say "Infoveri", treat it as "Infosec". Do not edit them.
4. Check the tools: `rustc`, `cargo`, the `wasm32-unknown-unknown` target, `trunk`, and Docker (needed only for phase 4). Report what is missing and ask before installing.
5. Ask me to confirm that I have run `sql/infosec_supabase.sql` and filled in `.env`.
6. Show a short plan and wait for my approval.

## Phases, in this order
1. `prompts/01_BACKEND_PROMPT.md` in `backend/`
2. `prompts/02_FRONTEND_PROMPT.md` in `frontend/`
3. `prompts/05_EMAIL_SMTP_PROMPT.md` (finishes and tests the email flows)
4. `prompts/03_DEPLOYMENT_PROMPT.md` in `deploy/`
5. `prompts/04_SECURITY_HARDENING_PROMPT.md`

## Rules
- Follow each prompt's own steps and stop points.
- After each phase, run its checks, report what passed, what failed and what you assumed, then wait for me to say "continue".
- Never say something works unless you ran it.
- Never open, print or commit `.env` or any secret.
- Do not change the database schema, the API contract or the legal texts without my approval.
- If two instructions conflict, stop and ask.
- Keep progress in `PROGRESS.md`. At the start of a new session, read it and resume from there.
