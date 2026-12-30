use sqlx::PgPool;

/// Runs schema probes against every table and enum used by the application. If the database
/// was created from a different schema than the one expected by the queries in this crate,
/// startup fails with a clear error instead of failing later on the first user request.
pub async fn verify_database_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    let probes: [&str; 14] = [
        "select id, name, created_at from departments limit 0",
        "select id, email, password_hash, full_name, badge_id, role, department_id, status, \
                two_factor_enabled, signing_public_key, key_fingerprint, failed_login_count, \
                locked_until, last_login_at, created_at, updated_at from users limit 0",
        "select id, name, applies_to, retention_years, keep_until_case_closed, created_at \
         from retention_policies limit 0",
        "select id, case_number, title, description, classification, status, lead_officer_id, \
                created_by, created_at, updated_at, closed_at from cases limit 0",
        "select case_id, user_id, access, added_by, added_at from case_members limit 0",
        "select id, case_id, doc_type, title, classification, tags, extracted_text, approval_status, \
                retention_policy_id, current_version_id, created_by, created_at, updated_at \
         from documents limit 0",
        "select id, document_id, version_no, storage_path, file_name, mime_type, size_bytes, \
                sha256, signature, signed_by, signed_at, uploaded_by, uploaded_at \
         from document_versions limit 0",
        "select id, document_id, shared_with, shared_by, access, expires_at, revoked_at, created_at \
         from document_shares limit 0",
        "select id, document_id, user_id, body, created_at from document_comments limit 0",
        "select id, document_id, version_id, requested_by, reviewer_id, status, comment, \
                requested_at, decided_at from approvals limit 0",
        "select id, document_id, reason, placed_by, placed_at, released_by, released_at \
         from legal_holds limit 0",
        "select id, user_id, type, message, document_id, read_at, created_at from notifications limit 0",
        "select id, user_id, token_hash, expires_at, used_at, created_at \
         from password_reset_tokens limit 0",
        "select id, occurred_at, user_id, user_email, action, entity_type, entity_id, case_id, \
                details, host(ip_address) as ip_address, prev_hash, row_hash from audit_log limit 0",
    ];
    for probe in probes {
        sqlx::query(probe).execute(pool).await?;
    }
    // Also verify the audit hash-chain function and the full-text search function exist and
    // are callable by the backend role.
    let _: (bool, Option<i64>) =
        sqlx::query_as("select is_valid, first_broken_id from public.verify_audit_chain()")
            .fetch_one(pool)
            .await?;
    sqlx::query(
        "select doc_search('probe', array['probe']::text[], 'probe') \
         from (select 1) as probe_row where false",
    )
    .execute(pool)
    .await?;
    Ok(())
}
