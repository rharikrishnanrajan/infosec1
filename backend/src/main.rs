use axum::{body::Bytes, extract::{DefaultBodyLimit, Path, Query, State}, http::{HeaderMap, StatusCode},
    routing::{get, post}, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone)]
struct App { db: PgPool, http: reqwest::Client, url: String, key: String }
type Res<T> = Result<T, (StatusCode, String)>;

fn fail<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    eprintln!("error: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "Server error".into())
}
fn deny(code: StatusCode, msg: &str) -> (StatusCode, String) { (code, msg.into()) }

/// Ask Supabase Auth who owns this token.
async fn user(app: &App, h: &HeaderMap) -> Res<Uuid> {
    let bad = || deny(StatusCode::UNAUTHORIZED, "Please sign in again");
    let auth = h.get("authorization").and_then(|v| v.to_str().ok()).ok_or_else(bad)?;
    let r = app.http.get(format!("{}/auth/v1/user", app.url))
        .header("apikey", &app.key).header("authorization", auth).send().await.map_err(fail)?;
    if !r.status().is_success() { return Err(bad()); }
    let v: Value = r.json().await.map_err(fail)?;
    v["id"].as_str().and_then(|s| s.parse().ok()).ok_or_else(bad)
}

#[derive(Deserialize)]
struct Login { email: String, password: String }
async fn login(State(app): State<App>, Json(l): Json<Login>) -> Res<Json<Value>> {
    let r = app.http.post(format!("{}/auth/v1/token?grant_type=password", app.url))
        .header("apikey", &app.key).json(&json!({"email": l.email, "password": l.password}))
        .send().await.map_err(fail)?;
    if !r.status().is_success() { return Err(deny(StatusCode::UNAUTHORIZED, "Wrong email or password")); }
    let v: Value = r.json().await.map_err(fail)?;
    Ok(Json(json!({"token": v["access_token"]})))
}

#[derive(Serialize, sqlx::FromRow)]
struct Doc { id: Uuid, case_number: String, title: String, doc_type: String,
    version_no: i32, filename: String, sha256: String }
#[derive(Deserialize)]
struct Search { #[serde(default)] q: String }

async fn search(State(app): State<App>, h: HeaderMap, Query(s): Query<Search>) -> Res<Json<Vec<Doc>>> {
    let uid = user(&app, &h).await?;
    let docs = sqlx::query_as::<_, Doc>(
        "select d.id, c.case_number, d.title, d.doc_type, v.version_no, v.filename, v.sha256
         from documents d join cases c on c.id=d.case_id
         join case_members m on m.case_id=c.id and m.user_id=$1
         join lateral (select * from document_versions where document_id=d.id
                       order by version_no desc limit 1) v on true
         where concat_ws(' ', c.case_number, d.title, d.doc_type) ilike '%'||$2||'%'
         order by v.uploaded_at desc limit 100")
        .bind(uid).bind(s.q).fetch_all(&app.db).await.map_err(fail)?;
    Ok(Json(docs))
}

#[derive(Deserialize)]
struct Upload { case: String, title: String, doc_type: String, filename: String, document_id: Option<Uuid> }

async fn upload(State(app): State<App>, h: HeaderMap, Query(u): Query<Upload>, body: Bytes) -> Res<StatusCode> {
    let uid = user(&app, &h).await?;
    if body.is_empty() { return Err(deny(StatusCode::BAD_REQUEST, "The file is empty")); }
    // A new version takes its case from the existing document, never from the form.
    let case_id: Uuid = sqlx::query_scalar(
        "select c.id from cases c join case_members m on m.case_id=c.id
         left join documents d on d.case_id=c.id and d.id=$3
         where m.user_id=$1 and m.role='editor'
         and (($3::uuid is null and c.case_number=$2) or d.id=$3) limit 1")
        .bind(uid).bind(&u.case).bind(u.document_id)
        .fetch_optional(&app.db).await.map_err(fail)?
        .ok_or_else(|| deny(StatusCode::FORBIDDEN, "You cannot upload to this case"))?;

    let hash = format!("{:x}", Sha256::digest(&body));
    let size = body.len() as i64;
    let path = format!("{case_id}/{}", Uuid::new_v4());
    app.http.post(format!("{}/storage/v1/object/evidence/{path}", app.url))
        .header("apikey", &app.key).bearer_auth(&app.key)
        .header("content-type", "application/octet-stream").body(body)
        .send().await.and_then(|r| r.error_for_status()).map_err(fail)?;

    let mut tx = app.db.begin().await.map_err(fail)?;
    let id = match u.document_id {
        Some(id) => {
            sqlx::query("select 1 from documents where id=$1 for update")
                .bind(id).execute(&mut *tx).await.map_err(fail)?;
            id
        }
        None => sqlx::query_scalar("insert into documents(case_id,title,doc_type) values($1,$2,$3) returning id")
            .bind(case_id).bind(&u.title).bind(&u.doc_type).fetch_one(&mut *tx).await.map_err(fail)?,
    };
    sqlx::query("insert into document_versions(document_id,version_no,filename,storage_path,sha256,size,uploaded_by)
        select $1, coalesce(max(version_no),0)+1, $2,$3,$4,$5,$6 from document_versions where document_id=$1")
        .bind(id).bind(&u.filename).bind(&path).bind(&hash).bind(size).bind(uid)
        .execute(&mut *tx).await.map_err(fail)?;
    audit(&mut *tx, uid, "upload", id, &hash).await?;
    tx.commit().await.map_err(fail)?;
    Ok(StatusCode::CREATED)
}

async fn audit<'e>(db: impl sqlx::PgExecutor<'e>, uid: Uuid, action: &str, doc: Uuid, detail: &str) -> Res<()> {
    sqlx::query("insert into audit_log(user_id,action,document_id,detail) values($1,$2,$3,$4)")
        .bind(uid).bind(action).bind(doc).bind(detail).execute(db).await.map_err(fail)?;
    Ok(())
}

async fn download(State(app): State<App>, h: HeaderMap, Path(id): Path<Uuid>) -> Res<Bytes> {
    let uid = user(&app, &h).await?;
    let (path, expected): (String, String) = sqlx::query_as(
        "select v.storage_path, v.sha256 from document_versions v
         join documents d on d.id=v.document_id
         join case_members m on m.case_id=d.case_id and m.user_id=$1
         where d.id=$2 order by v.version_no desc limit 1")
        .bind(uid).bind(id).fetch_optional(&app.db).await.map_err(fail)?
        .ok_or_else(|| deny(StatusCode::NOT_FOUND, "Document not found"))?;
    let data = app.http.get(format!("{}/storage/v1/object/evidence/{path}", app.url))
        .header("apikey", &app.key).bearer_auth(&app.key)
        .send().await.and_then(|r| r.error_for_status()).map_err(fail)?
        .bytes().await.map_err(fail)?;
    if format!("{:x}", Sha256::digest(&data)) != expected {
        audit(&app.db, uid, "integrity_failure", id, &expected).await?;
        return Err(deny(StatusCode::CONFLICT, "Integrity check failed: the stored file was altered"));
    }
    audit(&app.db, uid, "download", id, &expected).await?;
    Ok(data)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    let env = |k: &str| std::env::var(k).map_err(|_| format!("{k} is not set"));
    let app = App { db: PgPool::connect(&env("DATABASE_URL")?).await?, http: reqwest::Client::new(),
        url: env("SUPABASE_URL")?, key: env("SUPABASE_SECRET_KEY")? };
    let router = Router::new()
        .route("/api/login", post(login))
        .route("/api/documents", get(search).post(upload))
        .route("/api/documents/{id}/download", get(download))
        .layer(DefaultBodyLimit::max(25 * 1024 * 1024))
        .with_state(app);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, router).await?;
    Ok(())
}
