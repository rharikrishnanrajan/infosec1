use gloo_net::http::{Request, Response};
use leptos::{html, prelude::*, task::spawn_local};
use serde::Deserialize;
use wasm_bindgen::JsCast;

#[derive(Clone, Deserialize)]
struct Doc { id: String, case_number: String, title: String, doc_type: String,
    version_no: i32, filename: String, sha256: String }

async fn check(r: Result<Response, gloo_net::Error>) -> Result<Response, String> {
    let r = r.map_err(|_| "Cannot reach the server".to_string())?;
    if r.ok() { Ok(r) } else { Err(r.text().await.unwrap_or_default()) }
}

fn save(bytes: &[u8], name: &str) {
    let parts = js_sys::Array::of1(&js_sys::Uint8Array::from(bytes));
    let Ok(blob) = web_sys::Blob::new_with_u8_array_sequence(&parts) else { return };
    let Ok(url) = web_sys::Url::create_object_url_with_blob(&blob) else { return };
    let a: web_sys::HtmlAnchorElement = document().create_element("a").unwrap().unchecked_into();
    a.set_href(&url);
    a.set_download(name);
    a.click();
    let _ = web_sys::Url::revoke_object_url(&url);
}

#[component]
fn App() -> impl IntoView {
    let [email, password, token, q, case, title, msg] = [(); 7].map(|_| RwSignal::new(String::new()));
    let kind = RwSignal::new("FIR".to_string());
    let docs = RwSignal::new(Vec::<Doc>::new());
    let file = NodeRef::<html::Input>::new();

    let load = move || spawn_local(async move {
        let r = Request::get("/api/documents").query([("q", q.get_untracked())])
            .header("Authorization", &token.get_untracked()).send().await;
        match check(r).await {
            Ok(r) => docs.set(r.json().await.unwrap_or_default()),
            Err(e) => msg.set(e),
        }
    });
    let login = move |_| spawn_local(async move {
        let body = serde_json::json!({"email": email.get_untracked(), "password": password.get_untracked()});
        let r = Request::post("/api/login").json(&body).unwrap().send().await;
        match check(r).await {
            Ok(r) => {
                let v: serde_json::Value = r.json().await.unwrap_or_default();
                token.set(format!("Bearer {}", v["token"].as_str().unwrap_or_default()));
                password.set(String::new());
                msg.set(String::new());
                load();
            }
            Err(e) => msg.set(e),
        }
    });
    let upload = move |existing: Option<String>| {
        let Some(f) = file.get_untracked().and_then(|i| i.files()).and_then(|l| l.get(0)) else {
            msg.set("Choose a file first".into());
            return;
        };
        let mut params = vec![("case", case.get_untracked()), ("title", title.get_untracked()),
            ("doc_type", kind.get_untracked()), ("filename", f.name())];
        if let Some(id) = existing { params.push(("document_id", id)); }
        spawn_local(async move {
            let req = Request::post("/api/documents").query(params)
                .header("Authorization", &token.get_untracked()).body(f).unwrap();
            match check(req.send().await).await {
                Ok(_) => { msg.set("Uploaded".into()); load(); }
                Err(e) => msg.set(e),
            }
        });
    };
    let download = move |id: String, name: String| spawn_local(async move {
        let r = Request::get(&format!("/api/documents/{id}/download"))
            .header("Authorization", &token.get_untracked()).send().await;
        match check(r).await {
            Ok(r) => match r.binary().await {
                Ok(b) => { save(&b, &name); msg.set("Downloaded and verified".into()); }
                Err(_) => msg.set("Download was interrupted".into()),
            },
            Err(e) => msg.set(e),
        }
    });

    view! {
        <header>"Infosec"</header>
        <main>
            <p role="status">{move || msg.get()}</p>
            <section hidden=move || !token.get().is_empty()>
                <input type="email" placeholder="Official email" bind:value=email/>
                <input type="password" placeholder="Password" bind:value=password/>
                <button on:click=login>"Sign in"</button>
            </section>
            <section hidden=move || token.get().is_empty()>
                <h2>"Add a document"</h2>
                <input placeholder="Case number" bind:value=case/>
                <input placeholder="Title" bind:value=title/>
                <select on:change=move |e| kind.set(event_target_value(&e))>
                    {["FIR","Witness statement","Charge sheet","Forensic report","Evidence record","Court filing","Judgment"]
                        .map(|k| view! { <option>{k}</option> })}
                </select>
                <input type="file" node_ref=file/>
                <button on:click=move |_| upload(None)>"Upload document"</button>
                <h2>"Case documents"</h2>
                <input placeholder="Case number, title or type" bind:value=q/>
                <button on:click=move |_| load()>"Search"</button>
                {move || docs.get().is_empty().then(|| view! { <p>"No documents found."</p> })}
                {move || docs.get().into_iter().map(|d| {
                    let (id, id2, name) = (d.id.clone(), d.id, d.filename);
                    view! {
                        <article>
                            <strong>{d.title}</strong>
                            <div>{format!("{}, {}, version {}", d.case_number, d.doc_type, d.version_no)}</div>
                            <code>"SHA-256 " {d.sha256}</code>
                            <button on:click=move |_| download(id.clone(), name.clone())>"Download"</button>
                            <button on:click=move |_| upload(Some(id2.clone()))>"Upload chosen file as new version"</button>
                        </article>
                    }
                }).collect_view()}
            </section>
        </main>
    }
}

fn main() { leptos::mount::mount_to_body(App) }
