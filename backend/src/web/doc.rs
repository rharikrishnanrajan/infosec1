use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

pub struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearerAuth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "Paste the JWT returned by POST /api/auth/login (without the 'Bearer ' prefix).",
                    ))
                    .build(),
            ),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Infosec API",
        version = "1.0.0",
        description = "Secure legal and investigation document management backend. All endpoints except the public auth, legal and health endpoints require a bearer JWT, and most require the current Terms and Privacy versions to be accepted."
    ),
    modifiers(&SecurityAddon),
    tags(
        (name = "Auth", description = "Sign-in, password reset, current user"),
        (name = "Legal", description = "Terms and privacy acceptance"),
        (name = "Cases", description = "Cases and case team"),
        (name = "Documents", description = "Encrypted documents, versions, signatures"),
        (name = "Shares", description = "Document shares"),
        (name = "Approvals", description = "Document approvals"),
        (name = "Governance", description = "Legal holds and retention"),
        (name = "Search and reports", description = "Search, audit, notifications, dashboard")
    )
)]
pub struct ApiDoc;
