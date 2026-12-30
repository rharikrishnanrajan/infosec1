use crate::config::{Config, MailMode};
use async_trait::async_trait;
use lettre::message::header::ContentType;
use lettre::message::{Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use std::str::FromStr;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum MailError {
    #[error("invalid email address or header value")]
    InvalidAddress,
    #[error("smtp configuration error")]
    Config,
    #[error("email delivery failed")]
    Send,
}

#[async_trait]
pub trait MailService: Send + Sync {
    async fn send_password_reset(
        &self,
        to_email: &str,
        to_name: &str,
        reset_link: &str,
        expires_minutes: i64,
    ) -> Result<(), MailError>;

    async fn send_invitation(
        &self,
        to_email: &str,
        to_name: &str,
        invited_by_name: &str,
        role_display: &str,
        invite_link: &str,
        expires_hours: i64,
    ) -> Result<(), MailError>;
}

#[derive(Debug, Clone)]
pub struct EmailContent {
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// Strict basic email validation: single `@`, non-empty local and domain parts, a dot in
/// the domain, no whitespace/control characters, bounded length.
pub fn is_valid_email(email: &str) -> bool {
    let email = email.trim();
    if email.is_empty()
        || email.len() > 254
        || email.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    if email.contains(['<', '>', ',', ';', '"', '\\', '\r', '\n']) {
        return false;
    }
    let mut parts = email.split('@');
    let Some(local) = parts.next() else {
        return false;
    };
    let Some(domain) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return false;
    }
    if !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return false;
    }
    if !local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || ".!#$%&'*+/=?^_`{|}~-".contains(c))
    {
        return false;
    }
    if !domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return false;
    }
    true
}

/// Rejects CR/LF and other control characters in names/subjects/header values.
pub fn validate_header_value(value: &str, max_len: usize) -> Result<String, MailError> {
    if value
        .chars()
        .any(|c| c == '\r' || c == '\n' || c.is_control())
        || value.len() > max_len
    {
        return Err(MailError::InvalidAddress);
    }
    Ok(value.to_string())
}

pub fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn html_shell(title: &str, body_html: &str, link: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title></head>
<body style="margin:0;padding:0;background-color:#F6F4EF;color:#16202A;font-family:Arial,Helvetica,sans-serif;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#F6F4EF;padding:24px 12px;">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background-color:#FFFFFF;border:1px solid #D8D2C4;border-radius:4px;">
<tr><td style="padding:24px 28px;border-bottom:1px solid #D8D2C4;font-family:Georgia,'Times New Roman',serif;font-size:22px;font-weight:700;color:#16202A;">Infosec</td></tr>
<tr><td style="padding:24px 28px;font-size:15px;line-height:1.55;color:#16202A;">{body}</td></tr>
<tr><td style="padding:16px 28px;border-top:1px solid #D8D2C4;font-size:12px;color:#55606B;">This is an automated message. Do not reply.</td></tr>
</table>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;"><tr><td style="padding:12px 4px;font-size:12px;color:#55606B;word-break:break-all;">If the button does not work, copy this link into your browser:<br><a href="{link}" style="color:#0B5D57;">{link}</a></td></tr></table>
</td></tr>
</table>
</body>
</html>"#,
        title = escape_html(title),
        body = body_html,
        link = escape_html(link)
    )
}

pub fn password_reset_email(
    to_name: &str,
    reset_link: &str,
    expires_minutes: i64,
) -> Result<EmailContent, MailError> {
    let name = validate_header_value(to_name, 200)?;
    let link = validate_header_value(reset_link, 2048)?;
    let safe_name = escape_html(&name);
    let safe_link = escape_html(&link);
    let subject = "Reset your Infosec password".to_string();
    let minutes = if expires_minutes == 1 {
        "1 minute".to_string()
    } else {
        format!("{expires_minutes} minutes")
    };
    let text = format!(
        "Hello {name},\n\nWe received a request to reset your Infosec password.\n\nOpen this link to choose a new password (valid for {minutes}):\n{link}\n\nIf you did not request this, you can ignore this email; your password will not change.\nNever share this link with anyone.\n\nThis is an automated message. Do not reply.\n"
    );
    let body_html = format!(
        r#"<p style="margin:0 0 16px;">Hello {safe_name},</p>
<p style="margin:0 0 16px;">We received a request to reset your Infosec password.</p>
<p style="margin:0 0 20px;">This link is valid for {minutes}. Never share it with anyone.</p>
<p style="margin:0 0 20px;"><a href="{safe_link}" style="display:inline-block;background-color:#0B5D57;color:#FFFFFF;text-decoration:none;padding:12px 20px;border-radius:4px;font-weight:600;">Reset password</a></p>
<p style="margin:0 0 16px;color:#55606B;font-size:13px;word-break:break-all;">{safe_link}</p>
<p style="margin:0;color:#55606B;font-size:13px;">If you did not request this, you can ignore this email; your password will not change.</p>"#
    );
    let html = html_shell(&subject, &body_html, &link);
    Ok(EmailContent {
        subject,
        text,
        html,
    })
}

pub fn invitation_email(
    to_name: &str,
    invited_by_name: &str,
    role_display: &str,
    invite_link: &str,
    expires_hours: i64,
) -> Result<EmailContent, MailError> {
    let name = validate_header_value(to_name, 200)?;
    let inviter = validate_header_value(invited_by_name, 200)?;
    let role = validate_header_value(role_display, 80)?;
    let link = validate_header_value(invite_link, 2048)?;
    let safe_name = escape_html(&name);
    let safe_inviter = escape_html(&inviter);
    let safe_role = escape_html(&role);
    let safe_link = escape_html(&link);
    let subject = "You have been invited to Infosec".to_string();
    let hours = if expires_hours == 1 {
        "1 hour".to_string()
    } else {
        format!("{expires_hours} hours")
    };
    let text = format!(
        "Hello {name},\n\n{inviter} invited you to join Infosec as {role}.\n\nSet your password using this link (valid for {hours}):\n{link}\n\nThis invitation is personal; please do not forward it.\nAt your first sign-in you will be asked to accept the Terms and Conditions and the Privacy Policy.\n\nThis is an automated message. Do not reply.\n"
    );
    let body_html = format!(
        r#"<p style="margin:0 0 16px;">Hello {safe_name},</p>
<p style="margin:0 0 16px;"><strong>{safe_inviter}</strong> invited you to join Infosec as <strong>{safe_role}</strong>.</p>
<p style="margin:0 0 20px;">Set your password using the button below. This link is valid for {hours} and can be used once.</p>
<p style="margin:0 0 20px;"><a href="{safe_link}" style="display:inline-block;background-color:#0B5D57;color:#FFFFFF;text-decoration:none;padding:12px 20px;border-radius:4px;font-weight:600;">Set your password</a></p>
<p style="margin:0 0 16px;color:#55606B;font-size:13px;word-break:break-all;">{safe_link}</p>
<p style="margin:0 0 12px;color:#55606B;font-size:13px;">This invitation is personal; please do not forward it.</p>
<p style="margin:0;color:#55606B;font-size:13px;">At your first sign-in you will be asked to accept the Terms and Conditions and the Privacy Policy.</p>"#
    );
    let html = html_shell(&subject, &body_html, &link);
    Ok(EmailContent {
        subject,
        text,
        html,
    })
}

pub struct LogMailService;

#[async_trait]
impl MailService for LogMailService {
    async fn send_password_reset(
        &self,
        _to_email: &str,
        to_name: &str,
        reset_link: &str,
        expires_minutes: i64,
    ) -> Result<(), MailError> {
        let _ = password_reset_email(to_name, reset_link, expires_minutes)?;
        tracing::warn!(
            mail_mode = "log",
            link = %reset_link,
            "development mail mode: password reset link NOT emailed"
        );
        Ok(())
    }

    async fn send_invitation(
        &self,
        _to_email: &str,
        to_name: &str,
        invited_by_name: &str,
        role_display: &str,
        invite_link: &str,
        expires_hours: i64,
    ) -> Result<(), MailError> {
        let _ = invitation_email(
            to_name,
            invited_by_name,
            role_display,
            invite_link,
            expires_hours,
        )?;
        tracing::warn!(
            mail_mode = "log",
            link = %invite_link,
            "development mail mode: invitation link NOT emailed"
        );
        Ok(())
    }
}

pub struct SmtpMailService {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    reply_to: Option<Mailbox>,
}

impl SmtpMailService {
    pub fn from_config(config: &Config) -> Result<Self, MailError> {
        let host = config.smtp_host.clone().ok_or(MailError::Config)?;
        let port = config.smtp_port.ok_or(MailError::Config)?;
        let username = config.smtp_username.clone().ok_or(MailError::Config)?;
        let password = config.smtp_password.clone().ok_or(MailError::Config)?;
        let from_raw = config.mail_from.clone().ok_or(MailError::Config)?;
        let from = parse_mailbox(&from_raw)?;
        let reply_to = match &config.mail_reply_to {
            Some(raw) => Some(parse_mailbox(raw)?),
            None => None,
        };
        let builder = if port == 465 {
            AsyncSmtpTransport::<Tokio1Executor>::relay(&host).map_err(|_| MailError::Config)?
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host)
                .map_err(|_| MailError::Config)?
        };
        let transport = builder
            .port(port)
            .credentials(Credentials::new(username, password))
            .timeout(Some(Duration::from_secs(10)))
            .build();
        Ok(Self {
            transport,
            from,
            reply_to,
        })
    }

    async fn send_content(
        &self,
        to_email: &str,
        to_name: &str,
        content: EmailContent,
    ) -> Result<(), MailError> {
        if !is_valid_email(to_email) {
            return Err(MailError::InvalidAddress);
        }
        let name = validate_header_value(to_name, 200)?;
        let subject = validate_header_value(&content.subject, 200)?;
        let to_address =
            Address::from_str(to_email.trim()).map_err(|_| MailError::InvalidAddress)?;
        let to = Mailbox::new(
            if name.trim().is_empty() {
                None
            } else {
                Some(name)
            },
            to_address,
        );
        let mut builder = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(subject);
        if let Some(reply) = &self.reply_to {
            builder = builder.reply_to(reply.clone());
        }
        let email = builder
            .multipart(
                MultiPart::alternative()
                    .singlepart(
                        SinglePart::builder()
                            .header(ContentType::TEXT_PLAIN)
                            .body(content.text),
                    )
                    .singlepart(
                        SinglePart::builder()
                            .header(ContentType::TEXT_HTML)
                            .body(content.html),
                    ),
            )
            .map_err(|_| MailError::InvalidAddress)?;
        self.transport
            .send(email)
            .await
            .map_err(|_| MailError::Send)?;
        Ok(())
    }
}

fn parse_mailbox(raw: &str) -> Result<Mailbox, MailError> {
    let raw = raw.trim();
    if raw
        .chars()
        .any(|c| c == '\r' || c == '\n' || c.is_control())
    {
        return Err(MailError::InvalidAddress);
    }
    // Support "Display Name <address>" and plain "address".
    if let Some(start) = raw.rfind('<') {
        if let Some(end) = raw[start..].find('>') {
            let end = start + end;
            let addr = raw[start + 1..end].trim();
            let name = raw[..start].trim().trim_matches('"').to_string();
            if !is_valid_email(addr) {
                return Err(MailError::InvalidAddress);
            }
            let address = Address::from_str(addr).map_err(|_| MailError::InvalidAddress)?;
            return Ok(Mailbox::new(
                if name.is_empty() { None } else { Some(name) },
                address,
            ));
        }
    }
    if !is_valid_email(raw) {
        return Err(MailError::InvalidAddress);
    }
    let address = Address::from_str(raw).map_err(|_| MailError::InvalidAddress)?;
    Ok(Mailbox::new(None, address))
}

#[async_trait]
impl MailService for SmtpMailService {
    async fn send_password_reset(
        &self,
        to_email: &str,
        to_name: &str,
        reset_link: &str,
        expires_minutes: i64,
    ) -> Result<(), MailError> {
        let content = password_reset_email(to_name, reset_link, expires_minutes)?;
        self.send_content(to_email, to_name, content).await
    }

    async fn send_invitation(
        &self,
        to_email: &str,
        to_name: &str,
        invited_by_name: &str,
        role_display: &str,
        invite_link: &str,
        expires_hours: i64,
    ) -> Result<(), MailError> {
        let content = invitation_email(
            to_name,
            invited_by_name,
            role_display,
            invite_link,
            expires_hours,
        )?;
        self.send_content(to_email, to_name, content).await
    }
}

pub fn build_mail_service(config: &Config) -> Result<Box<dyn MailService>, MailError> {
    match config.mail_mode {
        MailMode::Log => Ok(Box::new(LogMailService)),
        MailMode::Smtp => Ok(Box::new(SmtpMailService::from_config(config)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_email_content_and_escaping() {
        let content = password_reset_email(
            "<script>alert(1)</script>",
            "https://app.example/reset-password?token=abc",
            30,
        )
        .unwrap();
        assert_eq!(content.subject, "Reset your Infosec password");
        assert!(content.text.contains("valid for 30 minutes"));
        assert!(content.text.contains("token=abc"));
        assert!(!content.html.contains("<script>"));
        assert!(content.html.contains("&lt;script&gt;"));
        assert!(content
            .html
            .contains("https://app.example/reset-password?token=abc"));
        assert!(content
            .html
            .contains("This is an automated message. Do not reply."));
        assert!(content
            .text
            .contains("This is an automated message. Do not reply."));
    }

    #[test]
    fn invitation_email_content_and_escaping() {
        let content = invitation_email(
            "Jane <b>Doe</b>",
            "Admin & Co",
            "Prosecutor",
            "https://app.example/reset-password?token=xyz",
            72,
        )
        .unwrap();
        assert_eq!(content.subject, "You have been invited to Infosec");
        assert!(content.text.contains("valid for 72 hours"));
        assert!(content.html.contains("Jane &lt;b&gt;Doe&lt;/b&gt;"));
        assert!(content.html.contains("Admin &amp; Co"));
        assert!(content.html.contains("Set your password"));
    }

    #[test]
    fn crlf_injection_is_rejected() {
        assert!(password_reset_email("Bob\r\nBcc: evil@example.com", "https://x/y", 30).is_err());
        assert!(invitation_email(
            "Bob",
            "Admin\nCc: evil@example.com",
            "Prosecutor",
            "https://x/y",
            72
        )
        .is_err());
        assert!(password_reset_email("Bob", "https://x/y\r\nX-Evil: 1", 30).is_err());
        assert!(!is_valid_email("a@b.com\r\nBcc: x@y.com"));
        assert!(!is_valid_email("bad email@example.com"));
        assert!(is_valid_email("harikrishnan290604@gmail.com"));
    }

    #[test]
    fn html_escape_handles_all_specials() {
        assert_eq!(escape_html("<&>\"'"), "&lt;&amp;&gt;&quot;&#39;");
    }
}
