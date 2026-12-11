//! MIME parsing (`mail-parser`), outbound MIME building (`mail-builder`),
//! and HTML XSS sanitization (`ammonia`).

use mail_builder::MessageBuilder;
use mail_parser::MessageParser;

pub struct ParsedEmail {
    pub subject: String,
    pub from_name: String,
    pub from_address: String,
    pub text_plain: String,
    pub html_safe: String,
}

pub fn sanitize_html(raw_html: &str) -> String {
    ammonia::clean(raw_html)
}

pub fn parse_raw_mime(raw: &[u8]) -> Option<ParsedEmail> {
    let msg = MessageParser::default().parse(raw)?;
    let subject = msg.subject().unwrap_or("(无主题)").to_string();
    let (from_name, from_address) = msg
        .from()
        .and_then(|a| a.first())
        .map(|addr| {
            let email = addr.address().unwrap_or("unknown@nerdmail.local").to_string();
            let name = addr.name().map(|s| s.to_string()).unwrap_or_else(|| email.clone());
            (name, email)
        })
        .unwrap_or_else(|| ("Unknown".into(), "unknown@nerdmail.local".into()));

    let text_plain = msg.body_text(0).map(|s| s.into_owned()).unwrap_or_default();
    let html_safe = msg
        .body_html(0)
        .map(|h| sanitize_html(h.as_ref()))
        .unwrap_or_default();

    Some(ParsedEmail {
        subject,
        from_name,
        from_address,
        text_plain,
        html_safe,
    })
}

pub fn build_outbound_mime(
    from_name: &str,
    from_address: &str,
    to: &[String],
    cc: &[String],
    subject: &str,
    body: &str,
) -> Result<String, String> {
    let mut builder = MessageBuilder::new()
        .from((from_name, from_address))
        .subject(subject)
        .text_body(body);

    for addr in to {
        builder = builder.to(addr.as_str());
    }
    for addr in cc {
        builder = builder.cc(addr.as_str());
    }

    builder.write_to_string().map_err(|e| e.to_string())
}
