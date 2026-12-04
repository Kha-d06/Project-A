//! `qalaa://safepay?url=https://…` links. The browser extension opens one
//! when the person asks to continue on a payment page in SafePay; the
//! operating system starts `qalaa-tray --open-url <link>`.
//!
//! The link is untrusted input from any web page the person visits, so it is
//! parsed with a URL parser and checked before anything is sent on: exactly
//! the scheme, the route and one `url` parameter, an https address without a
//! user name or password, and a bounded length. Nothing in it is ever run or
//! passed to a shell. The background service checks the address again
//! (`safepay.launch`).

use url::Url;

/// The longest link accepted, and the longest address inside it.
pub const MAX_LINK: usize = 4096;
pub const MAX_TARGET: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    TooLong,
    NotAUrl,
    WrongScheme,
    UnknownRoute,
    BadParameters,
    NotHttps,
    HasCredentials,
}

impl LinkError {
    /// Plain words for the person (EN only; the tray shows them in a notice).
    pub fn reason(&self) -> &'static str {
        match self {
            LinkError::TooLong => "The link is too long.",
            LinkError::NotAUrl => "That isn't a valid link.",
            LinkError::WrongScheme | LinkError::UnknownRoute => "Qalaa doesn't open that kind of link.",
            LinkError::BadParameters => "The link has missing or extra parts.",
            LinkError::NotHttps => "SafePay opens secure (https) pages only.",
            LinkError::HasCredentials => "The link contains a user name or password.",
        }
    }
}

/// The https address to open in SafePay, or why the link was refused.
pub fn safepay_target(link: &str) -> Result<String, LinkError> {
    if link.len() > MAX_LINK {
        return Err(LinkError::TooLong);
    }
    if link.chars().any(char::is_control) {
        return Err(LinkError::NotAUrl);
    }
    let parsed = Url::parse(link).map_err(|_| LinkError::NotAUrl)?;
    if parsed.scheme() != "qalaa" {
        return Err(LinkError::WrongScheme);
    }
    // qalaa://safepay?url=… : the route is the host; no path, user, port or fragment.
    if !parsed.host_str().is_some_and(|h| h.eq_ignore_ascii_case("safepay"))
        || !(parsed.path().is_empty() || parsed.path() == "/")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.fragment().is_some()
    {
        return Err(LinkError::UnknownRoute);
    }
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    let [(key, value)] = pairs.as_slice() else {
        return Err(LinkError::BadParameters);
    };
    if key != "url" || value.is_empty() {
        return Err(LinkError::BadParameters);
    }
    if value.len() > MAX_TARGET {
        return Err(LinkError::TooLong);
    }
    let target = Url::parse(value).map_err(|_| LinkError::NotAUrl)?;
    if target.scheme() != "https" {
        return Err(LinkError::NotHttps);
    }
    if !target.username().is_empty() || target.password().is_some() {
        return Err(LinkError::HasCredentials);
    }
    if target.host_str().is_none_or(str::is_empty) {
        return Err(LinkError::NotAUrl);
    }
    Ok(target.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_what_the_extension_sends() {
        // apps/extension/src/lib/safepay.ts: qalaa://safepay?url=<encodeURIComponent(https url)>
        let link = "qalaa://safepay?url=https%3A%2F%2Fbank.example%2Flogin%3Fnext%3D%2Fpay%26x%3D1";
        assert_eq!(safepay_target(link).as_deref(), Ok("https://bank.example/login?next=/pay&x=1"));
        assert_eq!(
            safepay_target("qalaa://safepay/?url=https://shop.example/").as_deref(),
            Ok("https://shop.example/")
        );
        assert_eq!(
            safepay_target("QALAA://SAFEPAY?url=https://shop.example/").as_deref(),
            Ok("https://shop.example/"),
            "scheme and host are case-insensitive"
        );
    }

    #[test]
    fn refuses_everything_else() {
        let cases: &[(&str, LinkError)] = &[
            ("https://safepay?url=https://a.example/", LinkError::WrongScheme),
            ("qalaa://vault?url=https://a.example/", LinkError::UnknownRoute),
            ("qalaa://safepay/run?url=https://a.example/", LinkError::UnknownRoute),
            ("qalaa://user:pw@safepay?url=https://a.example/", LinkError::UnknownRoute),
            ("qalaa://safepay:8080?url=https://a.example/", LinkError::UnknownRoute),
            ("qalaa://safepay?url=https://a.example/#frag", LinkError::UnknownRoute),
            ("qalaa://safepay", LinkError::BadParameters),
            ("qalaa://safepay?url=", LinkError::BadParameters),
            (
                "qalaa://safepay?url=https://a.example/&url=https://b.example/",
                LinkError::BadParameters,
            ),
            ("qalaa://safepay?url=https://a.example/&cmd=calc", LinkError::BadParameters),
            ("qalaa://safepay?target=https://a.example/", LinkError::BadParameters),
            ("qalaa://safepay?url=http://a.example/", LinkError::NotHttps),
            ("qalaa://safepay?url=file:///etc/passwd", LinkError::NotHttps),
            ("qalaa://safepay?url=javascript:alert(1)", LinkError::NotHttps),
            ("qalaa://safepay?url=data:text/html,hi", LinkError::NotHttps),
            ("qalaa://safepay?url=https://me:secret@bank.example/", LinkError::HasCredentials),
            ("qalaa://safepay?url=not a url", LinkError::NotAUrl),
            ("qalaa://safepay?url=https://a.example/\n--flag", LinkError::NotAUrl),
            ("not a link at all", LinkError::NotAUrl),
            ("", LinkError::NotAUrl),
        ];
        for (link, want) in cases {
            assert_eq!(safepay_target(link).as_ref(), Err(want), "{link}");
            assert!(!want.reason().is_empty());
        }
    }

    #[test]
    fn refuses_oversized_links() {
        let long = format!("qalaa://safepay?url=https://a.example/{}", "a".repeat(MAX_TARGET));
        assert_eq!(safepay_target(&long), Err(LinkError::TooLong));
        let huge = format!("qalaa://safepay?url=https://a.example/{}", "a".repeat(MAX_LINK));
        assert_eq!(safepay_target(&huge), Err(LinkError::TooLong));
    }

    #[test]
    fn shell_characters_stay_inside_the_address() {
        // They never reach a shell; they're just part of the address the service checks again.
        let target = safepay_target("qalaa://safepay?url=https%3A%2F%2Fa.example%2F%3Bq%3D%24(id)%60x%60").expect("valid");
        assert!(target.starts_with("https://a.example/"));
    }
}
