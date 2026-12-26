//! The sign-in pages: plain server-rendered HTML, no JavaScript, one stylesheet served from the IAM's own address. That lets the
//! content-security policy be `default-src 'none'; style-src 'self'`, so no injected script or inline style can ever run.

pub const CSS: &str = concat!(
    include_str!("theme.css"),
    r#"
* { box-sizing: border-box; }
html { background:var(--brand-deep); }
body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:var(--page); color:var(--ink); font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }
main.wide { max-width:44rem; }
select { width:100%; padding:.65rem .75rem; font:inherit; color:inherit; background:var(--field); border:1px solid var(--line); border-radius:8px; }
label.check { display:flex; gap:.5rem; align-items:center; }
h2 { font-size:1.05rem; margin:1.6rem 0 .3rem; color:var(--link); }
section { border-top:1px solid var(--line); margin-top:1.2rem; }
code { overflow-wrap:anywhere; }
main { width:100%; max-width:26rem; margin:1.5rem; padding:2.25rem 2rem 2rem; background:var(--card); border-top:6px solid var(--gold); border-radius:14px; box-shadow:0 18px 50px rgba(0,0,0,.35); }
h1 { font:600 1.75rem/1.2 "Iowan Old Style","Palatino Linotype",Palatino,Georgia,serif; margin:0 0 1.1rem; text-align:center; color:var(--link); }
h1::after { content:""; display:block; width:3rem; height:3px; margin:.6rem auto 0; border-radius:2px; background:var(--gold); }
p { margin:.6rem 0; }
label { display:block; margin:.9rem 0 .25rem; font-size:.9rem; font-weight:600; color:var(--muted); }
input[type=text], input[type=email], input[type=password] { width:100%; padding:.65rem .75rem; font:inherit; color:inherit; background:var(--field); border:1px solid var(--line); border-radius:8px; }
input:focus-visible, button:focus-visible, a:focus-visible { outline:3px solid var(--focus); outline-offset:2px; }
button { margin-top:1.3rem; width:100%; padding:.7rem; font:inherit; font-weight:700; color:var(--accent-ink); background:var(--accent); border:0; border-radius:8px; cursor:pointer; }
button:hover { background:var(--accent-hover); }
input.code { font-size:1.6rem; letter-spacing:.5em; text-align:center; font-variant-numeric:tabular-nums; }
.or { display:flex; align-items:center; gap:.75rem; color:var(--muted); font-size:.85rem; margin:1.1rem 0 .7rem; }
.or::before, .or::after { content:""; flex:1; border-top:1px solid var(--line); }
a.provider { display:block; text-align:center; padding:.65rem; font-weight:600; color:var(--ink); text-decoration:none; background:var(--field); border:1px solid var(--line); border-radius:8px; }
a.provider:hover { border-color:var(--gold); }
button.secondary { color:var(--ink); background:transparent; border:1px solid var(--line); }
button.secondary:hover { border-color:var(--gold); }
a { color:var(--link); }
.links { margin-top:1.1rem; font-size:.9rem; display:flex; justify-content:space-between; gap:1rem; flex-wrap:wrap; }
.error { color:var(--bad); background:var(--bad-bg); border-left:3px solid var(--bad); border-radius:6px; padding:.5rem .75rem; margin:.8rem 0; }
.ok { color:var(--good); background:var(--good-bg); border-left:3px solid var(--good); border-radius:6px; padding:.5rem .75rem; margin:.8rem 0; }
.muted { color:var(--muted); font-size:.9rem; }
table { width:100%; border-collapse:collapse; font-size:.9rem; margin-top:.5rem; }
td, th { text-align:left; padding:.35rem .25rem; border-bottom:1px solid var(--line); vertical-align:top; }
form.inline { display:inline; } form.inline button { width:auto; margin:0; padding:.25rem .6rem; }
"#
);

/// Escapes text for HTML element content and quoted attribute values.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"referrer\" content=\"same-origin\"><title>{}</title><link rel=\"stylesheet\" href=\"/assets/iam.css\"></head><body><main>{}</main></body></html>",
        escape(title),
        body
    )
}

/// Like [`page`], with room for tables. Used by the administration pages.
pub fn wide_page(title: &str, body: &str) -> String {
    page(title, body).replacen("<main>", "<main class=\"wide\">", 1)
}

pub fn notice(kind: &str, text: &str) -> String {
    format!("<p class=\"{}\" role=\"alert\">{}</p>", kind, escape(text))
}

pub fn hidden(name: &str, value: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
        escape(name),
        escape(value)
    )
}

pub fn field(label: &str, name: &str, kind: &str, autocomplete: &str, value: &str) -> String {
    format!(
        "<label for=\"{n}\">{l}</label><input id=\"{n}\" name=\"{n}\" type=\"{k}\" autocomplete=\"{a}\" value=\"{v}\" required>",
        n = escape(name),
        l = escape(label),
        k = kind,
        a = autocomplete,
        v = escape(value)
    )
}

/// `?return=...` for a link that should bring the person back where they were going.
fn return_query(ret: Option<&str>) -> String {
    ret.map(|r| format!("?return={}", crate::oauth::server::urlencode(r)))
        .unwrap_or_default()
}

pub fn login_form(
    csrf: &str,
    ret: Option<&str>,
    email: &str,
    message: Option<&str>,
    providers: &[(&str, &str)],
) -> String {
    let mut b = String::from("<h1>Sign in</h1>");
    if let Some(m) = message {
        b.push_str(&notice("error", m));
    }
    b.push_str("<form method=\"post\" action=\"/login\">");
    b.push_str(&hidden("csrf", csrf));
    if let Some(r) = ret {
        b.push_str(&hidden("return", r));
    }
    b.push_str(&field(
        "E-mail address",
        "email",
        "email",
        "username",
        email,
    ));
    b.push_str(&field(
        "Password",
        "password",
        "password",
        "current-password",
        "",
    ));
    b.push_str("<button type=\"submit\">Sign in</button></form>");
    if !providers.is_empty() {
        b.push_str("<p class=\"or\">or</p>");
        for (key, name) in providers {
            b.push_str(&format!(
                "<a class=\"provider\" href=\"{}\">Continue with {}</a>",
                escape(&format!("/login/{key}{}", return_query(ret))),
                escape(name)
            ));
        }
    }
    b.push_str(&format!(
        "<p class=\"links\"><a href=\"{}\">Create an account</a><a href=\"/forgot-password\">Forgot your password?</a></p>",
        escape(&format!("/register{}", return_query(ret)))
    ));
    page("Sign in", &b)
}

/// The page where the mailed six-digit code is typed. `resend` is the address of the "send it again" action, where there is one.
pub fn code_form(
    csrf: &str,
    action: &str,
    challenge: &str,
    ret: Option<&str>,
    message: Option<(&str, &str)>,
    resend: Option<&str>,
) -> String {
    let mut b = String::from(
        "<h1>Check your e-mail</h1><p class=\"muted\">If this address can be used, we have sent a six-digit code to it. Type it here.</p>",
    );
    if let Some((kind, m)) = message {
        b.push_str(&notice(kind, m));
    }
    let mut kept = hidden("csrf", csrf);
    kept.push_str(&hidden("challenge", challenge));
    if let Some(r) = ret {
        kept.push_str(&hidden("return", r));
    }
    b.push_str(&format!(
        "<form method=\"post\" action=\"{}\">{kept}<label for=\"code\">Code</label><input class=\"code\" id=\"code\" name=\"code\" type=\"text\" inputmode=\"numeric\" autocomplete=\"one-time-code\" maxlength=\"8\" required autofocus><button type=\"submit\">Confirm</button></form>",
        escape(action)
    ));
    if let Some(to) = resend {
        b.push_str(&format!(
            "<form method=\"post\" action=\"{}\">{kept}<button class=\"secondary\" type=\"submit\">Send the code again</button></form>",
            escape(to)
        ));
    }
    b.push_str("<p class=\"links\"><a href=\"/login\">Back to sign in</a></p>");
    page("Check your e-mail", &b)
}

pub fn simple(title: &str, kind: &str, text: &str, link: Option<(&str, &str)>) -> String {
    let mut b = format!("<h1>{}</h1>{}", escape(title), notice(kind, text));
    if let Some((href, label)) = link {
        b.push_str(&format!(
            "<p class=\"links\"><a href=\"{}\">{}</a></p>",
            escape(href),
            escape(label)
        ));
    }
    page(title, &b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_that_is_user_controlled_is_escaped() {
        let evil = "\"><script>alert(1)</script>'&";
        let html = login_form(
            "tok\"en",
            Some("/oauth2/authorize?x=\"><b>"),
            evil,
            Some(evil),
            &[("google", "Google")],
        );
        assert!(
            !html.contains("<script>") && !html.contains("<b>"),
            "{html}"
        );
        assert!(html.contains("&lt;script&gt;") && html.contains("&quot;&gt;"));
        assert!(!simple("t<", "error", evil, Some(("/x\"", evil))).contains("<script>"));
    }

    #[test]
    fn the_page_needs_no_script_and_no_inline_style() {
        let p = page("x", "<p>y</p>");
        assert!(!p.contains("<script") && !p.contains("style=") && !p.contains("<style"));
        assert!(p.contains("href=\"/assets/iam.css\""));
    }
}
