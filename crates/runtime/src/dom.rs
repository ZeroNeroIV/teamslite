use scraper::{Html, Selector};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormField {
    pub name: String,
    pub input_type: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormInfo {
    pub action: String,
    pub method: String,
    pub fields: Vec<FormField>,
}

/// Minimal `html5ever`-backed DOM representation for captured Microsoft auth pages (T2.4).
#[derive(Debug, Clone)]
pub struct DomDocument {
    html: String,
    pub title: String,
    pub forms: Vec<FormInfo>,
}

impl Default for DomDocument {
    fn default() -> Self {
        Self::parse("<!doctype html><html><head><title></title></head><body></body></html>")
    }
}

impl DomDocument {
    pub fn parse(html: &str) -> Self {
        let doc = Html::parse_document(html);
        let title_sel = Selector::parse("title").expect("valid selector");
        let title = doc
            .select(&title_sel)
            .next()
            .map(|el| el.text().collect::<String>().trim().to_owned())
            .unwrap_or_default();

        let form_sel = Selector::parse("form").expect("valid selector");
        let input_sel = Selector::parse("input, button").expect("valid selector");
        let mut forms = Vec::new();
        for form in doc.select(&form_sel) {
            let action = form.value().attr("action").unwrap_or("").to_owned();
            let method = form
                .value()
                .attr("method")
                .unwrap_or("get")
                .to_ascii_lowercase();
            let mut fields = Vec::new();
            for input in form.select(&input_sel) {
                let name = input.value().attr("name").unwrap_or("").to_owned();
                let input_type = input
                    .value()
                    .attr("type")
                    .unwrap_or("text")
                    .to_ascii_lowercase();
                let value = input.value().attr("value").unwrap_or("").to_owned();
                if !name.is_empty() || input_type == "submit" {
                    fields.push(FormField {
                        name,
                        input_type,
                        value,
                    });
                }
            }
            forms.push(FormInfo {
                action,
                method,
                fields,
            });
        }

        Self {
            html: html.to_owned(),
            title,
            forms,
        }
    }

    pub fn query_selector_text(&self, selector_str: &str) -> Option<String> {
        let sel = Selector::parse(selector_str).ok()?;
        let doc = Html::parse_document(&self.html);
        doc.select(&sel)
            .next()
            .map(|el| el.text().collect::<String>().trim().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_microsoft_style_login_form_with_html5ever() {
        let html = r#"
        <!doctype html>
        <html>
          <head><title>Sign in to your account</title></head>
          <body>
            <h1>Sign in</h1>
            <form method="POST" action="https://login.microsoftonline.com/common/login">
              <input type="email" name="loginfmt" value="" />
              <input type="password" name="passwd" value="" />
              <input type="hidden" name="flowToken" value="tok" />
              <input type="submit" value="Next" />
            </form>
          </body>
        </html>
        "#;
        let dom = DomDocument::parse(html);
        assert_eq!(dom.title, "Sign in to your account");
        assert_eq!(dom.query_selector_text("h1").as_deref(), Some("Sign in"));
        assert_eq!(dom.forms.len(), 1);
        assert_eq!(dom.forms[0].method, "post");
        assert_eq!(dom.forms[0].fields.len(), 4);
    }
}
