use crate::dom::DomDocument;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutKind {
    Container,
    Heading,
    Input,
    Button,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LayoutBox {
    pub kind: LayoutKind,
    pub label: String,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

/// Computes a minimal vertical stack layout for interactive auth forms (T2.4).
pub fn compute_auth_layout(dom: &DomDocument, viewport_width: f32) -> Vec<LayoutBox> {
    let mut boxes = Vec::new();
    let card_width = (viewport_width - 48.0).clamp(240.0, 440.0);
    let x = ((viewport_width - card_width) * 0.5).max(16.0);
    let mut y = 40.0;

    if !dom.title.is_empty() {
        boxes.push(LayoutBox {
            kind: LayoutKind::Heading,
            label: dom.title.clone(),
            x,
            y,
            width: card_width,
            height: 32.0,
        });
        y += 44.0;
    }

    for form in &dom.forms {
        for field in &form.fields {
            if field.input_type == "hidden" {
                continue;
            }
            let kind = if field.input_type == "submit" {
                LayoutKind::Button
            } else {
                LayoutKind::Input
            };
            boxes.push(LayoutBox {
                kind,
                label: if field.name.is_empty() {
                    field.value.clone()
                } else {
                    field.name.clone()
                },
                x,
                y,
                width: card_width,
                height: 36.0,
            });
            y += 46.0;
        }
    }

    boxes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_non_overlapping_auth_form_boxes() {
        let dom = DomDocument::parse(
            r#"<html><head><title>Sign in</title></head><body>
            <form><input type="hidden" name="h" value="1"/><input type="email" name="loginfmt"/><input type="submit" value="Next"/></form>
            </body></html>"#,
        );
        let boxes = compute_auth_layout(&dom, 800.0);
        assert_eq!(boxes.len(), 3);
        assert!(boxes[0].y < boxes[1].y && boxes[1].y < boxes[2].y);
    }
}
