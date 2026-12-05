//! A small DOM built with the HTML5 parsing algorithm, with source lines.
//!
//! The tokenizer used by `extract` is enough for references; rules that need
//! structure (ancestors, labels, landmarks) are written against this tree.

use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
};

use html5ever::{
    Attribute, ExpandedName, ParseOpts, QualName,
    interface::{ElementFlags, NodeOrText, QuirksMode, TreeSink},
    parse_document,
    tendril::{StrTendril, TendrilSink},
};

enum RawData {
    Document,
    Element {
        name: QualName,
        attrs: RefCell<Vec<Attribute>>,
        template: RefCell<Option<Rc<Raw>>>,
    },
    Text(RefCell<String>),
    Other,
}

struct Raw {
    data: RawData,
    parent: RefCell<Option<Weak<Raw>>>,
    children: RefCell<Vec<Rc<Raw>>>,
    line: u64,
}

impl Raw {
    fn new(data: RawData, line: u64) -> Rc<Raw> {
        Rc::new(Raw {
            data,
            parent: RefCell::new(None),
            children: RefCell::new(Vec::new()),
            line,
        })
    }
}

struct Sink {
    document: Rc<Raw>,
    line: Cell<u64>,
}

fn parent_of(node: &Rc<Raw>) -> Option<Rc<Raw>> {
    node.parent.borrow().as_ref().and_then(Weak::upgrade)
}

fn detach(node: &Rc<Raw>) {
    if let Some(parent) = parent_of(node) {
        parent
            .children
            .borrow_mut()
            .retain(|c| !Rc::ptr_eq(c, node));
    }
    *node.parent.borrow_mut() = None;
}

impl Sink {
    fn insert(&self, parent: &Rc<Raw>, index: Option<usize>, child: NodeOrText<Rc<Raw>>) {
        let mut children = parent.children.borrow_mut();
        let at = index.unwrap_or(children.len());
        match child {
            NodeOrText::AppendText(text) => {
                // Adjacent text nodes merge.
                if at > 0
                    && let RawData::Text(existing) = &children[at - 1].data
                {
                    existing.borrow_mut().push_str(&text);
                    return;
                }
                let node = Raw::new(
                    RawData::Text(RefCell::new(text.to_string())),
                    self.line.get(),
                );
                *node.parent.borrow_mut() = Some(Rc::downgrade(parent));
                children.insert(at, node);
            }
            NodeOrText::AppendNode(node) => {
                detach_unlocked(&node, parent, &mut children);
                *node.parent.borrow_mut() = Some(Rc::downgrade(parent));
                let at = at.min(children.len());
                children.insert(at, node);
            }
        }
    }
}

/// `detach` for a node whose old parent may be `parent` itself (already borrowed).
fn detach_unlocked(node: &Rc<Raw>, parent: &Rc<Raw>, children: &mut Vec<Rc<Raw>>) {
    match parent_of(node) {
        Some(old) if Rc::ptr_eq(&old, parent) => children.retain(|c| !Rc::ptr_eq(c, node)),
        Some(_) => detach(node),
        None => {}
    }
}

impl TreeSink for Sink {
    type Handle = Rc<Raw>;
    type Output = Rc<Raw>;
    type ElemName<'a> = ExpandedName<'a>;

    fn finish(self) -> Rc<Raw> {
        self.document
    }

    fn parse_error(&self, _msg: Cow<'static, str>) {}

    fn get_document(&self) -> Rc<Raw> {
        self.document.clone()
    }

    fn elem_name<'a>(&'a self, target: &'a Rc<Raw>) -> ExpandedName<'a> {
        match &target.data {
            RawData::Element { name, .. } => name.expanded(),
            _ => panic!("not an element"),
        }
    }

    fn create_element(
        &self,
        name: QualName,
        attrs: Vec<Attribute>,
        flags: ElementFlags,
    ) -> Rc<Raw> {
        let line = self.line.get();
        let template = if flags.template {
            Some(Raw::new(RawData::Document, line))
        } else {
            None
        };
        Raw::new(
            RawData::Element {
                name,
                attrs: RefCell::new(attrs),
                template: RefCell::new(template),
            },
            line,
        )
    }

    fn create_comment(&self, _text: StrTendril) -> Rc<Raw> {
        Raw::new(RawData::Other, self.line.get())
    }

    fn create_pi(&self, _target: StrTendril, _data: StrTendril) -> Rc<Raw> {
        Raw::new(RawData::Other, self.line.get())
    }

    fn append(&self, parent: &Rc<Raw>, child: NodeOrText<Rc<Raw>>) {
        self.insert(parent, None, child);
    }

    fn append_based_on_parent_node(
        &self,
        element: &Rc<Raw>,
        prev_element: &Rc<Raw>,
        child: NodeOrText<Rc<Raw>>,
    ) {
        if parent_of(element).is_some() {
            self.append_before_sibling(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        _name: StrTendril,
        _public_id: StrTendril,
        _system_id: StrTendril,
    ) {
    }

    fn get_template_contents(&self, target: &Rc<Raw>) -> Rc<Raw> {
        match &target.data {
            RawData::Element { template, .. } => template
                .borrow()
                .clone()
                .expect("a template element has contents"),
            _ => panic!("not a template element"),
        }
    }

    fn same_node(&self, x: &Rc<Raw>, y: &Rc<Raw>) -> bool {
        Rc::ptr_eq(x, y)
    }

    fn set_quirks_mode(&self, _mode: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &Rc<Raw>, child: NodeOrText<Rc<Raw>>) {
        let Some(parent) = parent_of(sibling) else {
            return;
        };
        let index = parent
            .children
            .borrow()
            .iter()
            .position(|c| Rc::ptr_eq(c, sibling));
        self.insert(&parent, index, child);
    }

    fn add_attrs_if_missing(&self, target: &Rc<Raw>, attrs: Vec<Attribute>) {
        if let RawData::Element {
            attrs: existing, ..
        } = &target.data
        {
            let mut existing = existing.borrow_mut();
            for attr in attrs {
                if !existing.iter().any(|a| a.name == attr.name) {
                    existing.push(attr);
                }
            }
        }
    }

    fn remove_from_parent(&self, target: &Rc<Raw>) {
        detach(target);
    }

    fn reparent_children(&self, node: &Rc<Raw>, new_parent: &Rc<Raw>) {
        let moved: Vec<Rc<Raw>> = node.children.borrow_mut().drain(..).collect();
        for child in moved {
            *child.parent.borrow_mut() = Some(Rc::downgrade(new_parent));
            new_parent.children.borrow_mut().push(child);
        }
    }

    fn set_current_line(&self, line: u64) {
        self.line.set(line);
    }
}

#[derive(Debug, Clone)]
enum Kind {
    Document,
    Element {
        tag: String,
        attrs: Vec<(String, String)>,
    },
    Text(String),
}

#[derive(Debug, Clone)]
struct DomNode {
    kind: Kind,
    parent: Option<usize>,
    children: Vec<usize>,
    line: u64,
}

/// Node handle: an index into the document, in document order.
pub type NodeId = usize;

#[derive(Debug, Clone)]
pub struct Dom {
    nodes: Vec<DomNode>,
}

fn convert(raw: &Rc<Raw>, parent: Option<usize>, nodes: &mut Vec<DomNode>) -> Option<usize> {
    let kind = match &raw.data {
        RawData::Document => Kind::Document,
        RawData::Element { name, attrs, .. } => {
            // Foreign (SVG, MathML) elements keep their local name.
            Kind::Element {
                tag: name.local.to_string(),
                attrs: attrs
                    .borrow()
                    .iter()
                    .map(|a| (a.name.local.to_string(), a.value.to_string()))
                    .collect(),
            }
        }
        RawData::Text(t) => Kind::Text(t.borrow().clone()),
        RawData::Other => return None,
    };
    let id = nodes.len();
    nodes.push(DomNode {
        kind,
        parent,
        children: Vec::new(),
        line: raw.line,
    });
    if let Some(p) = parent {
        nodes[p].children.push(id);
    }
    for child in raw.children.borrow().iter() {
        convert(child, Some(id), nodes);
    }
    Some(id)
}

/// Parses `html` the way a browser does.
pub fn parse(html: &str) -> Dom {
    let sink = Sink {
        document: Raw::new(RawData::Document, 1),
        line: Cell::new(1),
    };
    let document = parse_document(sink, ParseOpts::default()).one(StrTendril::from_slice(html));
    let mut nodes = Vec::new();
    convert(&document, None, &mut nodes);
    Dom { nodes }
}

const VOID_OR_RAW: &[&str] = &["script", "style", "template", "noscript"];

impl Dom {
    pub fn root(&self) -> NodeId {
        0
    }

    /// Every element in document order.
    pub fn elements(&self) -> impl Iterator<Item = NodeId> + '_ {
        (0..self.nodes.len()).filter(|&i| matches!(self.nodes[i].kind, Kind::Element { .. }))
    }

    pub fn tag(&self, id: NodeId) -> &str {
        match &self.nodes[id].kind {
            Kind::Element { tag, .. } => tag,
            _ => "",
        }
    }

    pub fn attr(&self, id: NodeId, name: &str) -> Option<&str> {
        match &self.nodes[id].kind {
            Kind::Element { attrs, .. } => attrs
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str()),
            _ => None,
        }
    }

    pub fn has_attr(&self, id: NodeId, name: &str) -> bool {
        self.attr(id, name).is_some()
    }

    pub fn attrs(&self, id: NodeId) -> &[(String, String)] {
        match &self.nodes[id].kind {
            Kind::Element { attrs, .. } => attrs,
            _ => &[],
        }
    }

    pub fn parent(&self, id: NodeId) -> Option<NodeId> {
        self.nodes[id].parent
    }

    pub fn children(&self, id: NodeId) -> &[NodeId] {
        &self.nodes[id].children
    }

    pub fn line(&self, id: NodeId) -> u64 {
        self.nodes[id].line
    }

    pub fn ancestors(&self, id: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        std::iter::successors(self.parent(id), |&p| self.parent(p))
    }

    /// Descendant elements (not the node itself), in document order.
    pub fn descendants(&self, id: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stack: Vec<NodeId> = self.nodes[id].children.iter().rev().copied().collect();
        while let Some(n) = stack.pop() {
            if matches!(self.nodes[n].kind, Kind::Element { .. }) {
                out.push(n);
            }
            stack.extend(self.nodes[n].children.iter().rev());
        }
        out
    }

    pub fn find_all<'a>(&'a self, tag: &'a str) -> impl Iterator<Item = NodeId> + 'a {
        self.elements().filter(move |&e| self.tag(e) == tag)
    }

    /// Text of the subtree, without script and style content.
    pub fn text(&self, id: NodeId) -> String {
        let mut out = String::new();
        let mut stack = vec![id];
        while let Some(n) = stack.pop() {
            match &self.nodes[n].kind {
                Kind::Text(t) => out.push_str(t),
                Kind::Element { tag, .. }
                    if n != id && VOID_OR_RAW[..2].contains(&tag.as_str()) => {}
                _ => stack.extend(self.nodes[n].children.iter().rev()),
            }
        }
        out
    }

    /// Raw text of a `<script>` or `<style>` element.
    pub fn raw_text(&self, id: NodeId) -> String {
        self.nodes[id]
            .children
            .iter()
            .filter_map(|&c| match &self.nodes[c].kind {
                Kind::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect()
    }

    /// The opening tag as written, shortened.
    pub fn snippet(&self, id: NodeId) -> String {
        let Kind::Element { tag, attrs } = &self.nodes[id].kind else {
            return String::new();
        };
        let mut s = format!("<{tag}");
        for (n, v) in attrs {
            if v.is_empty() {
                s.push_str(&format!(" {n}"));
            } else {
                let v: String = v.chars().take(60).collect();
                s.push_str(&format!(" {n}=\"{v}\""));
            }
        }
        s.push('>');
        if s.len() > 200 {
            s = s.chars().take(197).collect::<String>() + "...";
        }
        s
    }

    /// A short CSS-like path: `main > div.card > img#hero`.
    pub fn selector(&self, id: NodeId) -> String {
        let one = |n: NodeId| {
            let mut s = self.tag(n).to_string();
            if let Some(i) = self.attr(n, "id").filter(|i| !i.is_empty()) {
                s.push('#');
                s.push_str(i);
            } else if let Some(c) = self
                .attr(n, "class")
                .and_then(|c| c.split_whitespace().next())
            {
                s.push('.');
                s.push_str(c);
            }
            s
        };
        let mut parts = vec![one(id)];
        for a in self
            .ancestors(id)
            .filter(|&a| matches!(self.nodes[a].kind, Kind::Element { .. }))
            .take(2)
        {
            parts.push(one(a));
        }
        parts.reverse();
        parts.join(" > ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_browser_like_tree_with_lines() {
        let dom = parse(
            "<!doctype html>\n<html lang=en>\n<body>\n<p>one<p>two\n<img src=a.png alt=\"\">\n</body>",
        );
        let ps: Vec<_> = dom.find_all("p").collect();
        // The second <p> closes the first, as in a browser.
        assert_eq!(ps.len(), 2);
        assert_eq!(dom.text(ps[0]).trim(), "one");
        assert!(dom.text(ps[1]).starts_with("two"));
        let img = dom.find_all("img").next().unwrap();
        assert_eq!(dom.line(img), 5);
        assert_eq!(dom.attr(img, "alt"), Some(""));
        // The second <p> is still open, so the image belongs to it.
        assert_eq!(dom.tag(dom.parent(img).unwrap()), "p");
        let html = dom.find_all("html").next().unwrap();
        assert_eq!(dom.attr(html, "lang"), Some("en"));
        assert_eq!(dom.line(html), 2);
    }

    #[test]
    fn text_skips_script_and_style_and_selectors_are_short() {
        let dom = parse(
            "<main><div class=\"card big\"><a href=/x id=go>Go <b>now</b><script>var x=1</script></a></div></main>",
        );
        let a = dom.find_all("a").next().unwrap();
        assert_eq!(dom.text(a), "Go now");
        assert_eq!(dom.selector(a), "main > div.card > a#go");
        assert_eq!(dom.snippet(a), "<a href=\"/x\" id=\"go\">");
        let script = dom.find_all("script").next().unwrap();
        assert_eq!(dom.raw_text(script), "var x=1");
    }

    #[test]
    fn misnested_markup_is_repaired_and_templates_are_inert() {
        let dom =
            parse("<b><i>x</b>y</i><template><img src=t.png></template><table><tr><td>c</table>");
        assert!(
            dom.find_all("img").next().is_none(),
            "template contents are not part of the document"
        );
        assert_eq!(dom.find_all("td").count(), 1);
        let tr = dom.find_all("tr").next().unwrap();
        assert_eq!(dom.tag(dom.parent(tr).unwrap()), "tbody");
    }
}
