//! Sitemap parsing: `urlset` and `sitemapindex`, with the line of every `<loc>`.

use quick_xml::{Reader, events::Event};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loc {
    pub url: String,
    pub line: u64,
    /// `<lastmod>` of the same `<url>` or `<sitemap>` entry, as written.
    pub lastmod: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Sitemap {
    /// `<sitemapindex>`: locations of child sitemaps.
    Index(Vec<Loc>),
    /// `<urlset>`: page locations.
    UrlSet(Vec<Loc>),
}

fn line_at(xml: &str, pos: usize) -> u64 {
    let end = pos.min(xml.len());
    xml.as_bytes()[..end]
        .iter()
        .filter(|b| **b == b'\n')
        .count() as u64
        + 1
}

pub fn parse(xml: &str) -> Result<Sitemap, String> {
    let mut reader = Reader::from_str(xml);
    let mut root: Option<String> = None;
    let mut in_loc = false;
    let mut in_lastmod = false;
    let mut text = String::new();
    let mut lastmod_text = String::new();
    let mut lastmod: Option<String> = None;
    let mut entry_start = 0;
    let mut locs = Vec::new();
    loop {
        match reader
            .read_event()
            .map_err(|e| format!("invalid sitemap XML: {e}"))?
        {
            Event::Start(e) => {
                let name = e.local_name().as_ref().to_string();
                if root.is_none() {
                    root = Some(name.clone());
                }
                if name == "loc" {
                    in_loc = true;
                    text.clear();
                } else if name == "lastmod" {
                    in_lastmod = true;
                    lastmod_text.clear();
                } else if name == "url" || name == "sitemap" {
                    entry_start = locs.len();
                    lastmod = None;
                }
            }
            Event::Text(t) if in_loc => {
                text.push_str(&t.xml10_content());
            }
            Event::Text(t) if in_lastmod => {
                lastmod_text.push_str(&t.xml10_content());
            }
            Event::GeneralRef(r) if in_loc => {
                if let Some(c) = r
                    .resolve_char_ref()
                    .map_err(|e| format!("invalid sitemap XML: {e}"))?
                {
                    text.push(c);
                } else {
                    let name: &str = &r;
                    match name {
                        "amp" => text.push('&'),
                        "lt" => text.push('<'),
                        "gt" => text.push('>'),
                        "quot" => text.push('"'),
                        "apos" => text.push('\''),
                        other => return Err(format!("unknown entity `&{other};` in sitemap")),
                    }
                }
            }
            Event::CData(c) if in_loc => {
                text.push_str(&c.xml10_content());
            }
            Event::End(e) => {
                if e.local_name().as_ref() == "loc" && in_loc {
                    in_loc = false;
                    let url = text.trim().to_string();
                    if !url.is_empty() {
                        let line = line_at(xml, reader.buffer_position() as usize);
                        locs.push(Loc {
                            url,
                            line,
                            lastmod: None,
                        });
                    }
                } else if e.local_name().as_ref() == "lastmod" && in_lastmod {
                    in_lastmod = false;
                    lastmod = Some(lastmod_text.trim().to_string()).filter(|l| !l.is_empty());
                } else if matches!(e.local_name().as_ref(), "url" | "sitemap")
                    && let (Some(l), true) = (lastmod.take(), locs.len() > entry_start)
                {
                    locs[entry_start].lastmod = Some(l);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    match root.as_deref() {
        Some("urlset") => Ok(Sitemap::UrlSet(locs)),
        Some("sitemapindex") => Ok(Sitemap::Index(locs)),
        Some(other) => Err(format!("unexpected sitemap root element `{other}`")),
        None => Err("empty sitemap".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlset_with_lines_entities_and_cdata() {
        let xml = "<?xml version=\"1.0\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n  <url><loc>https://example.org/a?x=1&amp;y=2</loc></url>\n  <url>\n    <loc><![CDATA[https://example.org/b]]></loc>\n  </url>\n</urlset>";
        let Sitemap::UrlSet(locs) = parse(xml).unwrap() else {
            panic!("expected urlset")
        };
        assert_eq!(
            locs,
            vec![
                Loc {
                    url: "https://example.org/a?x=1&y=2".into(),
                    line: 3,
                    lastmod: None
                },
                Loc {
                    url: "https://example.org/b".into(),
                    line: 5,
                    lastmod: None
                },
            ]
        );
    }

    #[test]
    fn sitemap_index() {
        let xml = "<sitemapindex xmlns=\"x\"><sitemap><loc>https://example.org/s1.xml</loc></sitemap></sitemapindex>";
        assert_eq!(
            parse(xml).unwrap(),
            Sitemap::Index(vec![Loc {
                url: "https://example.org/s1.xml".into(),
                line: 1,
                lastmod: None
            }])
        );
    }

    #[test]
    fn rejects_non_sitemaps() {
        assert!(parse("<html><body/></html>").is_err());
        assert!(parse("").is_err());
    }
}
