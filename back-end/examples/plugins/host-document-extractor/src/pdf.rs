//! PDF embedded files (`EmbeddedFiles` name tree and file-attachment
//! annotations).

use crate::{Job, Parse};
use lopdf::{DecompressError, Dictionary, Document, Object, ObjectId};
use malbox::prelude::*;
use malbox_plugin_extraction::debloat::MAX_INPUT;
use malbox_plugin_extraction::sink::{EntryMeta, Outcome};
use std::collections::HashSet;

/// Name-tree nesting bound.
const MAX_DEPTH: usize = 32;

fn deref<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Object> {
    doc.dereference(obj).ok().map(|(_, o)| o)
}

fn dict<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Dictionary> {
    deref(doc, obj)?.as_dict().ok()
}

fn get<'a>(doc: &'a Document, d: &'a Dictionary, key: &[u8]) -> Option<&'a Object> {
    deref(doc, d.get(key).ok()?)
}

/// PDF text string: UTF-16BE with BOM, else `PDFDocEncoding` read as Latin-1.
fn text(obj: &Object) -> Option<String> {
    let bytes = obj.as_str().ok()?;
    Some(if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        bytes.iter().copied().map(char::from).collect()
    })
}

/// Upper bound on collected file specifications.
const MAX_SPECS: usize = 10_000;

/// Collect `EmbeddedFiles` name-tree values under `node`, visiting each
/// referenced node once.
fn walk_names<'a>(
    doc: &'a Document,
    node: &'a Object,
    depth: usize,
    visited: &mut HashSet<ObjectId>,
    out: &mut Vec<&'a Object>,
) {
    if depth > MAX_DEPTH || out.len() >= MAX_SPECS {
        return;
    }
    if let Ok(id) = node.as_reference()
        && !visited.insert(id)
    {
        return;
    }
    let Some(node) = dict(doc, node) else {
        return;
    };
    if let Some(Ok(names)) = get(doc, node, b"Names").map(Object::as_array) {
        let room = MAX_SPECS - out.len();
        out.extend(names.iter().skip(1).step_by(2).take(room));
    }
    if let Some(Ok(kids)) = get(doc, node, b"Kids").map(Object::as_array) {
        for kid in kids {
            walk_names(doc, kid, depth + 1, visited, out);
        }
    }
}

fn file_specs(doc: &Document) -> Vec<&Object> {
    let mut specs = Vec::new();
    if let Some(tree) = doc
        .catalog()
        .ok()
        .and_then(|c| get(doc, c, b"Names"))
        .and_then(|n| n.as_dict().ok())
        .and_then(|n| n.get(b"EmbeddedFiles").ok())
    {
        walk_names(doc, tree, 0, &mut HashSet::new(), &mut specs);
    }
    let mut visited: HashSet<ObjectId> = HashSet::new();
    'pages: for page in doc.get_pages().into_values() {
        let Ok(page) = doc.get_dictionary(page) else {
            continue;
        };
        let Ok(annots) = page.get(b"Annots") else {
            continue;
        };
        if let Ok(id) = annots.as_reference()
            && !visited.insert(id)
        {
            continue;
        }
        let Some(Ok(annots)) = deref(doc, annots).map(Object::as_array) else {
            continue;
        };
        for annot in annots {
            if specs.len() >= MAX_SPECS {
                break 'pages;
            }
            if let Ok(id) = annot.as_reference()
                && !visited.insert(id)
            {
                continue;
            }
            let Some(a) = dict(doc, annot) else { continue };
            let is_file = a
                .get(b"Subtype")
                .and_then(Object::as_name)
                .is_ok_and(|s| s == b"FileAttachment");
            if is_file && let Ok(fs) = a.get(b"FS") {
                specs.push(fs);
            }
        }
    }
    specs
}

pub(crate) fn extract(job: &mut Job) -> Result<Parse<()>> {
    let data = std::mem::take(&mut job.data);
    let doc = match Document::load_mem(&data) {
        Ok(d) => d,
        Err(e) => return Ok(Err(e.to_string())),
    };
    let mut seen: HashSet<ObjectId> = HashSet::new();
    for (n, spec) in file_specs(&doc).into_iter().enumerate() {
        let Some(spec) = dict(&doc, spec) else {
            continue;
        };
        let name = [b"UF".as_slice(), b"F"]
            .into_iter()
            .find_map(|k| get(&doc, spec, k).and_then(text))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("pdf_attachment_{n}.bin"));
        let Some(ef) = get(&doc, spec, b"EF").and_then(|o| o.as_dict().ok()) else {
            continue;
        };
        let Some(stream_ref) = ef.get(b"F").or_else(|_| ef.get(b"UF")).ok() else {
            continue;
        };
        if let Ok(id) = stream_ref.as_reference()
            && !seen.insert(id)
        {
            continue;
        }
        let Some(Ok(stream)) = deref(&doc, stream_ref).map(Object::as_stream) else {
            continue;
        };
        let limit =
            usize::try_from(job.sink.remaining_budget().min(MAX_INPUT)).unwrap_or(usize::MAX);
        let bytes = match stream.decompressed_content_with_limit(limit) {
            Ok(b) => b,
            Err(lopdf::Error::Decompress(DecompressError::MemoryLimitExceeded { .. })) => {
                job.sink
                    .list(&EntryMeta::named(name), "skipped (too large)");
                continue;
            }
            // A filter lopdf cannot decode: keep the raw stream.
            Err(_) => stream.content.clone(),
        };
        if job.push_embedded(&name, bytes)? == Outcome::Stop {
            break;
        }
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use crate::testutil::run_on;
    use lopdf::{Document, Object, Stream, dictionary};

    #[test]
    fn embedded_file_is_extracted() {
        let mut doc = Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        let file = doc.add_object(Stream::new(
            dictionary! {"Type" => "EmbeddedFile"},
            b"MZ\x90\0".to_vec(),
        ));
        let spec = doc.add_object(dictionary! {
            "Type" => "Filespec",
            "F" => Object::string_literal("payload.exe"),
            "EF" => dictionary! { "F" => file },
        });
        let tree = doc.add_object(dictionary! {
            "Names" => vec![Object::string_literal("payload.exe"), spec.into()],
        });
        doc.objects.insert(
            pages_id,
            dictionary! {"Type" => "Pages", "Kids" => Vec::<Object>::new(), "Count" => 0}.into(),
        );
        let catalog = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
            "Names" => dictionary! { "EmbeddedFiles" => tree },
        });
        doc.trailer.set("Root", catalog);
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).expect("save");
        let out = run_on("document/pdf", "d.pdf", &bytes);
        assert_eq!(out.artifact("payload.exe"), Some(&b"MZ\x90\0"[..]));
    }

    fn save(mut doc: Document, catalog: lopdf::Dictionary) -> Vec<u8> {
        let catalog = doc.add_object(catalog);
        doc.trailer.set("Root", catalog);
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).expect("save");
        bytes
    }

    fn spec(doc: &mut Document, name: &str, data: &[u8]) -> lopdf::ObjectId {
        let file = doc.add_object(Stream::new(
            dictionary! {"Type" => "EmbeddedFile"},
            data.to_vec(),
        ));
        doc.add_object(dictionary! {
            "Type" => "Filespec",
            "F" => Object::string_literal(name),
            "EF" => dictionary! { "F" => file },
        })
    }

    #[test]
    fn self_referencing_name_tree_terminates() {
        let mut doc = Document::with_version("1.7");
        let pages_id = doc.add_object(
            dictionary! {"Type" => "Pages", "Kids" => Vec::<Object>::new(), "Count" => 0},
        );
        let spec = spec(&mut doc, "payload.exe", b"MZ\x90\0");
        let tree = doc.new_object_id();
        doc.objects.insert(
            tree,
            dictionary! {
                "Names" => vec![Object::string_literal("payload.exe"), spec.into()],
                "Kids" => vec![tree.into(), tree.into()],
            }
            .into(),
        );
        let bytes = save(
            doc,
            dictionary! {
                "Type" => "Catalog",
                "Pages" => pages_id,
                "Names" => dictionary! { "EmbeddedFiles" => tree },
            },
        );
        let out = run_on("document/pdf", "d.pdf", &bytes);
        assert_eq!(out.artifacts.len(), 1);
        assert_eq!(out.artifact("payload.exe"), Some(&b"MZ\x90\0"[..]));
    }

    #[test]
    fn shared_annotation_array_yields_each_attachment_once() {
        let mut doc = Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        let specs = [
            spec(&mut doc, "a.bin", b"first"),
            spec(&mut doc, "b.bin", b"second"),
        ];
        let annots: Vec<Object> = specs
            .iter()
            .map(|&fs| {
                doc.add_object(dictionary! {
                    "Type" => "Annot",
                    "Subtype" => "FileAttachment",
                    "FS" => fs,
                })
                .into()
            })
            .collect();
        let annots = doc.add_object(annots);
        let kids: Vec<Object> = (0..200)
            .map(|_| {
                doc.add_object(dictionary! {
                    "Type" => "Page",
                    "Parent" => pages_id,
                    "Annots" => annots,
                })
                .into()
            })
            .collect();
        doc.objects.insert(
            pages_id,
            dictionary! {"Type" => "Pages", "Kids" => kids, "Count" => 200}.into(),
        );
        let bytes = save(doc, dictionary! {"Type" => "Catalog", "Pages" => pages_id});
        let out = run_on("document/pdf", "d.pdf", &bytes);
        assert_eq!(out.artifacts.len(), 2, "{:?}", out.artifacts);
        assert_eq!(out.artifact("a.bin"), Some(&b"first"[..]));
        assert_eq!(out.artifact("b.bin"), Some(&b"second"[..]));
    }
}
