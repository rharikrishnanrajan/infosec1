use crate::error::AppError;
use quick_xml::events::Event;
use quick_xml::Reader;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use zip::ZipArchive;

pub const MAX_FILE_NAME_LEN: usize = 255;
pub const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_DOCX_XML_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_ZIP_ENTRIES: usize = 4096;
pub const MAX_ZIP_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Pdf,
    Jpeg,
    Png,
    Txt,
    Doc,
    Docx,
}

impl FileKind {
    pub fn mime_type(self) -> &'static str {
        match self {
            FileKind::Pdf => "application/pdf",
            FileKind::Jpeg => "image/jpeg",
            FileKind::Png => "image/png",
            FileKind::Txt => "text/plain",
            FileKind::Doc => "application/msword",
            FileKind::Docx => {
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            }
        }
    }

    pub fn canonical_ext(self) -> &'static str {
        match self {
            FileKind::Pdf => "pdf",
            FileKind::Jpeg => "jpg",
            FileKind::Png => "png",
            FileKind::Txt => "txt",
            FileKind::Doc => "doc",
            FileKind::Docx => "docx",
        }
    }

    pub fn indexed(self) -> bool {
        matches!(self, FileKind::Pdf | FileKind::Docx | FileKind::Txt)
    }

    pub fn from_mime(mime: &str) -> Option<Self> {
        match mime {
            "application/pdf" => Some(FileKind::Pdf),
            "image/jpeg" => Some(FileKind::Jpeg),
            "image/png" => Some(FileKind::Png),
            "text/plain" => Some(FileKind::Txt),
            "application/msword" => Some(FileKind::Doc),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => {
                Some(FileKind::Docx)
            }
            _ => None,
        }
    }
}

/// Sanitizes the client-supplied file name for display/storage in the database only.
/// Storage object paths never include the original name.
pub fn sanitize_file_name(raw: &str) -> Result<String, AppError> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty()
        || base.len() > MAX_FILE_NAME_LEN
        || base
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_control())
        || base == "."
        || base == ".."
    {
        return Err(AppError::validation("file", "Invalid file name"));
    }
    Ok(base.to_string())
}

fn extension_of(name: &str) -> String {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn file_type_error() -> AppError {
    AppError::bad_request_code(
        "Only PDF, JPEG, PNG, TXT, DOC and DOCX files are allowed",
        "FILE_TYPE_NOT_ALLOWED",
    )
}

/// Validates the real file content (not only the extension) and returns the detected type.
/// Checks size <= 50 MB, extension consistency, magic/structure, and TXT UTF-8 validity.
pub fn validate_plaintext_file(
    path: &Path,
    original_file_name: &str,
) -> Result<FileKind, AppError> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > crate::config::MAX_UPLOAD_BYTES as u64 {
        return Err(AppError::PayloadTooLarge);
    }
    let ext = extension_of(original_file_name);
    let mut file = File::open(path)?;
    let mut head = [0u8; 8192];
    let n = file.read(&mut head)?;
    let head = &head[..n];
    let inferred = infer::get(head);

    let kind = if head.starts_with(b"%PDF-") {
        FileKind::Pdf
    } else if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        FileKind::Jpeg
    } else if head.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        FileKind::Png
    } else if head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        FileKind::Doc
    } else if head.starts_with(b"PK\x03\x04") {
        FileKind::Docx
    } else if ext == "txt" {
        FileKind::Txt
    } else {
        return Err(file_type_error());
    };

    // Cross-check with `infer` where it recognizes the type.
    if let Some(kind_infer) = inferred {
        let mime = kind_infer.mime_type();
        let ok = match kind {
            FileKind::Pdf => mime == "application/pdf",
            FileKind::Jpeg => mime == "image/jpeg",
            FileKind::Png => mime == "image/png",
            FileKind::Docx => mime == "application/zip" || mime.contains("openxmlformats"),
            FileKind::Doc => {
                mime == "application/x-ole-storage"
                    || mime.contains("msword")
                    || mime.contains("ole")
            }
            FileKind::Txt => true,
        };
        if !ok {
            return Err(file_type_error());
        }
    }

    let allowed_ext = match kind {
        FileKind::Pdf => ext == "pdf",
        FileKind::Jpeg => ext == "jpg" || ext == "jpeg",
        FileKind::Png => ext == "png",
        FileKind::Txt => ext == "txt",
        FileKind::Doc => ext == "doc",
        FileKind::Docx => ext == "docx",
    };
    if !allowed_ext {
        return Err(file_type_error());
    }

    match kind {
        FileKind::Txt => {
            if !is_valid_utf8_file(path)? {
                return Err(file_type_error());
            }
        }
        FileKind::Docx => {
            validate_docx(path)?;
        }
        _ => {}
    }
    Ok(kind)
}

/// Streams through the file validating UTF-8 and rejecting NUL bytes. Never loads the whole
/// file into memory.
pub fn is_valid_utf8_file(path: &Path) -> Result<bool, AppError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut buf = vec![0u8; 64 * 1024];
    let mut carry: Vec<u8> = Vec::new();
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if buf[..n].contains(&0) {
            return Ok(false);
        }
        let mut data = Vec::with_capacity(carry.len() + n);
        data.extend_from_slice(&carry);
        data.extend_from_slice(&buf[..n]);
        carry.clear();
        match std::str::from_utf8(&data) {
            Ok(_) => {}
            Err(e) => {
                if e.error_len().is_some() {
                    return Ok(false);
                }
                let valid_up_to = e.valid_up_to();
                carry.extend_from_slice(&data[valid_up_to..]);
                if carry.len() > 3 {
                    return Ok(false);
                }
            }
        }
    }
    Ok(carry.is_empty())
}

fn validate_docx(path: &Path) -> Result<(), AppError> {
    let file = File::open(path)?;
    let mut archive = ZipArchive::new(file).map_err(|_| file_type_error())?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(file_type_error());
    }
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).map_err(|_| file_type_error())?;
        total = total.saturating_add(entry.size());
        if total > MAX_ZIP_UNCOMPRESSED_BYTES {
            return Err(file_type_error());
        }
    }
    let mut archive = archive;
    let mut has_content_types = false;
    let mut has_document = false;
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).map_err(|_| file_type_error())?;
        match entry.name() {
            "[Content_Types].xml" => has_content_types = true,
            "word/document.xml" => has_document = true,
            _ => {}
        }
    }
    if !has_content_types || !has_document {
        return Err(file_type_error());
    }
    // Ensure the document entry can be opened and is not an absurdly large XML bomb.
    let entry = archive
        .by_name("word/document.xml")
        .map_err(|_| file_type_error())?;
    if entry.size() > MAX_DOCX_XML_BYTES {
        return Err(file_type_error());
    }
    Ok(())
}

/// Extracts searchable text from supported formats. SECRET documents are not indexed by
/// content (the caller passes `index_content = false`), and legacy DOC is not indexed.
pub fn extract_text(path: &Path, kind: FileKind, index_content: bool) -> Option<String> {
    if !index_content || !kind.indexed() {
        return None;
    }
    let text = match kind {
        FileKind::Txt => extract_txt(path),
        FileKind::Docx => extract_docx(path),
        FileKind::Pdf => pdf_extract::extract_text(path).ok(),
        _ => None,
    }?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(500_000).collect())
    }
}

fn extract_txt(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut reader = BufReader::new(file).take(MAX_TEXT_BYTES as u64);
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).ok()?;
    String::from_utf8(bytes).ok()
}

fn extract_docx(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut archive = ZipArchive::new(file).ok()?;
    let entry = archive.by_name("word/document.xml").ok()?;
    if entry.size() > MAX_DOCX_XML_BYTES {
        return None;
    }
    let mut limited = entry.take(MAX_DOCX_XML_BYTES);
    let mut xml = String::new();
    limited.read_to_string(&mut xml).ok()?;
    let mut reader = Reader::from_str(&xml);
    reader.config_mut().trim_text(false);
    let mut out = String::new();
    let mut in_text = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.name();
                if name.as_ref() == b"w:t" || name.as_ref() == b"t" {
                    in_text = true;
                }
            }
            Ok(Event::End(e)) => {
                let name = e.name();
                if name.as_ref() == b"w:t" || name.as_ref() == b"t" {
                    in_text = false;
                } else if name.as_ref() == b"w:p" || name.as_ref() == b"p" {
                    out.push('\n');
                }
            }
            Ok(Event::Text(e)) => {
                if in_text {
                    if let Ok(text) = e.unescape() {
                        out.push_str(&text);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }
    Some(out)
}

/// Writes a synthetic plaintext fixture for tests.
#[cfg(test)]
use std::io::Write;

#[cfg(test)]
pub fn write_fixture(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let p = dir.join(name);
    let mut f = File::create(&p).unwrap();
    f.write_all(bytes).unwrap();
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn validates_txt_and_rejects_binary_as_txt() {
        let dir = tempdir().unwrap();
        let txt = write_fixture(dir.path(), "notes.txt", b"hello world\nsecond line");
        assert_eq!(
            validate_plaintext_file(&txt, "notes.txt").unwrap(),
            FileKind::Txt
        );
        let bad = write_fixture(dir.path(), "bad.txt", &[0xff, 0xfe, 0x00, 0x01]);
        assert!(validate_plaintext_file(&bad, "bad.txt").is_err());
        // Content is PDF but extension says txt.
        let pdf = write_fixture(dir.path(), "fake.txt", b"%PDF-1.4\n...");
        assert!(validate_plaintext_file(&pdf, "fake.txt").is_err());
    }

    #[test]
    fn validates_magic_types_and_extension() {
        let dir = tempdir().unwrap();
        let pdf = write_fixture(dir.path(), "a.pdf", b"%PDF-1.7\n1 0 obj\n");
        assert_eq!(
            validate_plaintext_file(&pdf, "a.pdf").unwrap(),
            FileKind::Pdf
        );
        let jpg = write_fixture(dir.path(), "a.jpg", &[0xFF, 0xD8, 0xFF, 0xE0, 0, 0]);
        assert_eq!(
            validate_plaintext_file(&jpg, "a.jpg").unwrap(),
            FileKind::Jpeg
        );
        let png = write_fixture(
            dir.path(),
            "a.png",
            &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0],
        );
        assert_eq!(
            validate_plaintext_file(&png, "a.png").unwrap(),
            FileKind::Png
        );
        let doc = write_fixture(
            dir.path(),
            "a.doc",
            &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0],
        );
        assert_eq!(
            validate_plaintext_file(&doc, "a.doc").unwrap(),
            FileKind::Doc
        );
        let exe = write_fixture(dir.path(), "a.exe", b"MZ\x90\x00");
        assert!(validate_plaintext_file(&exe, "a.exe").is_err());
        let mismatch = write_fixture(dir.path(), "a.png", b"%PDF-1.4\n");
        assert!(validate_plaintext_file(&mismatch, "a.png").is_err());
    }

    #[test]
    fn rejects_docx_without_document_xml_and_zip_bomb_declared_size() {
        use zip::write::SimpleFileOptions;
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.docx");
        {
            let file = File::create(&path).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file("[Content_Types].xml", SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"<Types/>").unwrap();
            zip.finish().unwrap();
        }
        assert!(validate_plaintext_file(&path, "bad.docx").is_err());

        let good = dir.path().join("good.docx");
        {
            let file = File::create(&good).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file("[Content_Types].xml", SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"<Types/>").unwrap();
            zip.start_file("word/document.xml", SimpleFileOptions::default())
                .unwrap();
            zip.write_all(br#"<?xml version="1.0"?><w:document xmlns:w="x"><w:body><w:p><w:r><w:t>Hello secret</w:t></w:r></w:p></w:body></w:document>"#).unwrap();
            zip.finish().unwrap();
        }
        assert_eq!(
            validate_plaintext_file(&good, "good.docx").unwrap(),
            FileKind::Docx
        );
        let text = extract_text(&good, FileKind::Docx, true).unwrap();
        assert!(text.contains("Hello secret"));
        assert!(extract_text(&good, FileKind::Docx, false).is_none());
    }

    #[test]
    fn file_name_sanitization() {
        assert_eq!(
            sanitize_file_name("C:\\Users\\a\\report.pdf").unwrap(),
            "report.pdf"
        );
        assert_eq!(sanitize_file_name("../report.pdf").unwrap(), "report.pdf");
        assert!(sanitize_file_name("bad\r\nname.pdf").is_err());
        assert!(sanitize_file_name("").is_err());
    }
}
