use std::path::Path;

pub fn detect_mime(path: &Path, content: &[u8]) -> String {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if let Some(mime) = ext_to_mime(ext) {
            return mime.to_string();
        }
    }
    if std::str::from_utf8(content).is_ok() {
        "text/plain".to_string()
    } else {
        "application/octet-stream".to_string()
    }
}

fn ext_to_mime(ext: &str) -> Option<&'static str> {
    match ext.to_ascii_lowercase().as_str() {
        "md" => Some("text/markdown"),
        "json" => Some("application/json"),
        "yaml" | "yml" => Some("text/yaml"),
        "html" | "htm" => Some("text/html"),
        "txt" => Some("text/plain"),
        "rs" => Some("text/x-rust"),
        "py" => Some("text/x-python"),
        "js" => Some("text/javascript"),
        "ts" => Some("text/typescript"),
        "toml" => Some("text/toml"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn known_extensions() {
        assert_eq!(detect_mime(Path::new("file.md"), b"hello"), "text/markdown");
        assert_eq!(
            detect_mime(Path::new("file.json"), b"{}"),
            "application/json"
        );
        assert_eq!(detect_mime(Path::new("file.yaml"), b"a: 1"), "text/yaml");
        assert_eq!(detect_mime(Path::new("file.yml"), b"a: 1"), "text/yaml");
        assert_eq!(
            detect_mime(Path::new("file.rs"), b"fn main(){}"),
            "text/x-rust"
        );
        assert_eq!(detect_mime(Path::new("file.toml"), b"[x]"), "text/toml");
    }

    #[test]
    fn unknown_extension_utf8_fallback() {
        assert_eq!(
            detect_mime(Path::new("file.xyz"), b"hello world"),
            "text/plain"
        );
    }

    #[test]
    fn unknown_extension_binary_fallback() {
        assert_eq!(
            detect_mime(Path::new("file.xyz"), &[0xFF, 0xFE, 0x00]),
            "application/octet-stream"
        );
    }

    #[test]
    fn no_extension_utf8() {
        assert_eq!(
            detect_mime(&PathBuf::from("README"), b"hello"),
            "text/plain"
        );
    }

    #[test]
    fn no_extension_binary() {
        assert_eq!(
            detect_mime(&PathBuf::from("data"), &[0x80, 0x81]),
            "application/octet-stream"
        );
    }
}
