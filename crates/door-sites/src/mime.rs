//! Content types by file name, matching what GitHub Pages sends for the files these sites hold.

/// The `Content-Type` for a file name, and whether the file is worth compressing.
pub(crate) fn for_name(name: &str) -> (&'static str, bool) {
    if name == "apple-app-site-association" {
        return ("application/json; charset=utf-8", true);
    }
    let ext = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => ext.to_ascii_lowercase(),
        _ => return ("application/octet-stream", false),
    };
    match ext.as_str() {
        "html" | "htm" => ("text/html; charset=utf-8", true),
        "xhtml" => ("application/xhtml+xml; charset=utf-8", true),
        "css" => ("text/css; charset=utf-8", true),
        "js" | "mjs" | "cjs" => ("text/javascript; charset=utf-8", true),
        "json" | "map" | "geojson" => ("application/json; charset=utf-8", true),
        "jsonld" => ("application/ld+json; charset=utf-8", true),
        "webmanifest" => ("application/manifest+json; charset=utf-8", true),
        "xml" | "xsl" => ("application/xml; charset=utf-8", true),
        "rss" => ("application/rss+xml; charset=utf-8", true),
        "atom" => ("application/atom+xml; charset=utf-8", true),
        "svg" => ("image/svg+xml; charset=utf-8", true),
        "txt" | "text" => ("text/plain; charset=utf-8", true),
        "md" | "markdown" => ("text/markdown; charset=utf-8", true),
        "csv" => ("text/csv; charset=utf-8", true),
        "tsv" => ("text/tab-separated-values; charset=utf-8", true),
        "ics" => ("text/calendar; charset=utf-8", true),
        "vtt" => ("text/vtt; charset=utf-8", true),
        "yaml" | "yml" => ("text/yaml; charset=utf-8", true),
        "toml" => ("application/toml; charset=utf-8", true),
        "wasm" => ("application/wasm", true),
        "png" => ("image/png", false),
        "jpg" | "jpeg" => ("image/jpeg", false),
        "gif" => ("image/gif", false),
        "webp" => ("image/webp", false),
        "avif" => ("image/avif", false),
        "ico" => ("image/x-icon", true),
        "bmp" => ("image/bmp", true),
        "tif" | "tiff" => ("image/tiff", false),
        "woff" => ("font/woff", false),
        "woff2" => ("font/woff2", false),
        "ttf" => ("font/ttf", true),
        "otf" => ("font/otf", true),
        "eot" => ("application/vnd.ms-fontobject", true),
        "mp4" | "m4v" => ("video/mp4", false),
        "webm" => ("video/webm", false),
        "mov" => ("video/quicktime", false),
        "ogv" => ("video/ogg", false),
        "mp3" => ("audio/mpeg", false),
        "m4a" => ("audio/mp4", false),
        "ogg" | "oga" => ("audio/ogg", false),
        "opus" => ("audio/opus", false),
        "wav" => ("audio/wav", false),
        "flac" => ("audio/flac", false),
        "pdf" => ("application/pdf", false),
        "zip" => ("application/zip", false),
        "gz" | "tgz" => ("application/gzip", false),
        "tar" => ("application/x-tar", true),
        "glb" => ("model/gltf-binary", true),
        "gltf" => ("model/gltf+json; charset=utf-8", true),
        "step" | "stp" => ("model/step", true),
        "stl" => ("model/stl", true),
        "obj" => ("model/obj", true),
        "3mf" => ("model/3mf", false),
        _ => ("application/octet-stream", false),
    }
}

#[cfg(test)]
mod tests {
    use super::for_name;

    #[test]
    fn types() {
        assert_eq!(for_name("index.html").0, "text/html; charset=utf-8");
        assert_eq!(for_name("A.CSS").0, "text/css; charset=utf-8");
        assert_eq!(for_name("m.mjs").0, "text/javascript; charset=utf-8");
        assert_eq!(
            for_name("apple-app-site-association").0,
            "application/json; charset=utf-8"
        );
        assert_eq!(for_name("x.wasm"), ("application/wasm", true));
        assert_eq!(for_name("x.glb").0, "model/gltf-binary");
        assert_eq!(for_name("part.step").0, "model/step");
        assert_eq!(for_name("part.STP").0, "model/step");
        assert_eq!(for_name("movie.mp4"), ("video/mp4", false));
        assert_eq!(for_name("README").0, "application/octet-stream");
        assert_eq!(for_name(".bashrc").0, "application/octet-stream");
        assert_eq!(for_name("x.unknown").0, "application/octet-stream");
    }
}
