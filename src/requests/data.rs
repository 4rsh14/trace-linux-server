use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::Value;
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read},
    path::Path,
};

const MAX_FILE: u64 = 32 * 1024 * 1024;
const MAX_LINE: u64 = 2 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 5000;
pub const MAX_BODY: usize = 512 * 1024;

#[derive(Deserialize)]
struct Archive {
    log: Log,
}
#[derive(Deserialize)]
struct Log {
    entries: Vec<Value>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    #[default]
    Text,
    Json,
    Headers,
    Form,
    Hex,
}
impl Format {
    pub const ALL: [Self; 5] = [Self::Json, Self::Text, Self::Headers, Self::Form, Self::Hex];
    pub fn label(self) -> &'static str {
        match self {
            Self::Text => "Text",
            Self::Json => "JSON",
            Self::Form => "Form",
            Self::Hex => "Hex",
            Self::Headers => "Headers",
        }
    }
}

#[derive(Debug, Default)]
pub struct Message {
    pub mime: String,
    pub headers: String,
    pub body: Option<Vec<u8>>,
    pub note: String,
    pub size: Option<u64>,
    pub version: String,
}
#[derive(Debug)]
pub struct Exchange {
    pub method: String,
    pub url: String,
    pub status: String,
    pub time: String,
    pub duration: String,
    pub sides: [Message; 2],
}
fn string(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or_default().into()
}
fn sensitive(name: &str) -> bool {
    let key = name.to_ascii_lowercase().replace(['-', '_'], "");
    [
        "authorization",
        "cookie",
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "sessionid",
        "credential",
        "csrf",
        "signature",
    ]
    .iter()
    .any(|part| key.contains(part))
        || matches!(key.as_str(), "key" | "auth" | "pwd")
}
fn clean_url(raw: &str) -> String {
    let Ok(mut url) = url::Url::parse(raw) else {
        return "[invalid URL]".into();
    };
    if !matches!(url.scheme(), "http" | "https" | "ws" | "wss") {
        return "[non-HTTP URL]".into();
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_fragment(None);
    if url.query_pairs().any(|(k, _)| sensitive(&k)) {
        let pairs: Vec<_> = url
            .query_pairs()
            .map(|(k, v)| {
                let val = if sensitive(&k) {
                    "[hidden]".into()
                } else {
                    v.into_owned()
                };
                (k.into_owned(), val)
            })
            .collect();
        url.query_pairs_mut().clear().extend_pairs(pairs);
    }
    url.into()
}
fn mask(v: &mut Value) -> bool {
    let mut changed = false;
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if sensitive(k) {
                    *val = Value::String("[hidden]".into());
                    changed = true;
                } else {
                    changed |= mask(val);
                }
            }
        }
        Value::Array(list) => {
            for item in list {
                changed |= mask(item);
            }
        }
        _ => {}
    }
    changed
}
fn form_data(bytes: &[u8], as_lines: bool) -> String {
    let mut enc = url::form_urlencoded::Serializer::new(String::new());
    let mut lines = Vec::new();
    for (k, v) in url::form_urlencoded::parse(bytes) {
        let val = if sensitive(&k) { "[hidden]" } else { &v };
        if as_lines {
            lines.push(format!("{k} = {val}"));
        } else {
            enc.append_pair(&k, val);
        }
    }
    if as_lines {
        lines.join("\n")
    } else {
        enc.finish()
    }
}
impl Message {
    fn parse(side: &Value, sent: bool) -> Self {
        let part = &side[if sent { "postData" } else { "content" }];
        let mut msg = Self {
            mime: string(part, "mimeType"),
            version: string(side, "httpVersion"),
            size: side["bodySize"].as_u64().or_else(|| part["size"].as_u64()),
            ..Default::default()
        };
        for header in side["headers"].as_array().into_iter().flatten() {
            let name = string(header, "name");
            let value = if sensitive(&name) {
                "[hidden]".into()
            } else {
                string(header, "value")
            };
            if msg.mime.is_empty() && name.eq_ignore_ascii_case("content-type") {
                msg.mime = value.clone()
            }
            msg.headers.push_str(&format!("{name}: {value}\n"));
        }
        let data = if let Some(text) = part["text"].as_str() {
            let encoding = part["encoding"].as_str().unwrap_or_default();
            if encoding.eq_ignore_ascii_case("base64") {
                if text.len() > MAX_BODY * 2 {
                    msg.note = "Encoded body exceeds the preview limit".into();
                    return msg;
                }
                match STANDARD.decode(text) {
                    Ok(v) => v,
                    Err(_) => {
                        msg.note = "Invalid Base64 body".into();
                        return msg;
                    }
                }
            } else if encoding.is_empty() {
                text.as_bytes().to_vec()
            } else {
                msg.note = format!("Unsupported encoding: {encoding}");
                return msg;
            }
        } else if let Some(params) = part["params"].as_array() {
            let mut enc = url::form_urlencoded::Serializer::new(String::new());
            for item in params {
                enc.append_pair(&string(item, "name"), &string(item, "value"));
            }
            msg.note = "Form fields reconstructed from the archive".into();
            enc.finish().into_bytes()
        } else {
            msg.note = if msg.size == Some(0) {
                "Empty body"
            } else {
                "Body not included in this capture"
            }
            .into();
            return msg;
        };
        if data.len() > MAX_BODY {
            msg.note = format!(
                "Body is {} bytes, above the 512 KiB preview limit",
                data.len()
            );
            return msg;
        }
        let mut data = data;
        if let Ok(mut value) = serde_json::from_slice::<Value>(&data) {
            if mask(&mut value) {
                data = value.to_string().into_bytes();
            }
        } else if msg.mime.to_lowercase().contains("x-www-form-urlencoded")
            || part["params"].is_array()
        {
            data = form_data(&data, false).into_bytes();
        }
        msg.body = Some(data);
        msg
    }
    pub fn preferred(&self) -> Format {
        let Some(data) = &self.body else {
            return Format::Headers;
        };
        if serde_json::from_slice::<Value>(data).is_ok() {
            Format::Json
        } else if self.mime.to_lowercase().contains("x-www-form-urlencoded")
            || self.note.starts_with("Form fields")
        {
            Format::Form
        } else if std::str::from_utf8(data).is_err() || data.contains(&0) {
            Format::Hex
        } else {
            Format::Text
        }
    }
    pub fn render(&self, format: Format) -> Result<String, String> {
        if format == Format::Headers {
            return if self.headers.is_empty() {
                Err("No headers provided".into())
            } else {
                Ok(self.headers.clone())
            };
        }
        let Some(data) = &self.body else {
            return Err(self.note.clone());
        };
        if data.is_empty() {
            return Err("Empty body".into());
        }
        match format {
            Format::Json => {
                let v: Value = serde_json::from_slice(data)
                    .map_err(|err| format!("Invalid JSON ({err}). Try Text."))?;
                serde_json::to_string_pretty(&v).map_err(|e| e.to_string())
            }
            Format::Text => std::str::from_utf8(data)
                .map(str::to_owned)
                .map_err(|_| "Body is not UTF-8. Try Hex.".into()),
            Format::Form => {
                if data.contains(&b'=') {
                    Ok(form_data(data, true))
                } else {
                    Err("No URL-encoded fields found".into())
                }
            }
            Format::Hex => {
                use std::fmt::Write;
                let mut out = String::new();
                for (idx, row) in data.chunks(16).enumerate() {
                    let _ = write!(out, "{:08X}   ", idx * 16);
                    for b in row {
                        let _ = write!(out, "{b:02X} ");
                    }
                    out.push_str(&"   ".repeat(16 - row.len()));
                    out.push_str("  ");
                    for &b in row {
                        out.push(if b.is_ascii_graphic() || b == 32 {
                            b as char
                        } else {
                            '.'
                        });
                    }
                    out.push('\n');
                }
                Ok(out)
            }
            Format::Headers => unreachable!(),
        }
    }
}
impl Exchange {
    pub fn parse(v: &Value) -> io::Result<Self> {
        let request = &v["request"];
        let response = &v["response"];
        if !request["url"].is_string() || !response.is_object() {
            return Err(io::Error::other("Expected an HTTP request and response"));
        }
        let method = string(request, "method");
        let url = clean_url(request["url"].as_str().unwrap_or_default());
        let status = format!(
            "{} {}",
            response["status"]
                .as_u64()
                .map(|n| n.to_string())
                .unwrap_or_else(|| "—".into()),
            string(response, "statusText")
        )
        .trim()
        .to_string();
        let time = string(v, "startedDateTime");
        let duration = v["time"]
            .as_f64()
            .filter(|ms| *ms >= 0.)
            .map(|ms| format!("{ms:.1} ms"))
            .unwrap_or_default();
        Ok(Self {
            method,
            url,
            status,
            time,
            duration,
            sides: [
                Message::parse(request, true),
                Message::parse(response, false),
            ],
        })
    }
    pub fn weight(&self) -> usize {
        self.sides
            .iter()
            .map(|s| {
                s.headers.len()
                    + s.mime.len()
                    + s.body.as_ref().map_or(0, Vec::len)
                    + s.note.len()
                    + s.version.len()
            })
            .sum::<usize>()
            + self.url.len()
            + self.method.len()
            + self.status.len()
            + self.time.len()
            + self.duration.len()
    }
}
pub fn load(path: &Path) -> io::Result<Vec<Exchange>> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() > MAX_FILE {
        return Err(io::Error::other("Choose a HAR file up to 32 MiB"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    let har: Archive =
        serde_json::from_slice(bytes.strip_prefix(&[239, 187, 191]).unwrap_or(&bytes))?;
    if har.log.entries.is_empty() || har.log.entries.len() > MAX_ENTRIES {
        return Err(io::Error::other("Expected 1 to 5,000 HAR entries"));
    }
    har.log.entries.iter().map(Exchange::parse).collect()
}

pub struct Feed {
    reader: BufReader<File>,
    partial: Vec<u8>,
    pub skipped: u64,
}
impl Feed {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("Choose a regular JSONL file"));
        }
        Ok(Self {
            reader: BufReader::new(file),
            partial: vec![],
            skipped: 0,
        })
    }
    pub fn poll(&mut self) -> io::Result<Vec<Exchange>> {
        let mut batch = vec![];
        let mut budget = MAX_LINE;
        for _ in 0..64 {
            let n = (&mut self.reader)
                .take(budget)
                .read_until(b'\n', &mut self.partial)?;
            if self.partial.len() as u64 > MAX_LINE {
                return Err(io::Error::other("HTTP log line exceeds 2 MiB"));
            }
            if n == 0 || self.partial.last() != Some(&b'\n') {
                break;
            }
            budget -= n as u64;
            let line = self
                .partial
                .strip_prefix(&[239, 187, 191])
                .unwrap_or(&self.partial);
            if !line.iter().all(u8::is_ascii_whitespace) {
                match serde_json::from_slice::<Value>(line)
                    .map_err(io::Error::from)
                    .and_then(|v| Exchange::parse(&v))
                {
                    Ok(e) => batch.push(e),
                    Err(_) => self.skipped += 1,
                }
            }
            self.partial.clear();
        }
        Ok(batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn reads_both_sides() {
        let items = load(Path::new("examples/sample.har")).unwrap();
        assert_eq!(items.len(), 3);
        assert!(
            items[0].sides[0]
                .render(Format::Json)
                .unwrap()
                .contains("report.pdf")
        );
        assert!(
            items[0].sides[1]
                .render(Format::Json)
                .unwrap()
                .contains("filesReceived")
        );
        assert_eq!(
            items[1].sides[1].render(Format::Text).unwrap(),
            "Service ready."
        );
        assert!(
            items[2].sides[0]
                .render(Format::Form)
                .unwrap()
                .contains("theme = dark")
        );
    }
    #[test]
    fn masked_before_copy_or_hex() {
        let item=Exchange::parse(&json!({"request":{"url":"https://example.org/?api_key=HIDEME","headers":[{"name":"Authorization","value":"HIDEME"}],"postData":{"text":"{\"password\":\"HIDEME\"}"}},"response":{"content":{"encoding":"base64","text":"AP8="}}})).unwrap();
        assert!(!format!("{item:?}").contains("HIDEME"));
        assert_eq!(item.sides[1].preferred(), Format::Hex);
        assert!(item.sides[1].render(Format::Hex).unwrap().contains("00 FF"));
        assert!(item.sides[1].render(Format::Json).is_err());
    }
    #[test]
    fn partial_lines_wait_for_newline() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("trace-http-{}.jsonl", std::process::id()));
        let mut output = File::create_new(&path).unwrap();
        let line = include_str!("../../examples/requests.jsonl")
            .lines()
            .next()
            .unwrap();
        output.write_all(&line.as_bytes()[..21]).unwrap();
        let mut feed = Feed::open(&path).unwrap();
        assert!(feed.poll().unwrap().is_empty());
        writeln!(output, "{}\ninvalid", &line[21..]).unwrap();
        assert_eq!(feed.poll().unwrap().len(), 1);
        assert_eq!(feed.skipped, 1);
        assert!(feed.poll().unwrap().is_empty());
        drop(feed);
        drop(output);
        std::fs::remove_file(path).unwrap();
    }
}
