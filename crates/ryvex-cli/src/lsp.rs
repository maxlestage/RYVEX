//! `ryvex ir lsp`: a language server for files of the IR, over standard input
//! and output. Editors get the errors of the parser and of the verifier as
//! diagnostics while typing, and the type of a value under the cursor.

use crate::json::{self, Json};
use std::collections::HashMap;
use std::io::{BufRead, Write};

/// A JSON string, quoted and escaped.
fn q(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn send(out: &mut impl Write, body: &str) -> std::io::Result<()> {
    write!(out, "Content-Length: {}\r\n\r\n{body}", body.len())?;
    out.flush()
}

/// Reads one message: headers, a blank line, then `Content-Length` bytes.
fn receive(input: &mut impl BufRead) -> std::io::Result<Option<String>> {
    let mut len = None;
    loop {
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some(v) = line.strip_prefix("Content-Length:") {
            len = v.trim().parse::<usize>().ok();
        }
    }
    let Some(len) = len else { return Ok(None) };
    let mut buf = vec![0; len];
    input.read_exact(&mut buf)?;
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

/// Errors of a text, as (line from 0, message).
pub fn diagnose(text: &str) -> Vec<(usize, String)> {
    let m = match ryvex_ir::parse::module(text) {
        Ok(m) => m,
        Err(e) => {
            // "line N: message"
            let (line, msg) = e
                .message
                .strip_prefix("line ")
                .and_then(|rest| rest.split_once(": "))
                .and_then(|(n, msg)| Some((n.parse::<usize>().ok()?.saturating_sub(1), msg.to_string())))
                .unwrap_or((0, e.message.clone()));
            return vec![(line, msg)];
        }
    };
    match ryvex_ir::verify::module(&m) {
        Ok(()) => vec![],
        Err(e) => {
            // "@name: message": the line of the function, or of the value named.
            let line = e
                .message
                .strip_prefix('@')
                .and_then(|rest| rest.split_once(':'))
                .and_then(|(name, rest)| {
                    let start = text.lines().position(|l| l.contains(&format!("fn @{name}(")))?;
                    let value = rest.split_whitespace().find(|w| w.starts_with('v') && w[1..].parse::<u32>().is_ok());
                    let at = value.and_then(|v| {
                        let v = v.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
                        text.lines().skip(start).position(|l| l.trim_start().starts_with(&format!("{v}:")))
                    });
                    Some(start + at.unwrap_or(0))
                })
                .unwrap_or(0);
            vec![(line, e.message)]
        }
    }
}

/// The type of the value under the cursor, from its definition.
fn hover(text: &str, line: usize, col: usize) -> Option<String> {
    let l = text.lines().nth(line)?;
    let bytes = l.as_bytes();
    let mut start = col.min(bytes.len());
    while start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
        start -= 1;
    }
    let mut end = col.min(bytes.len());
    while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
        end += 1;
    }
    let word = &l[start..end];
    if !word.starts_with('v') || word[1..].parse::<u32>().is_err() {
        return None;
    }
    // The definition in the same function: the nearest `fn` above.
    let lines: Vec<&str> = text.lines().collect();
    let func = (0..=line).rev().find(|&i| lines[i].contains("fn @"))?;
    let def = lines[func..]
        .iter()
        .take_while(|l| !l.starts_with('}'))
        .find(|l| l.trim_start().starts_with(&format!("{word}:")))?;
    Some(format!("`{}`", def.trim()))
}

pub fn serve() -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut out = std::io::stdout();
    let mut docs: HashMap<String, String> = HashMap::new();
    let io = |e: std::io::Error| e.to_string();
    while let Some(body) = receive(&mut input).map_err(io)? {
        let Ok(msg) = json::parse(&body) else { continue };
        let method = msg.get("method").and_then(Json::as_str).unwrap_or("");
        let id = match msg.get("id") {
            Some(Json::Number(n)) => Some(n.clone()),
            Some(Json::String(s)) => Some(q(s)),
            _ => None,
        };
        let params = msg.get("params");
        match method {
            "initialize" => {
                let result =
                    r#"{"capabilities":{"textDocumentSync":1,"hoverProvider":true},"serverInfo":{"name":"ryvex"}}"#;
                send(&mut out, &format!(r#"{{"jsonrpc":"2.0","id":{},"result":{result}}}"#, id.unwrap_or("0".into())))
                    .map_err(io)?;
            }
            "textDocument/didOpen" | "textDocument/didChange" => {
                let doc = params.and_then(|p| p.get("textDocument"));
                let uri = doc.and_then(|d| d.get("uri")).and_then(Json::as_str).unwrap_or("").to_string();
                let text = if method == "textDocument/didOpen" {
                    doc.and_then(|d| d.get("text")).and_then(Json::as_str).map(str::to_string)
                } else {
                    params
                        .and_then(|p| p.get("contentChanges"))
                        .and_then(|c| c.as_array().last())
                        .and_then(|c| c.get("text"))
                        .and_then(Json::as_str)
                        .map(str::to_string)
                };
                let Some(text) = text else { continue };
                let diags: Vec<String> = diagnose(&text)
                    .into_iter()
                    .map(|(line, m)| {
                        format!(
                            r#"{{"range":{{"start":{{"line":{line},"character":0}},"end":{{"line":{line},"character":200}}}},"severity":1,"source":"ryvex","message":{}}}"#,
                            q(&m)
                        )
                    })
                    .collect();
                let note = format!(
                    r#"{{"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{{"uri":{},"diagnostics":[{}]}}}}"#,
                    q(&uri),
                    diags.join(",")
                );
                docs.insert(uri, text);
                send(&mut out, &note).map_err(io)?;
            }
            "textDocument/hover" => {
                let uri = params.and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(Json::as_str);
                let pos = params.and_then(|p| p.get("position"));
                let num = |k: &str| match pos.and_then(|p| p.get(k)) {
                    Some(Json::Number(n)) => n.parse::<usize>().ok(),
                    _ => None,
                };
                let found = match (uri.and_then(|u| docs.get(u)), num("line"), num("character")) {
                    (Some(text), Some(l), Some(c)) => hover(text, l, c),
                    _ => None,
                };
                let result = match found {
                    Some(h) => format!(r#"{{"contents":{{"kind":"markdown","value":{}}}}}"#, q(&h)),
                    None => "null".into(),
                };
                send(&mut out, &format!(r#"{{"jsonrpc":"2.0","id":{},"result":{result}}}"#, id.unwrap_or("0".into())))
                    .map_err(io)?;
            }
            "shutdown" => {
                send(&mut out, &format!(r#"{{"jsonrpc":"2.0","id":{},"result":null}}"#, id.unwrap_or("0".into())))
                    .map_err(io)?;
            }
            "exit" => return Ok(()),
            _ => {
                // Requests we do not know get an empty answer; notifications nothing.
                if let Some(id) = id {
                    send(&mut out, &format!(r#"{{"jsonrpc":"2.0","id":{id},"result":null}}"#)).map_err(io)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_point_at_lines() {
        assert!(diagnose("fn @f() {\nb0:\n  ret\n}\n").is_empty());
        let d = diagnose("fn @f() {\nb0:\n  v0:i64 = frobnicate\n  ret\n}\n");
        assert_eq!(d[0].0, 2);
        let d = diagnose("fn @f() -> i64 {\nb0:\n  v0:i32 = iconst 1\n  ret v0\n}\n");
        assert_eq!(d[0].0, 0, "{d:?}");
        assert_eq!(
            hover("fn @f() -> i32 {\nb0:\n  v0:i32 = iconst 1\n  ret v0\n}\n", 3, 7).unwrap(),
            "`v0:i32 = iconst 1`"
        );
    }
}
