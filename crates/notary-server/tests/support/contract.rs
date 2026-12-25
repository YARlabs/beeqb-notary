//! Compares what the server receives and answers with `ui/openapi.json`. The helpers of the test
//! suites call it for every request, so the document cannot drift away from the server.

use std::sync::LazyLock;

use serde_json::Value;

pub static DOCUMENT: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../ui/openapi.json")).expect("openapi.json is valid")
});

/// The documented path that `path` is an instance of.
pub fn documented_path(path: &str) -> Option<&'static str> {
    let segments = |p: &str| p.split('/').map(str::to_string).collect::<Vec<_>>();
    let wanted = segments(path);
    let matches = |p: &str, placeholders: bool| {
        let parts = segments(p);
        parts.len() == wanted.len()
            && parts
                .iter()
                .zip(&wanted)
                .all(|(a, b)| a == b || (placeholders && a.starts_with('{')))
    };
    let paths = DOCUMENT["paths"].as_object().unwrap();
    [false, true]
        .into_iter()
        .find_map(|p| paths.keys().find(|k| matches(k, p)))
        .map(String::as_str)
}

/// `request` is checked only if the server accepted it, and may have more fields than documented.
pub fn check(method: &str, uri: &str, request: &[u8], status: u16, answer: &Value) {
    let path = uri.split('?').next().unwrap();
    let Some(documented) = documented_path(path) else {
        assert!(
            status == 404 || status == 400,
            "{path} is not in openapi.json"
        );
        return;
    };
    let op = &DOCUMENT["paths"][documented][method.to_lowercase()];
    if op.is_null() {
        assert_eq!(status, 405, "{method} {documented} is not in openapi.json");
        return;
    }
    let at = format!("{method} {documented} {status}");
    let schema = |content: &Value| content["content"]["application/json"]["schema"].clone();
    if status >= 400 {
        // Refused by the framework before a handler ran: plain text.
        if !answer.is_null() && answer != &serde_json::json!({}) {
            let error = &DOCUMENT["components"]["responses"]["Error"];
            assert_eq!(
                valid(answer, &schema(error), true),
                Ok(()),
                "{at}: {answer}"
            );
        }
        return;
    }
    let response = &op["responses"][status.to_string()];
    assert!(
        !response.is_null(),
        "{at}: the status is not in openapi.json"
    );
    let expected = schema(response);
    if !expected.is_null() {
        assert_eq!(valid(answer, &expected, true), Ok(()), "{at}: {answer}");
    }
    let expected = schema(&op["requestBody"]);
    if !expected.is_null() {
        let request: Value = serde_json::from_slice(request).unwrap();
        assert_eq!(valid(&request, &expected, false), Ok(()), "{at}: {request}");
    }
}

/// The part of JSON Schema that the document uses. `strict`: no fields it does not mention.
fn valid(value: &Value, schema: &Value, strict: bool) -> Result<(), String> {
    if let Some(name) = schema["$ref"].as_str() {
        let target = DOCUMENT.pointer(name.trim_start_matches('#')).expect(name);
        return valid(value, target, strict);
    }
    if let Some(options) = schema["oneOf"].as_array() {
        let results: Vec<_> = options.iter().map(|o| valid(value, o, strict)).collect();
        return match results.iter().any(Result::is_ok) {
            true => Ok(()),
            false => Err(format!("{results:?}")),
        };
    }
    let kind = match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_f64() => "number",
        Value::Number(_) => "integer",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    let fits = match &schema["type"] {
        Value::Null => true,
        Value::Array(kinds) => kinds.iter().any(|k| k == kind),
        expected => expected == kind,
    };
    if !fits {
        return Err(format!("{value} is not {}", schema["type"]));
    }
    if value.is_null() {
        return Ok(());
    }
    if let Some(options) = schema["enum"].as_array()
        && !options.contains(value)
    {
        return Err(format!("{value} is not one of {options:?}"));
    }
    if let (Some(pattern), Some(text)) = (schema["pattern"].as_str(), value.as_str()) {
        let (prefix, rest) = pattern.trim_start_matches('^').split_once('[').unwrap();
        let length: usize = rest[rest.find('{').unwrap() + 1..rest.len() - 2]
            .parse()
            .unwrap();
        if !text.starts_with(prefix) || text.len() != prefix.len() + length {
            return Err(format!("{text} does not match {pattern}"));
        }
    }
    for item in value.as_array().into_iter().flatten() {
        valid(item, &schema["items"], strict)?;
    }
    if let (Some(fields), Some(known)) = (value.as_object(), schema["properties"].as_object()) {
        for name in schema["required"].as_array().into_iter().flatten() {
            if !fields.contains_key(name.as_str().unwrap()) {
                return Err(format!("{name} is missing"));
            }
        }
        for (name, field) in fields {
            match known.get(name) {
                Some(s) => valid(field, s, strict).map_err(|e| format!("{name}: {e}"))?,
                None if strict && schema["additionalProperties"] != true => {
                    return Err(format!("{name} is not documented"));
                }
                None => {}
            }
        }
    }
    Ok(())
}
