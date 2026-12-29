//! Small helpers over untyped YAML.

pub use serde_yaml_ng::Value;

/// Parses one document and applies `<<` merge keys.
pub fn parse(text: &str) -> Result<Value, serde_yaml_ng::Error> {
    let mut value: Value = serde_yaml_ng::from_str(text)?;
    value.apply_merge()?;
    Ok(value)
}

/// Follows `a.b.c`.
pub fn at<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(value, |v, key| v.get(key)).filter(|v| !v.is_null())
}

/// A scalar as text. YAML turns an unquoted `5432` or `yes` into another type.
pub fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub fn text_at(value: &Value, path: &str) -> Option<String> { at(value, path).and_then(text) }

pub fn list<'a>(value: &'a Value, path: &str) -> &'a [Value] {
    at(value, path).and_then(Value::as_sequence).map_or(&[], Vec::as_slice)
}

pub fn is_true(value: &Value, path: &str) -> bool { at(value, path).and_then(Value::as_bool) == Some(true) }

pub fn entries<'a>(value: &'a Value, path: &str) -> impl Iterator<Item = (&'a str, &'a Value)> {
    at(value, path).and_then(Value::as_mapping).into_iter().flatten().filter_map(|(k, v)| Some((k.as_str()?, v)))
}
