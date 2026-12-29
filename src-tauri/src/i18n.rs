//! Text for people. Code holds the English text, and `locales/<language>.json` maps it to a
//! translation, so results saved in one language can be read in another.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::types::Language;

/// An English template such as `Could not connect to {host}` and the values for its `{names}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Message { pub text: String, pub params: BTreeMap<String, Param> }

/// Data goes in as it is. A nested message is translated too.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(untagged)]
#[ts(export)]
pub enum Param { Text(String), Message(Message) }

/// Builds a [`Message`]: `tr!("Could not connect to {host}", host = url.host())`. Like `format!`, it
/// only borrows the values.
#[macro_export]
macro_rules! tr {
    (@param $name:ident) => { (stringify!($name).to_owned(), $crate::i18n::Param::from(&$name)) };
    (@param $name:ident $value:expr) => { (stringify!($name).to_owned(), $crate::i18n::Param::from(&$value)) };
    ($text:literal $(, $name:ident $(= $value:expr)?)* $(,)?) => {
        $crate::i18n::Message { text: $text.to_owned(), params: [$($crate::tr!(@param $name $($value)?)),*].into() }
    };
}

static THAI: LazyLock<HashMap<String, String>> =
    LazyLock::new(|| serde_json::from_str(include_str!("../../locales/th.json")).expect("locales/th.json maps text to text"));

impl Message {
    pub fn render(&self, language: Language) -> String {
        let translation = match language { Language::English => None, Language::Thai => THAI.get(&self.text) };
        let template = translation.unwrap_or(&self.text);
        let mut out = String::with_capacity(template.len());
        let mut rest = template.as_str();
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            rest = &rest[open..];
            let found = rest.find('}').and_then(|close| Some((close, self.params.get(&rest[1..close])?)));
            let Some((close, value)) = found else { out.push('{'); rest = &rest[1..]; continue };
            match value {
                Param::Text(text) => out.push_str(text),
                Param::Message(message) => out.push_str(&message.render(language)),
            }
            rest = &rest[close + 1..];
        }
        out + rest
    }

    /// Rewrites the data inside, such as to redact it. The template holds none.
    pub fn map_data(&mut self, change: &mut impl FnMut(&mut String)) {
        // Text without a template came from elsewhere, so it is data itself.
        if self.params.is_empty() && !THAI.contains_key(&self.text) { change(&mut self.text); }
        for value in self.params.values_mut() {
            match value { Param::Text(text) => change(text), Param::Message(message) => message.map_data(change) }
        }
    }
}

/// In English, for logs, tests and evidence.
impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.render(Language::English)) }
}

/// Text from outside the app, such as an operating system error. It has no translation.
impl From<String> for Message {
    fn from(text: String) -> Self { Self { text, params: BTreeMap::new() } }
}
impl From<&str> for Message {
    fn from(text: &str) -> Self { text.to_owned().into() }
}

impl From<&Message> for Param {
    fn from(message: &Message) -> Self { Self::Message(message.clone()) }
}
impl From<&crate::error::AppError> for Param {
    fn from(error: &crate::error::AppError) -> Self { Self::Message(error.clone().into_message()) }
}
macro_rules! data { ($($t:ty),*) => { $(impl From<&$t> for Param { fn from(value: &$t) -> Self { Self::Text(value.to_string()) } })* }; }
data!(
    String, &String, &str, &&str, u8, u16, u32, u64, usize, i32, i64, std::path::Display<'_>, chrono::format::DelayedFormat<chrono::format::StrftimeItems<'_>>,
    serde_json::Error, std::io::Error, tokio::task::JoinError, tauri::Error, rustls::Error, reqwest::Error, regex::Error, keyring::Error,
    anthropic::CallError, anthropic::StreamError
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_reads_in_both_languages_with_nested_messages_and_odd_data() {
        let cause = tr!("{host} did not answer within {seconds} seconds", host = "a{b}.example", seconds = 30);
        let message = tr!("Could not fetch metrics from CloudWatch: {error}", error = cause);
        assert_eq!(message.to_string(), "Could not fetch metrics from CloudWatch: a{b}.example did not answer within 30 seconds");
        assert_eq!(message.render(Language::Thai), "ดึง metric จาก CloudWatch ไม่ได้: a{b}.example ไม่ตอบภายใน 30 วินาที");
        assert_eq!(Message::from("raw {x} text").render(Language::Thai), "raw {x} text");
        let wire = serde_json::to_string(&message).unwrap();
        assert_eq!(serde_json::from_str::<Message>(&wire).unwrap(), message);
    }

    #[test]
    fn data_can_be_rewritten_but_not_the_template() {
        let mut message = tr!("{path}: could not be read: {reason}", path = "a.txt", reason = Message::from("bad"));
        message.map_data(&mut |s| *s = s.to_uppercase());
        assert_eq!(message.to_string(), "A.TXT: could not be read: BAD");
    }
}
