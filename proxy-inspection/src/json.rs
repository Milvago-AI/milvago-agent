use serde::{de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor}, Deserializer};
use serde_json::value::RawValue;
use std::{collections::BTreeSet, fmt};

/// A closed schema compiled by a trusted route adapter, never supplied by a page.
pub enum Schema {
    Text,
    /// Inspect a structural value, but refuse any attempted text modification.
    Protected(Box<Schema>),
    /// Decode JSON contained in a string using the same unit and resource budget.
    JsonString(Box<Schema>),
    /// A finite object union selected by its decoded tag, without retry fallback.
    TaggedObject { tag: String, variants: Vec<(String, Vec<Field>)> },
    /// A compiled validator for a data subtree. Every key, string and number is
    /// inspected; the original subtree is immutable, including numeric precision.
    CheckedJson(fn(&super::JsonData) -> bool),
    /// Fixed protocol constants from the qualified decoder, never request-derived.
    Choice(Vec<String>),
    /// Fixed canonical integer constants from the qualified decoder. A wire
    /// value must never generate this list or become uninspected metadata.
    NumberChoice(Vec<u64>),
    Number,
    Boolean,
    Null,
    Array(Box<Schema>),
    /// A text value or a nonempty array of the compiled item schema. Selection
    /// is by JSON type, never by retrying a failed or partially decoded branch.
    TextOrArray(Box<Schema>),
    Object(Vec<Field>),
}

pub struct Field {
    pub name: String,
    pub required: bool,
    pub schema: Schema,
}

impl Schema {
    pub(crate) fn valid(&self, depth: usize, nodes: &mut usize) -> bool {
        *nodes += 1;
        if depth > 16 || *nodes > 256 { return false; }
        match self {
            Self::Protected(item) | Self::JsonString(item) => item.valid(depth + 1, nodes),
            Self::TaggedObject { tag, variants } => {
                let mut seen = BTreeSet::new();
                !tag.is_empty() && tag.len() <= 128 && (1..=32).contains(&variants.len())
                    && variants.iter().all(|(value, fields)| {
                        !value.is_empty() && value.len() <= 128 && seen.insert(value)
                            && fields.iter().any(|field| field.name == *tag && field.required
                                && matches!(&field.schema, Self::Choice(values) if values == &[value.clone()]))
                            && Self::valid_fields(fields, depth + 1, nodes)
                    })
            }
            Self::Array(item) | Self::TextOrArray(item) => item.valid(depth + 1, nodes),
            Self::Object(fields) => Self::valid_fields(fields, depth, nodes),
            Self::Choice(values) => {
                let mut seen = BTreeSet::new();
                (1..=128).contains(&values.len()) && values.iter().all(|value| {
                    !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
                        && seen.insert(value)
                })
            }
            Self::NumberChoice(values) => {
                let mut seen = BTreeSet::new();
                (1..=128).contains(&values.len()) && values.iter().all(|value| seen.insert(*value))
            }
            _ => true,
        }
    }

    pub(crate) fn valid_fields(fields: &[Field], depth: usize, nodes: &mut usize) -> bool {
        let mut names = BTreeSet::new();
        fields.len() <= 64 && fields.iter().all(|field| {
            !field.name.is_empty() && field.name.len() <= 128
                && field.name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                && names.insert(&field.name) && field.schema.valid(depth + 1, nodes)
        })
    }
}

pub(crate) enum Node {
    Text(usize),
    Scalar(Box<RawValue>),
    Array(Vec<Node>),
    Object(Vec<(String, Node)>),
    JsonString(Box<Node>),
    Protected { node: Box<Node>, start: usize, original: Vec<String> },
}

impl Node {
    pub(crate) fn encode(&self, texts: &[String], out: &mut Vec<u8>) -> Result<(), ()> {
        match self {
            Self::Protected { node, start, original } => {
                if texts.get(*start..start + original.len()) != Some(original.as_slice()) { return Err(()); }
                node.encode(texts, out)?;
            }
            Self::JsonString(node) => {
                let mut inner = Vec::new();
                node.encode(texts, &mut inner)?;
                let inner = std::str::from_utf8(&inner).map_err(|_| ())?;
                serde_json::to_writer(&mut *out, inner).map_err(|_| ())?;
            }
            Self::Text(index) => serde_json::to_writer(&mut *out, texts.get(*index).ok_or(())?).map_err(|_| ())?,
            Self::Scalar(raw) => out.extend_from_slice(raw.get().as_bytes()),
            Self::Array(items) => {
                out.push(b'[');
                for (index, item) in items.iter().enumerate() {
                    if index != 0 { out.push(b','); }
                    item.encode(texts, out)?;
                }
                out.push(b']');
            }
            Self::Object(fields) => {
                out.push(b'{');
                for (index, (key, value)) in fields.iter().enumerate() {
                    if index != 0 { out.push(b','); }
                    serde_json::to_writer(&mut *out, key).map_err(|_| ())?;
                    out.push(b':');
                    value.encode(texts, out)?;
                }
                out.push(b'}');
            }
        }
        if out.len() > milvago_proxy_core::MAX_BODY_BYTES { return Err(()); }
        Ok(())
    }
}

struct Seed<'a> {
    schema: &'a Schema,
    texts: &'a mut Vec<String>,
    nodes: &'a mut usize,
    bytes: &'a mut usize,
    depth: usize,
}

impl Seed<'_> {
    fn text<E: de::Error>(self, text: String) -> Result<Node, E> {
        let index = push_text(self.texts, self.bytes, text).map_err(|_| de::Error::custom("text unit limit"))?;
        Ok(Node::Text(index))
    }
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Node;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        *self.nodes += 1;
        if *self.nodes > 16384 || self.depth > 32 { return Err(de::Error::custom("JSON node limit")); }
        match self.schema {
            Schema::Protected(schema) => {
                let start = self.texts.len();
                let node = Seed { schema, texts: self.texts, nodes: self.nodes, bytes: self.bytes, depth: self.depth + 1 }.deserialize(deserializer)?;
                let original = self.texts[start..].to_vec();
                Ok(Node::Protected { node: Box::new(node), start, original })
            }
            Schema::JsonString(schema) => {
                let text = String::deserialize(deserializer)?;
                let mut inner = serde_json::Deserializer::from_str(&text);
                let node = Seed { schema, texts: self.texts, nodes: self.nodes, bytes: self.bytes, depth: self.depth + 1 }
                    .deserialize(&mut inner).map_err(de::Error::custom)?;
                inner.end().map_err(de::Error::custom)?;
                Ok(Node::JsonString(Box::new(node)))
            }
            Schema::TaggedObject { tag, variants } => {
                let raw = Box::<RawValue>::deserialize(deserializer)?;
                let mut probe = serde_json::Deserializer::from_str(raw.get());
                let value = probe.deserialize_map(Tag { name: tag }).map_err(de::Error::custom)?;
                probe.end().map_err(de::Error::custom)?;
                let (_, fields) = variants.iter().find(|(known, _)| *known == value)
                    .ok_or_else(|| de::Error::custom("unqualified JSON tag"))?;
                let mut inner = serde_json::Deserializer::from_str(raw.get());
                let node = Seed { schema: self.schema, texts: self.texts, nodes: self.nodes, bytes: self.bytes, depth: self.depth };
                let node = inner.deserialize_map(Object { seed: node, fields }).map_err(de::Error::custom)?;
                inner.end().map_err(de::Error::custom)?;
                Ok(node)
            }
            Schema::CheckedJson(check) => {
                let raw = Box::<RawValue>::deserialize(deserializer)?;
                let start = self.texts.len();
                let value = super::data::decode(raw.get(), self.texts, self.nodes, self.bytes, self.depth + 1)
                    .map_err(|_| de::Error::custom("invalid data subtree"))?;
                if !check(&value) { return Err(de::Error::custom("unqualified data subtree")); }
                let original = self.texts[start..].to_vec();
                Ok(Node::Protected { node: Box::new(Node::Scalar(raw)), start, original })
            }
            Schema::Text => self.text(String::deserialize(deserializer)?),
            Schema::TextOrArray(_) => deserializer.deserialize_any(self),
            Schema::Object(_) => deserializer.deserialize_map(self),
            Schema::Array(_) => deserializer.deserialize_seq(self),
            schema => {
                let raw = Box::<RawValue>::deserialize(deserializer)?;
                let value = raw.get();
                let valid = match schema {
                    Schema::Choice(choices) => serde_json::from_str::<String>(value).is_ok_and(|s| choices.contains(&s)),
                    Schema::NumberChoice(choices) => value.parse::<u64>().is_ok_and(|number| choices.contains(&number) && number.to_string() == value),
                    Schema::Boolean => matches!(value, "true" | "false"),
                    Schema::Null => value == "null",
                    Schema::Number => value.as_bytes().first().is_some_and(|c| c.is_ascii_digit() || *c == b'-'),
                    _ => false,
                };
                if !valid { return Err(de::Error::custom("unexpected JSON scalar")); }
                Ok(Node::Scalar(raw))
            }
        }
    }
}

use serde::Deserialize;

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Node;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("the qualified JSON schema") }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Node, E> {
        self.visit_string(text.to_owned())
    }

    fn visit_string<E: de::Error>(self, text: String) -> Result<Node, E> {
        if !matches!(self.schema, Schema::TextOrArray(_)) { return Err(de::Error::custom("expected array or object")); }
        self.text(text)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let Schema::Object(fields) = self.schema else { return Err(de::Error::custom("expected object")); };
        let mut seen = BTreeSet::new();
        let mut values = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) { return Err(de::Error::custom("duplicate JSON field")); }
            let field = fields.iter().find(|field| field.name == key).ok_or_else(|| de::Error::custom("unqualified JSON field"))?;
            let value = map.next_value_seed(Seed { schema: &field.schema, texts: self.texts, nodes: self.nodes, bytes: self.bytes, depth: self.depth + 1 })?;
            values.push((key, value));
        }
        if fields.iter().any(|field| field.required && !seen.contains(&field.name)) {
            return Err(de::Error::custom("missing JSON field"));
        }
        Ok(Node::Object(values))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        let (item, nonempty) = match self.schema {
            Schema::Array(item) => (item, false),
            Schema::TextOrArray(item) => (item, true),
            _ => return Err(de::Error::custom("expected array")),
        };
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(Seed { schema: item, texts: self.texts, nodes: self.nodes, bytes: self.bytes, depth: self.depth + 1 })? {
            if values.len() == 2048 { return Err(de::Error::custom("JSON array limit")); }
            values.push(value);
        }
        if nonempty && values.is_empty() { return Err(de::Error::custom("empty text alternative")); }
        Ok(Node::Array(values))
    }
}

#[cfg(test)]
pub(crate) fn decode(body: &[u8], schema: &Schema) -> Result<(Node, Vec<String>), ()> {
    let (node, texts, _) = decode_parts(body, schema, &[], &[])?;
    Ok((node, texts))
}

pub(crate) fn decode_parts(body: &[u8], schema: &Schema, headers: &[(&str, &str)], fields: &[Field]) -> Result<(Node, Vec<String>, usize), ()> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let mut texts = Vec::new();
    let (mut nodes, mut bytes) = (0, 0);
    let node = Seed { schema, texts: &mut texts, nodes: &mut nodes, bytes: &mut bytes, depth: 0 }.deserialize(&mut deserializer).map_err(|_| ())?;
    deserializer.end().map_err(|_| ())?;
    let body_texts = texts.len();
    for field in fields {
        let mut matches = headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case(&field.name));
        let value = matches.next();
        if matches.next().is_some() { return Err(()); }
        let Some((_, value)) = value else { if field.required { return Err(()); } else { continue; } };
        let encoded = serde_json::to_vec(value).map_err(|_| ())?;
        let mut deserializer = serde_json::Deserializer::from_slice(&encoded);
        Seed { schema: &field.schema, texts: &mut texts, nodes: &mut nodes, bytes: &mut bytes, depth: 0 }
            .deserialize(&mut deserializer).map_err(|_| ())?;
        deserializer.end().map_err(|_| ())?;
    }
    if texts.is_empty() { return Err(()); }
    Ok((node, texts, body_texts))
}

pub(crate) fn push_text(texts: &mut Vec<String>, bytes: &mut usize, text: String) -> Result<usize, ()> {
    *bytes = bytes.checked_add(text.len()).ok_or(())?;
    if texts.len() >= milvago_dlp_engine::MAX_LARGE_UNIT_VALUES || *bytes > milvago_dlp_engine::MAX_LARGE_UNIT_TEXT { return Err(()); }
    let index = texts.len(); texts.push(text); Ok(index)
}

struct Tag<'a> { name: &'a str }
impl<'de> Visitor<'de> for Tag<'_> {
    type Value = String;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("a tagged object") }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<String, A::Error> {
        let mut seen = BTreeSet::new(); let mut tag = None;
        while let Some(key) = map.next_key::<String>()? {
            if seen.len() == 64 || !seen.insert(key.clone()) { return Err(de::Error::custom("duplicate or excessive tag fields")); }
            if key == self.name { tag = Some(map.next_value::<String>()?); }
            else { map.next_value::<de::IgnoredAny>()?; }
        }
        tag.ok_or_else(|| de::Error::custom("missing JSON tag"))
    }
}

struct Object<'a> { seed: Seed<'a>, fields: &'a [Field] }
impl<'de> Visitor<'de> for Object<'_> {
    type Value = Node;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("a qualified object variant") }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut seen = BTreeSet::new(); let mut values = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) { return Err(de::Error::custom("duplicate JSON field")); }
            let field = self.fields.iter().find(|field| field.name == key).ok_or_else(|| de::Error::custom("unqualified JSON field"))?;
            let node = map.next_value_seed(Seed { schema: &field.schema, texts: self.seed.texts, nodes: self.seed.nodes, bytes: self.seed.bytes, depth: self.seed.depth + 1 })?;
            values.push((key, node));
        }
        if self.fields.iter().any(|field| field.required && !seen.contains(&field.name)) { return Err(de::Error::custom("missing JSON field")); }
        Ok(Node::Object(values))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn field(name: &str, schema: Schema) -> Field { Field { name: name.into(), required: true, schema } }
    fn tagged() -> Schema { Schema::TaggedObject { tag: "kind".into(), variants: vec![
        ("message".into(), vec![field("kind", Schema::Choice(vec!["message".into()])), field("body", Schema::Text)]),
        ("result".into(), vec![field("kind", Schema::Choice(vec!["result".into()])), field("output", Schema::Text)]),
    ] } }
    #[test]
    fn tagged_objects_select_only_the_decoded_compiled_variant_without_retry() {
        assert!(tagged().valid(0, &mut 0));
        for (input, expected) in [(r#"{"body":"first","kind":"message"}"#, "first"),
            (r#"{"kind":"result","output":"second"}"#, "second")] {
            assert_eq!(decode(input.as_bytes(), &tagged()).unwrap().1, [expected]);
        }
        for input in [r#"{"kind":"other","body":"x"}"#, r#"{"kind":"message","output":"x"}"#,
            r#"{"kind":"message","kind":"result","body":"x"}"#, r#"{"kind":"message","\u006bind":"message","body":"x"}"#,
            r#"{"kind":"message","body":"x","extra":"y"}"#, r#"{"kind":null,"body":"x"}"#, r#"{"body":"x"}"#,
            r#"{"kind":"message","body":"x","\u0062ody":"y"}"#, "[]"] {
            assert!(decode(input.as_bytes(), &tagged()).is_err(), "accepted {input}");
        }
        let wrong = Schema::TaggedObject { tag: "kind".into(), variants: vec![("message".into(), vec![field("kind", Schema::Text)])] };
        assert!(!wrong.valid(0, &mut 0));
    }
    #[test]
    fn json_inside_strings_joins_the_unit_and_cannot_hide_duplicates_or_trailing_values() {
        let schema = Schema::JsonString(Box::new(tagged()));
        let input = serde_json::to_vec(r#"{"kind":"message","body":"\u0073ecret"}"#).unwrap();
        let (node, mut texts) = decode(&input, &schema).unwrap(); assert_eq!(texts, ["secret"]);
        texts[0] = "safe\n\"text".into(); let mut encoded = Vec::new(); node.encode(&texts, &mut encoded).unwrap();
        assert_eq!(decode(&encoded, &schema).unwrap().1, texts);
        for inner in [r#"{"kind":"message","body":"a","\u0062ody":"b"}"#, r#"{"kind":"message","body":"a"} []"#,
            r#"{"kind":"message","body":{"image":"x"}}"#] {
            assert!(decode(&serde_json::to_vec(inner).unwrap(), &schema).is_err());
        }
        let mut schema = Schema::Text;
        for _ in 0..17 { schema = Schema::JsonString(Box::new(schema)); }
        assert!(!schema.valid(0, &mut 0));
    }
    #[test]
    fn protected_subtrees_refuse_changes_to_ids_keys_numbers_and_nested_json() {
        let schema = Schema::Object(vec![field("body", Schema::Text), field("id", Schema::Protected(Box::new(Schema::Text))),
            field("data", Schema::JsonString(Box::new(Schema::CheckedJson(|value| value.object().is_some()))))]);
        let raw = br#"{"body":"ordinary","id":"correlation","data":"{\"dynamic-key\":27303,\"label\":\"value\"}"}"#;
        let (node, texts) = decode(raw, &schema).unwrap();
        assert_eq!(texts, ["ordinary", "correlation", "dynamic-key", "27303", "label", "value"]);
        for index in 1..texts.len() {
            let mut changed = texts.clone(); changed[index] = "changed".into();
            assert!(node.encode(&changed, &mut Vec::new()).is_err(), "index {index}");
        }
        let mut changed = texts.clone(); changed[0] = "safe".into(); let mut encoded = Vec::new();
        node.encode(&changed, &mut encoded).unwrap();
        assert_eq!(decode(&encoded, &schema).unwrap().1, changed);
        assert!(std::str::from_utf8(&encoded).unwrap().contains("27303"));
    }
    #[test]
    fn checked_data_uses_the_same_decoded_key_depth_node_and_text_limits() {
        let schema = Schema::CheckedJson(|_| true);
        for raw in [r#"{"key":"a","\u006bey":"b"}"#, "1e9999999999", "1e0", "1.0", "-0", "0e4096"] { assert!(decode(raw.as_bytes(), &schema).is_err()); }
        let mut nested = "\"x\"".to_owned();
        for _ in 0..34 { nested = format!("[{nested}]"); }
        assert!(decode(nested.as_bytes(), &schema).is_err());
        let schema = Schema::Object(vec![field("first", Schema::Array(Box::new(Schema::Text))),
            field("second", Schema::CheckedJson(|_| true))]);
        let input = serde_json::to_vec(&serde_json::json!({"first": vec!["a"; 1025], "second": vec!["b"; 1025]})).unwrap();
        assert!(decode(&input, &schema).is_err());
        let schema = Schema::CheckedJson(|value| value.get("required").and_then(super::super::JsonData::text) == Some("text"));
        assert!(decode(br#"{"required":"text"}"#, &schema).is_ok());
        assert!(decode(br#"{"required":42}"#, &schema).is_err());
    }
    fn alternatives()->Schema{Schema::TextOrArray(Box::new(Schema::Object(vec![
        Field{name:"body".into(),required:true,schema:Schema::TextOrArray(Box::new(Schema::Text))},
        Field{name:"kind".into(),required:true,schema:Schema::Choice(vec!["text".into()])},
    ])))}
    #[test]
    fn text_array_alternatives_collect_every_value_and_preserve_structure(){
        for (input,expected) in [
            (r#""single""#,vec!["single"]),
            (r#"[{"kind":"text","body":"first"},{"body":["second","third"],"kind":"text"}]"#,vec!["first","second","third"]),
        ]{
            let(node,mut texts)=decode(input.as_bytes(),&alternatives()).unwrap();assert_eq!(texts,expected);
            for (index,text)in texts.iter_mut().enumerate(){*text=format!("safe {index}\n\"value");}
            let mut encoded=Vec::new();node.encode(&texts,&mut encoded).unwrap();
            let(_,roundtrip)=decode(&encoded,&alternatives()).unwrap();assert_eq!(roundtrip,texts);
            let value:serde_json::Value=serde_json::from_slice(&encoded).unwrap();
            assert_eq!(value.is_string(),expected.len()==1);if value.is_array(){assert!(value[0]["body"].is_string());assert!(value[1]["body"].is_array());assert_eq!(value[1]["kind"],"text");}
        }
    }
    #[test]
    fn text_array_alternatives_never_coerce_or_retry_a_malformed_branch(){
        for input in ["null","true","42",r#"{"image":"synthetic"}"#,"[]",r#"["text"]"#,
            r#"[{"kind":"text","body":[]}]"#,r#"[{"kind":"text","body":{"image":"synthetic"}}]"#,
            r#"[{"kind":"text","body":"first","body":"second"}]"#,
            r#"[{"kind":"text","body":"first","\u0062ody":"second"}]"#,
            r#"[{"kind":"text","body":["first",["second"]]}]"#,
            r#"[{"kind":"text","body":"first","extra":"second"}]"#,
            r#"[{"kind":"text","body":"first"}] []"#,
            r#"[{"kind":"text","body":"first"},{"kind":"image","body":"second"}]"#]{
            assert!(decode(input.as_bytes(),&alternatives()).is_err(),"accepted {input}");
        }
    }
    #[test]
    fn text_array_alternatives_share_text_byte_value_and_array_limits(){
        let schema=Schema::TextOrArray(Box::new(Schema::Text));
        for count in [2048,2049]{
            let input=serde_json::to_vec(&vec!["x";count]).unwrap();assert_eq!(decode(&input,&schema).is_ok(),count==2048);
        }
        for length in [milvago_dlp_engine::MAX_LARGE_UNIT_TEXT,milvago_dlp_engine::MAX_LARGE_UNIT_TEXT+1]{
            let input=serde_json::to_vec(&"x".repeat(length)).unwrap();assert_eq!(decode(&input,&schema).is_ok(),length==milvago_dlp_engine::MAX_LARGE_UNIT_TEXT);
        }
        let input=serde_json::to_vec(&vec![serde_json::json!({"kind":"text","body":["a","b"]});1025]).unwrap();
        assert!(decode(&input,&alternatives()).is_err());
        let schema=Schema::Object(vec![Field{name:"text".into(),required:true,schema:Schema::Text},
            Field{name:"items".into(),required:true,schema:Schema::TextOrArray(Box::new(Schema::Choice(vec!["fixed".into()]))) }]);
        for count in [2048,2049]{
            let input=serde_json::to_vec(&serde_json::json!({"text":"ordinary","items":vec!["fixed";count]})).unwrap();
            assert_eq!(decode(&input,&schema).is_ok(),count==2048);
        }
        let mut nested=Schema::Text;for _ in 0..16{nested=Schema::TextOrArray(Box::new(nested));}
        assert!(nested.valid(0,&mut 0));assert!(!Schema::TextOrArray(Box::new(nested)).valid(0,&mut 0));
    }
    fn schema(values:Vec<u64>)->Schema{Schema::Object(vec![
        Field{name:"text".into(),required:true,schema:Schema::Text},
        Field{name:"limit".into(),required:true,schema:Schema::NumberChoice(values)},
    ])}
    #[test]
    fn numeric_metadata_choices_keep_exact_integer_type_when_text_is_rewritten(){
        for value in [0,16,4096,u64::MAX]{
            let input=format!("{{\"text\":\"sensitive\",\"limit\":{value}}}");
            let(node,mut texts)=decode(input.as_bytes(),&schema(vec![0,16,4096,u64::MAX])).unwrap();assert_eq!(texts,["sensitive"]);
            texts[0]="redacted".into();let mut output=Vec::new();node.encode(&texts,&mut output).unwrap();
            assert_eq!(String::from_utf8(output.clone()).unwrap(),format!("{{\"text\":\"redacted\",\"limit\":{value}}}"));
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&output).unwrap()["limit"].as_u64(),Some(value));
        }
    }
    #[test]
    fn numeric_metadata_choices_refuse_aliases_free_values_images_and_duplicate_fields(){
        let schema=schema(vec![16,4096]);
        for value in ["\"4096\"","{\"image\":\"synthetic\"}","[]","true","null","-0","0","-16","4096.0","4.096e3","16e0","1234567890123456","18446744073709551616","65536"]{
            assert!(decode(format!("{{\"text\":\"ordinary\",\"limit\":{value}}}").as_bytes(),&schema).is_err());
        }
        assert!(decode(br#"{"text":"ordinary","limit":16,"limit":4096}"#,&schema).is_err());
        assert!(decode(br#"{"text":"ordinary","limit":16,"\u006cimit":4096}"#,&schema).is_err());
    }
    #[test]
    fn numeric_metadata_vocabulary_is_nonempty_finite_and_unique(){
        for values in [vec![],vec![16,16],(0..129).collect()]{assert!(!schema(values).valid(0,&mut 0));}
        assert!(schema((0..128).collect()).valid(0,&mut 0));
    }
}
