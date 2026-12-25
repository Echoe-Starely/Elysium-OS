//! Stream native kind-first objects; preserve noncanonical serde fallback.
use super::{Attributes, ExtendedAttribute, Object, extended};
use serde::{Deserialize, Deserializer, de};
use std::{cell::Cell, fmt, marker::PhantomData};

fn bounded<'de, D, T, const MAX: usize>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    bounded_checked::<D, T, MAX, _>(d, |_| true)
}
fn bounded_checked<'de, D, T, const MAX: usize, F>(d: D, check: F) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
    F: FnMut(&T) -> bool,
{
    struct Values<T, const N: usize, F>(PhantomData<T>, F);
    struct Excess<const N: usize>;
    impl<'de, const N: usize> de::DeserializeSeed<'de> for Excess<N> {
        type Value = ();
        fn deserialize<D: Deserializer<'de>>(self, _: D) -> Result<(), D::Error> {
            Err(de::Error::custom(format_args!(
                "backup object array exceeds {N} items"
            )))
        }
    }
    impl<'de, T: Deserialize<'de>, const N: usize, F: FnMut(&T) -> bool> de::Visitor<'de>
        for Values<T, N, F>
    {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a bounded backup object array")
        }
        fn visit_seq<A: de::SeqAccess<'de>>(mut self, mut a: A) -> Result<Self::Value, A::Error> {
            let mut values = Vec::new();
            for _ in 0..N {
                match a.next_element()? {
                    Some(v) => {
                        if !(self.1)(&v) {
                            return Err(de::Error::custom(
                                "backup object aggregate byte limit exceeded",
                            ));
                        }
                        values.push(v)
                    }
                    None => return Ok(values),
                }
            }
            let _ = a.next_element_seed(Excess::<N>)?;
            Ok(values)
        }
    }
    d.deserialize_seq(Values::<T, MAX, F>(PhantomData, check))
}
fn text<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<String, D::Error> {
    struct Text<const N: usize>;
    impl<const N: usize> de::Visitor<'_> for Text<N> {
        type Value = String;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a bounded backup string")
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
            if v.len() > N {
                return Err(E::custom("backup object string limit exceeded"));
            }
            Ok(v.to_owned())
        }
        fn visit_string<E: de::Error>(self, v: String) -> Result<String, E> {
            if v.len() > N {
                return Err(E::custom("backup object string limit exceeded"));
            }
            Ok(v)
        }
    }
    d.deserialize_string(Text::<N>)
}
fn attribute_name<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    text::<D, { extended::MAX_NAME }>(d)
}
fn attribute_value<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    bounded::<D, u8, { extended::MAX_TOTAL }>(d)
}
pub(super) fn extended<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Vec<ExtendedAttribute>, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Decoded {
        #[serde(deserialize_with = "attribute_name")]
        name: String,
        #[serde(deserialize_with = "attribute_value")]
        value: Vec<u8>,
    }
    // Move values into the public internal model; do not duplicate their bodies.
    let mut total = 0usize;
    bounded_checked::<D, Decoded, { extended::MAX_COUNT }, _>(d, |x| {
        let Some(next) = total
            .checked_add(x.name.len() + 1)
            .and_then(|n| n.checked_add(x.value.len()))
        else {
            return false;
        };
        total = next;
        total <= extended::MAX_TOTAL
    })
    .map(|items| {
        items
            .into_iter()
            .map(|x| ExtendedAttribute {
                name: x.name,
                value: x.value,
            })
            .collect()
    })
}
enum Target {
    Text(String),
    Bytes(Vec<u8>),
}
impl<'de> Deserialize<'de> for Target {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Value;
        impl<'de> de::Visitor<'de> for Value {
            type Value = Target;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a backup link target")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Target, E> {
                if v.len() > 4096 {
                    return Err(E::custom("backup link target limit exceeded"));
                }
                Ok(Target::Text(v.to_owned()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Target, E> {
                if v.len() > 4096 {
                    return Err(E::custom("backup link target limit exceeded"));
                }
                Ok(Target::Text(v))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, a: A) -> Result<Target, A::Error> {
                bounded::<_, u8, 4096>(de::value::SeqAccessDeserializer::new(a)).map(Target::Bytes)
            }
        }
        d.deserialize_any(Value)
    }
}
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "camelCase")]
enum Field {
    Kind,
    Attributes,
    Target,
    Bytes,
    Sha256,
    Links,
    #[serde(other)]
    Other,
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(field_identifier, rename_all = "camelCase")]
pub(super) enum Kind {
    Missing,
    Symlink,
    Hardlink,
    Directory,
    File,
}

// Noncanonical tag placement and sequence forms retain the old serde path.
// This fallback still buffers Content; its memory cost is explicitly unresolved.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum Buffered {
    Missing,
    Symlink {
        attributes: Attributes,
        target: Vec<u8>,
    },
    Hardlink {
        target: String,
    },
    Directory {
        attributes: Attributes,
    },
    File {
        attributes: Attributes,
        bytes: u64,
        sha256: String,
        #[serde(default = "super::one_link")]
        links: u64,
    },
}
impl Buffered {
    fn object(self) -> Object {
        match self {
            Self::Missing => Object::Missing,
            Self::Symlink { attributes, target } => Object::Symlink { attributes, target },
            Self::Hardlink { target } => Object::Hardlink { target },
            Self::Directory { attributes } => Object::Directory { attributes },
            Self::File {
                attributes,
                bytes,
                sha256,
                links,
            } => Object::File {
                attributes,
                bytes,
                sha256,
                links,
            },
        }
    }
}
enum FirstKey {
    Kind,
    Other(String),
}
impl<'de> Deserialize<'de> for FirstKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Key;
        impl de::Visitor<'_> for Key {
            type Value = FirstKey;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a backup object field")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<FirstKey, E> {
                Ok(if v == "kind" {
                    FirstKey::Kind
                } else {
                    FirstKey::Other(v.to_owned())
                })
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<FirstKey, E> {
                Ok(if v == "kind" {
                    FirstKey::Kind
                } else {
                    FirstKey::Other(v)
                })
            }
        }
        d.deserialize_identifier(Key)
    }
}
struct Prefix<A> {
    first: Option<String>,
    rest: A,
}
impl<'de, A: de::MapAccess<'de>> de::MapAccess<'de> for Prefix<A> {
    type Error = A::Error;
    fn next_key_seed<K: de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        match self.first.take() {
            Some(key) => seed
                .deserialize(de::value::StringDeserializer::<A::Error>::new(key))
                .map(Some),
            None => self.rest.next_key_seed(seed),
        }
    }
    fn next_value_seed<V: de::DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, A::Error> {
        self.rest.next_value_seed(seed)
    }
}
enum Mode<'a> {
    Compatibility,
    Probe(&'a Cell<bool>),
    Known(Kind),
}
pub(super) struct Probe<'a>(pub(super) &'a Cell<bool>);
impl<'de> de::DeserializeSeed<'de> for Probe<'_> {
    type Value = Object;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Object, D::Error> {
        decode(d, Mode::Probe(self.0))
    }
}
pub(super) struct Known(pub(super) Kind);
impl<'de> de::DeserializeSeed<'de> for Known {
    type Value = Object;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Object, D::Error> {
        decode(d, Mode::Known(self.0))
    }
}
impl<'de> Deserialize<'de> for Object {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        decode(d, Mode::Compatibility)
    }
}
fn decode<'de, D: Deserializer<'de>>(d: D, mode: Mode<'_>) -> Result<Object, D::Error> {
    struct Value<'a>(Mode<'a>);
    impl<'de> de::Visitor<'de> for Value<'_> {
        type Value = Object;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a backup object")
        }
        fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> Result<Object, A::Error> {
            let expected = match self.0 {
                Mode::Compatibility => {
                    return Buffered::deserialize(de::value::SeqAccessDeserializer::new(a))
                        .map(Buffered::object);
                }
                Mode::Probe(retry) => {
                    retry.set(true);
                    return Err(de::Error::custom("backup kind index required"));
                }
                Mode::Known(kind) => kind,
            };
            let actual = a
                .next_element::<Kind>()?
                .ok_or_else(|| de::Error::missing_field("kind"))?;
            if actual != expected {
                return Err(de::Error::custom("backup kind index mismatch"));
            }
            macro_rules! next {
                ($ty:ty) => {
                    a.next_element::<$ty>()?
                        .ok_or_else(|| de::Error::custom("short backup object sequence"))?
                };
            }
            let object = match actual {
                Kind::Missing => Object::Missing,
                Kind::Directory => Object::Directory {
                    attributes: next!(Attributes),
                },
                Kind::Hardlink => Object::Hardlink {
                    target: next!(String),
                },
                Kind::Symlink => Object::Symlink {
                    attributes: next!(Attributes),
                    target: next!(Vec<u8>),
                },
                Kind::File => Object::File {
                    attributes: next!(Attributes),
                    bytes: next!(u64),
                    sha256: next!(String),
                    links: a.next_element::<u64>()?.unwrap_or_else(super::one_link),
                },
            };
            if a.next_element::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::custom("long backup object sequence"));
            }
            Ok(object)
        }
        fn visit_map<A: de::MapAccess<'de>>(self, mut a: A) -> Result<Object, A::Error> {
            let (initial, expected) = match self.0 {
                Mode::Known(kind) => (None, Some(kind)),
                mode => {
                    let first = match a.next_key::<FirstKey>()? {
                        Some(FirstKey::Kind) => None,
                        Some(FirstKey::Other(key)) => Some(Some(key)),
                        None => Some(None),
                    };
                    if let Some(first) = first {
                        match mode {
                            Mode::Compatibility => {
                                return Buffered::deserialize(
                                    de::value::MapAccessDeserializer::new(Prefix {
                                        first,
                                        rest: a,
                                    }),
                                )
                                .map(Buffered::object);
                            }
                            Mode::Probe(retry) => {
                                if first.is_some() {
                                    retry.set(true);
                                    return Err(de::Error::custom("backup kind index required"));
                                }
                                return Err(de::Error::missing_field("kind"));
                            }
                            Mode::Known(_) => unreachable!(),
                        }
                    }
                    (Some(a.next_value::<Kind>()?), None)
                }
            };
            // Native Missing keeps IgnoredAny's streaming skip. On legacy
            // retry use recursive Skip to retain the former Content depth rule.
            if matches!(initial.or(expected), Some(Kind::Missing)) {
                let mut actual = initial;
                let mut native = initial.is_some();
                let mut first = true;
                while let Some(key) = a.next_key::<Field>()? {
                    if matches!(key, Field::Kind) {
                        if actual.is_some() {
                            return Err(de::Error::duplicate_field("kind"));
                        }
                        actual = Some(a.next_value::<Kind>()?);
                        if first {
                            native = true;
                        }
                    } else if native {
                        a.next_value::<de::IgnoredAny>()?;
                    } else {
                        a.next_value::<Skip>()?;
                    }
                    first = false;
                }
                return match actual {
                    Some(Kind::Missing) => Ok(Object::Missing),
                    Some(_) => Err(de::Error::custom("backup kind index mismatch")),
                    None => Err(de::Error::missing_field("kind")),
                };
            }
            let (mut kind, mut attributes, mut target, mut bytes, mut hash, mut links) =
                (initial, None, None, None, None, None);
            macro_rules! field {
                ($slot:ident,$name:literal,$ty:ty) => {{
                    if $slot.is_some() {
                        return Err(de::Error::duplicate_field($name));
                    }
                    $slot = Some(a.next_value::<$ty>()?);
                }};
            }
            while let Some(key) = a.next_key::<Field>()? {
                match key {
                    Field::Kind => field!(kind, "kind", Kind),
                    Field::Attributes => field!(attributes, "attributes", Attributes),
                    Field::Target => field!(target, "target", Target),
                    Field::Bytes => field!(bytes, "bytes", u64),
                    Field::Sha256 => {
                        if hash.is_some() {
                            return Err(de::Error::duplicate_field("sha256"));
                        }
                        struct Hash(String);
                        impl<'de> Deserialize<'de> for Hash {
                            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                                text::<D, 64>(d).map(Hash)
                            }
                        }
                        hash = Some(a.next_value::<Hash>()?.0);
                    }
                    Field::Links => field!(links, "links", u64),
                    Field::Other => {
                        return Err(de::Error::custom("unknown backup object field"));
                    }
                }
            }
            macro_rules! required {
                ($v:ident,$name:literal) => {
                    $v.ok_or_else(|| de::Error::missing_field($name))?
                };
            }
            macro_rules! absent{($($v:ident),*)=>{if [$($v.is_some()),*].contains(&true){return Err(de::Error::custom("unexpected backup object field"))}}}
            let actual = required!(kind, "kind");
            if expected.is_some_and(|kind| kind != actual) {
                return Err(de::Error::custom("backup kind index mismatch"));
            }
            match actual {
                Kind::Missing => {
                    absent!(attributes, target, bytes, hash, links);
                    Ok(Object::Missing)
                }
                Kind::Directory => {
                    absent!(target, bytes, hash, links);
                    Ok(Object::Directory {
                        attributes: required!(attributes, "attributes"),
                    })
                }
                Kind::Hardlink => {
                    absent!(attributes, bytes, hash, links);
                    match required!(target, "target") {
                        Target::Text(target) => Ok(Object::Hardlink { target }),
                        _ => Err(de::Error::custom("hardlink target must be text")),
                    }
                }
                Kind::Symlink => {
                    absent!(bytes, hash, links);
                    match required!(target, "target") {
                        Target::Bytes(target) => Ok(Object::Symlink {
                            attributes: required!(attributes, "attributes"),
                            target,
                        }),
                        _ => Err(de::Error::custom("symlink target must be bytes")),
                    }
                }
                Kind::File => {
                    absent!(target);
                    Ok(Object::File {
                        attributes: required!(attributes, "attributes"),
                        bytes: required!(bytes, "bytes"),
                        sha256: required!(hash, "sha256"),
                        links: links.unwrap_or_else(super::one_link),
                    })
                }
            }
        }
    }
    d.deserialize_any(Value(mode))
}

struct Skip;
impl<'de> Deserialize<'de> for Skip {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = Skip;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a skipped JSON value")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Skip, E> {
                Ok(Skip)
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Skip, E> {
                Ok(Skip)
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Skip, E> {
                Ok(Skip)
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Skip, E> {
                Ok(Skip)
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Skip, E> {
                Ok(Skip)
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Skip, E> {
                Ok(Skip)
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> Result<Skip, A::Error> {
                while a.next_element::<Skip>()?.is_some() {}
                Ok(Skip)
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut a: A) -> Result<Skip, A::Error> {
                while a.next_entry::<Skip, Skip>()?.is_some() {}
                Ok(Skip)
            }
        }
        d.deserialize_any(V)
    }
}
pub(super) struct Hint(pub(super) Kind);
impl<'de> Deserialize<'de> for Hint {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Hint, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = Hint;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("object kind metadata")
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut a: A) -> Result<Hint, A::Error> {
                let mut kind = None;
                let mut native_missing = false;
                let mut first = true;
                while let Some(key) = a.next_key::<Field>()? {
                    if matches!(key, Field::Kind) {
                        if kind.is_some() {
                            return Err(de::Error::duplicate_field("kind"));
                        }
                        kind = Some(a.next_value::<Kind>()?);
                        native_missing = first && matches!(kind, Some(Kind::Missing));
                    } else if native_missing {
                        a.next_value::<de::IgnoredAny>()?;
                    } else {
                        a.next_value::<Skip>()?;
                    }
                    first = false;
                }
                kind.map(Hint)
                    .ok_or_else(|| de::Error::missing_field("kind"))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> Result<Hint, A::Error> {
                let kind = a
                    .next_element::<Kind>()?
                    .ok_or_else(|| de::Error::custom("missing kind"))?;
                while a.next_element::<Skip>()?.is_some() {}
                Ok(Hint(kind))
            }
        }
        d.deserialize_any(V)
    }
}
