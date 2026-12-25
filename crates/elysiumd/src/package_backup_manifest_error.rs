//! Private JSON adapter for authenticated backup manifests. Preserve identifier
//! and ignored-value protocols while discarding detailed visitor error formatting.
//! This keeps rejected strings from expanding into large temporary diagnostics.
use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor,
};
use std::fmt;
const MESSAGE: &str = "invalid backup manifest value";
#[derive(Debug)]
pub(super) struct QuietError;
impl fmt::Display for QuietError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(MESSAGE)
    }
}
impl std::error::Error for QuietError {}
impl de::Error for QuietError {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self
    }
}
pub(super) struct Quiet<D>(pub(super) D);
struct Visit<V>(V);
struct Seed<S>(S);
impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Seed<S> {
    type Value = S::Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0
            .deserialize(Quiet(d))
            .map_err(|_| de::Error::custom(MESSAGE))
    }
}
struct Sequence<A>(A);
impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Sequence<A> {
    type Error = QuietError;
    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        s: S,
    ) -> Result<Option<S::Value>, QuietError> {
        self.0.next_element_seed(Seed(s)).map_err(|_| QuietError)
    }
    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}
struct Mapping<A>(A);
impl<'de, A: MapAccess<'de>> MapAccess<'de> for Mapping<A> {
    type Error = QuietError;
    fn next_key_seed<S: DeserializeSeed<'de>>(
        &mut self,
        s: S,
    ) -> Result<Option<S::Value>, QuietError> {
        self.0.next_key_seed(Seed(s)).map_err(|_| QuietError)
    }
    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, s: S) -> Result<S::Value, QuietError> {
        self.0.next_value_seed(Seed(s)).map_err(|_| QuietError)
    }
    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}
struct Enumeration<A>(A);
struct Variant<A>(A);
impl<'de, A: EnumAccess<'de>> EnumAccess<'de> for Enumeration<A> {
    type Error = QuietError;
    type Variant = Variant<A::Variant>;
    fn variant_seed<S: DeserializeSeed<'de>>(
        self,
        s: S,
    ) -> Result<(S::Value, Self::Variant), QuietError> {
        self.0
            .variant_seed(Seed(s))
            .map(|(v, a)| (v, Variant(a)))
            .map_err(|_| QuietError)
    }
}
impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for Variant<A> {
    type Error = QuietError;
    fn unit_variant(self) -> Result<(), QuietError> {
        self.0.unit_variant().map_err(|_| QuietError)
    }
    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, s: S) -> Result<S::Value, QuietError> {
        self.0.newtype_variant_seed(Seed(s)).map_err(|_| QuietError)
    }
    fn tuple_variant<V: Visitor<'de>>(self, n: usize, v: V) -> Result<V::Value, QuietError> {
        self.0.tuple_variant(n, Visit(v)).map_err(|_| QuietError)
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        f: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, QuietError> {
        self.0.struct_variant(f, Visit(v)).map_err(|_| QuietError)
    }
}
macro_rules! atom_visit {
    ($name:ident,$ty:ty) => {
        fn $name<E: de::Error>(self, v: $ty) -> Result<Self::Value, E> {
            self.0
                .$name::<QuietError>(v)
                .map_err(|_| E::custom(MESSAGE))
        }
    };
}
impl<'de, V: Visitor<'de>> Visitor<'de> for Visit<V> {
    type Value = V::Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(MESSAGE)
    }
    atom_visit!(visit_bool, bool);
    atom_visit!(visit_i8, i8);
    atom_visit!(visit_i16, i16);
    atom_visit!(visit_i32, i32);
    atom_visit!(visit_i64, i64);
    atom_visit!(visit_i128, i128);
    atom_visit!(visit_u8, u8);
    atom_visit!(visit_u16, u16);
    atom_visit!(visit_u32, u32);
    atom_visit!(visit_u64, u64);
    atom_visit!(visit_u128, u128);
    atom_visit!(visit_f32, f32);
    atom_visit!(visit_f64, f64);
    atom_visit!(visit_char, char);
    atom_visit!(visit_str, &str);
    atom_visit!(visit_borrowed_str, &'de str);
    atom_visit!(visit_string, String);
    atom_visit!(visit_bytes, &[u8]);
    atom_visit!(visit_borrowed_bytes, &'de [u8]);
    atom_visit!(visit_byte_buf, Vec<u8>);
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.0
            .visit_unit::<QuietError>()
            .map_err(|_| E::custom(MESSAGE))
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.0
            .visit_none::<QuietError>()
            .map_err(|_| E::custom(MESSAGE))
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0
            .visit_some(Quiet(d))
            .map_err(|_| de::Error::custom(MESSAGE))
    }
    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0
            .visit_newtype_struct(Quiet(d))
            .map_err(|_| de::Error::custom(MESSAGE))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
        self.0
            .visit_seq(Sequence(a))
            .map_err(|_| de::Error::custom(MESSAGE))
    }
    fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
        self.0
            .visit_map(Mapping(a))
            .map_err(|_| de::Error::custom(MESSAGE))
    }
    fn visit_enum<A: EnumAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
        self.0
            .visit_enum(Enumeration(a))
            .map_err(|_| de::Error::custom(MESSAGE))
    }
}
macro_rules! any_method {
    ($name:ident) => {
        fn $name<V: Visitor<'de>>(self, v: V) -> Result<V::Value, QuietError> {
            self.0.deserialize_any(Visit(v)).map_err(|_| QuietError)
        }
    };
}
macro_rules! source_method {
    ($name:ident) => {
        fn $name<V: Visitor<'de>>(self, v: V) -> Result<V::Value, QuietError> {
            self.0.$name(Visit(v)).map_err(|_| QuietError)
        }
    };
}
impl<'de, D: Deserializer<'de>> Deserializer<'de> for Quiet<D> {
    type Error = QuietError;
    any_method!(deserialize_any);
    any_method!(deserialize_bool);
    any_method!(deserialize_i8);
    any_method!(deserialize_i16);
    any_method!(deserialize_i32);
    any_method!(deserialize_i64);
    any_method!(deserialize_u8);
    any_method!(deserialize_u16);
    any_method!(deserialize_u32);
    any_method!(deserialize_u64);
    // Backup's numeric fields are <=64-bit integers. Keep unused wider/float
    // source protocols exact; they are outside the bounded-error claim.
    source_method!(deserialize_i128);
    source_method!(deserialize_u128);
    source_method!(deserialize_f32);
    source_method!(deserialize_f64);
    any_method!(deserialize_char);
    any_method!(deserialize_str);
    any_method!(deserialize_string);
    any_method!(deserialize_bytes);
    any_method!(deserialize_byte_buf);
    source_method!(deserialize_option);
    source_method!(deserialize_identifier);
    source_method!(deserialize_ignored_any);
    any_method!(deserialize_unit);
    any_method!(deserialize_seq);
    any_method!(deserialize_map);
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, QuietError> {
        self.0.deserialize_any(Visit(v)).map_err(|_| QuietError)
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        n: &'static str,
        v: V,
    ) -> Result<V::Value, QuietError> {
        self.0
            .deserialize_newtype_struct(n, Visit(v))
            .map_err(|_| QuietError)
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, _: usize, v: V) -> Result<V::Value, QuietError> {
        self.0.deserialize_any(Visit(v)).map_err(|_| QuietError)
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: usize,
        v: V,
    ) -> Result<V::Value, QuietError> {
        self.0.deserialize_any(Visit(v)).map_err(|_| QuietError)
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, QuietError> {
        self.0.deserialize_any(Visit(v)).map_err(|_| QuietError)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        n: &'static str,
        f: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, QuietError> {
        self.0
            .deserialize_enum(n, f, Visit(v))
            .map_err(|_| QuietError)
    }
    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }
}
