//! Private field seeds for authenticated manifest parsing and bounded kind indexing.
use super::{
    super::{
        Entry, Object,
        object_reader::{Hint, Kind, Known, Probe},
    },
    MAX_ENTRIES,
};
use serde::{Deserialize, Deserializer, de};
use std::{cell::Cell, fmt, marker::PhantomData};
pub(super) struct Parts<P, E> {
    pub(super) schema: u8,
    pub(super) plan: P,
    pub(super) entries: Vec<E>,
}
pub(super) trait Build<'de>: Copy {
    type Entry;
    type Path;
    type Obj;
    type PathSeed: de::DeserializeSeed<'de, Value = Self::Path>;
    type ObjectSeed: de::DeserializeSeed<'de, Value = Self::Obj>;
    fn path(self) -> Self::PathSeed;
    fn object(self) -> Self::ObjectSeed;
    fn finish(self, path: Self::Path, object: Self::Obj) -> Self::Entry;
}
pub(super) struct Plain<T>(PhantomData<T>);
impl<'de, T: Deserialize<'de>> de::DeserializeSeed<'de> for Plain<T> {
    type Value = T;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<T, D::Error> {
        T::deserialize(d)
    }
}
#[derive(Clone, Copy)]
pub(super) struct ProbeBuild<'a>(pub(super) &'a Cell<bool>);
impl<'de, 'a> Build<'de> for ProbeBuild<'a> {
    type Entry = Entry;
    type Path = String;
    type Obj = Object;
    type PathSeed = Plain<String>;
    type ObjectSeed = Probe<'a>;
    fn path(self) -> Self::PathSeed {
        Plain(PhantomData)
    }
    fn object(self) -> Self::ObjectSeed {
        Probe(self.0)
    }
    fn finish(self, path: String, object: Object) -> Entry {
        Entry { path, object }
    }
}
#[derive(Clone, Copy)]
pub(super) struct IndexBuild;
pub(super) struct KindSeed;
impl<'de> de::DeserializeSeed<'de> for KindSeed {
    type Value = Kind;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Kind, D::Error> {
        Hint::deserialize(d).map(|v| v.0)
    }
}
impl<'de> Build<'de> for IndexBuild {
    type Entry = Kind;
    type Path = de::IgnoredAny;
    type Obj = Kind;
    type PathSeed = Plain<de::IgnoredAny>;
    type ObjectSeed = KindSeed;
    fn path(self) -> Self::PathSeed {
        Plain(PhantomData)
    }
    fn object(self) -> KindSeed {
        KindSeed
    }
    fn finish(self, _: de::IgnoredAny, kind: Kind) -> Kind {
        kind
    }
}
pub(super) struct IndexContext<'a> {
    pub(super) kinds: &'a [Kind],
    pub(super) position: Cell<usize>,
}
#[derive(Clone, Copy)]
pub(super) struct KnownBuild<'a>(pub(super) &'a IndexContext<'a>);
pub(super) struct IndexedObject<'a>(&'a IndexContext<'a>);
impl<'de> de::DeserializeSeed<'de> for IndexedObject<'_> {
    type Value = Object;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Object, D::Error> {
        let n = self.0.position.get();
        let kind = self
            .0
            .kinds
            .get(n)
            .ok_or_else(|| de::Error::custom("short kind index"))?;
        self.0.position.set(n + 1);
        de::DeserializeSeed::deserialize(Known(*kind), d)
    }
}
impl<'de, 'a> Build<'de> for KnownBuild<'a> {
    type Entry = Entry;
    type Path = String;
    type Obj = Object;
    type PathSeed = Plain<String>;
    type ObjectSeed = IndexedObject<'a>;
    fn path(self) -> Self::PathSeed {
        Plain(PhantomData)
    }
    fn object(self) -> Self::ObjectSeed {
        IndexedObject(self.0)
    }
    fn finish(self, path: String, object: Object) -> Entry {
        Entry { path, object }
    }
}
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "camelCase")]
enum EntryKey {
    Path,
    Object,
}
struct EntrySeed<B>(B);
impl<'de, B: Build<'de>> de::DeserializeSeed<'de> for EntrySeed<B> {
    type Value = B::Entry;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_struct("Entry", &["path", "object"], self)
    }
}
impl<'de, B: Build<'de>> de::Visitor<'de> for EntrySeed<B> {
    type Value = B::Entry;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a backup entry")
    }
    fn visit_map<A: de::MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
        let mut path = None;
        let mut object = None;
        while let Some(key) = a.next_key::<EntryKey>()? {
            match key {
                EntryKey::Path => {
                    if path.is_some() {
                        return Err(de::Error::duplicate_field("path"));
                    }
                    path = Some(a.next_value_seed(self.0.path())?);
                }
                EntryKey::Object => {
                    if object.is_some() {
                        return Err(de::Error::duplicate_field("object"));
                    }
                    object = Some(a.next_value_seed(self.0.object())?);
                }
            }
        }
        Ok(self.0.finish(
            path.ok_or_else(|| de::Error::missing_field("path"))?,
            object.ok_or_else(|| de::Error::missing_field("object"))?,
        ))
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
        let path = a
            .next_element_seed(self.0.path())?
            .ok_or_else(|| de::Error::missing_field("path"))?;
        let object = a
            .next_element_seed(self.0.object())?
            .ok_or_else(|| de::Error::missing_field("object"))?;
        if a.next_element::<de::IgnoredAny>()?.is_some() {
            return Err(de::Error::custom("long backup entry"));
        }
        Ok(self.0.finish(path, object))
    }
}
struct EntriesSeed<B>(B);
// Refuse the next entry before decoding it or growing the entries/index Vec.
struct Extra;
impl<'de> de::DeserializeSeed<'de> for Extra {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, _: D) -> Result<(), D::Error> {
        Err(de::Error::custom("backup manifest entry limit exceeded"))
    }
}
impl<'de, B: Build<'de>> de::DeserializeSeed<'de> for EntriesSeed<B> {
    type Value = Vec<B::Entry>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}
impl<'de, B: Build<'de>> de::Visitor<'de> for EntriesSeed<B> {
    type Value = Vec<B::Entry>;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("bounded backup entries")
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
        let mut entries = Vec::new();
        for _ in 0..MAX_ENTRIES {
            match a.next_element_seed(EntrySeed(self.0))? {
                Some(e) => entries.push(e),
                None => return Ok(entries),
            }
        }
        let _ = a.next_element_seed(Extra)?;
        Ok(entries)
    }
}
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "camelCase")]
enum ManifestKey {
    SchemaVersion,
    PlanSha256,
    Entries,
}
pub(super) struct ManifestSeed<B, P>(pub(super) B, pub(super) PhantomData<P>);
impl<'de, B: Build<'de>, P: Deserialize<'de>> de::DeserializeSeed<'de> for ManifestSeed<B, P> {
    type Value = Parts<P, B::Entry>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_struct(
            "Manifest",
            &["schemaVersion", "planSha256", "entries"],
            self,
        )
    }
}
impl<'de, B: Build<'de>, P: Deserialize<'de>> de::Visitor<'de> for ManifestSeed<B, P> {
    type Value = Parts<P, B::Entry>;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a backup manifest")
    }
    fn visit_map<A: de::MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
        let mut schema = None;
        let mut plan = None;
        let mut entries = None;
        while let Some(key) = a.next_key::<ManifestKey>()? {
            match key {
                ManifestKey::SchemaVersion => {
                    if schema.is_some() {
                        return Err(de::Error::duplicate_field("schemaVersion"));
                    }
                    schema = Some(a.next_value::<u8>()?);
                }
                ManifestKey::PlanSha256 => {
                    if plan.is_some() {
                        return Err(de::Error::duplicate_field("planSha256"));
                    }
                    plan = Some(a.next_value::<P>()?);
                }
                ManifestKey::Entries => {
                    if entries.is_some() {
                        return Err(de::Error::duplicate_field("entries"));
                    }
                    entries = Some(a.next_value_seed(EntriesSeed(self.0))?);
                }
            }
        }
        Ok(Parts {
            schema: schema.ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
            plan: plan.ok_or_else(|| de::Error::missing_field("planSha256"))?,
            entries: entries.ok_or_else(|| de::Error::missing_field("entries"))?,
        })
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
        let schema = a
            .next_element::<u8>()?
            .ok_or_else(|| de::Error::missing_field("schemaVersion"))?;
        let plan = a
            .next_element::<P>()?
            .ok_or_else(|| de::Error::missing_field("planSha256"))?;
        let entries = a
            .next_element_seed(EntriesSeed(self.0))?
            .ok_or_else(|| de::Error::missing_field("entries"))?;
        if a.next_element::<de::IgnoredAny>()?.is_some() {
            return Err(de::Error::custom("long backup manifest"));
        }
        Ok(Parts {
            schema,
            plan,
            entries,
        })
    }
}
