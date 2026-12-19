//! A `serde` serializer that builds a [`Value`].
//!
//! `serde_json::to_value` is not used for this because it is more lenient
//! than this crate's contract in three places that matter: it turns NaN and
//! the infinities into `null`, it writes any 64-bit integer, and it accepts
//! integers as map keys. Each of those is a way for the signed form of a
//! value to differ from what a second implementation reads back.

use serde::ser::{
    self, Impossible, Serialize, SerializeMap, SerializeSeq, SerializeStruct,
    SerializeStructVariant, SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
};

use crate::error::EncodeError;
use crate::limits::Limits;
use crate::number::Number;
use crate::object::Object;
use crate::value::Value;

/// Builds the [`Value`] a `Serialize` type describes.
///
/// `depth` counts the arrays and objects around the value being written.
pub(crate) struct ValueSerializer {
    pub(crate) depth: usize,
}

impl ValueSerializer {
    /// A serializer for the value at the top.
    pub(crate) const fn root() -> Self {
        Self { depth: 0 }
    }

    /// The depth inside a container that starts here.
    fn enter(&self) -> Result<usize, EncodeError> {
        match self.depth.checked_add(1) {
            Some(inner) if inner <= Limits::MAX_DEPTH => Ok(inner),
            Some(_) | None => Err(EncodeError::TooDeep {
                max: Limits::MAX_DEPTH,
            }),
        }
    }

    fn number(result: Result<Number, crate::number::NumberError>) -> Result<Value, EncodeError> {
        match result {
            Ok(number) => Ok(Value::Number(number)),
            Err(crate::number::NumberError::NotFinite) => Err(EncodeError::NotFinite),
            Err(crate::number::NumberError::OutOfSafeRange) => Err(EncodeError::IntegerOutOfRange),
        }
    }

    /// A double as a value: refused where [`crate::parse`] would refuse what
    /// [`crate::to_canonical_bytes`] writes for it, so that every value this
    /// serializer makes reads back. A double from 2^53 up to 10^21 in
    /// magnitude is written as plain digits that name an integer a reader
    /// of doubles cannot tell from its neighbours (decision V9).
    fn double(x: f64) -> Result<Value, EncodeError> {
        if x.is_finite() && x.abs() >= TWO_POW_53 && x.abs() < TEN_POW_21 {
            return Err(EncodeError::IntegerOutOfRange);
        }
        Self::number(Number::from_f64(x))
    }
}

/// 2^53: the first double that `parse` refuses as an integer (decision V9).
const TWO_POW_53: f64 = 9_007_199_254_740_992.0;
/// 10^21: from here on a double is written with an exponent, which `parse`
/// reads back.
const TEN_POW_21: f64 = 1e21;

/// An object with one member: how an enum variant that carries data is
/// written, as `serde_json` writes it.
fn variant(name: &str, inner: Value) -> Value {
    Value::Object(Object::single(name, inner))
}

impl ser::Serializer for ValueSerializer {
    type Ok = Value;
    type Error = EncodeError;
    type SerializeSeq = SeqBuilder;
    type SerializeTuple = SeqBuilder;
    type SerializeTupleStruct = SeqBuilder;
    type SerializeTupleVariant = VariantSeqBuilder;
    type SerializeMap = MapBuilder;
    type SerializeStruct = MapBuilder;
    type SerializeStructVariant = VariantMapBuilder;

    fn serialize_bool(self, v: bool) -> Result<Value, EncodeError> {
        Ok(Value::Bool(v))
    }

    fn serialize_i8(self, v: i8) -> Result<Value, EncodeError> {
        Ok(Value::from(v))
    }

    fn serialize_i16(self, v: i16) -> Result<Value, EncodeError> {
        Ok(Value::from(v))
    }

    fn serialize_i32(self, v: i32) -> Result<Value, EncodeError> {
        Ok(Value::from(v))
    }

    fn serialize_i64(self, v: i64) -> Result<Value, EncodeError> {
        Self::number(Number::from_i64(v))
    }

    fn serialize_i128(self, v: i128) -> Result<Value, EncodeError> {
        match i64::try_from(v) {
            Ok(v) => Self::number(Number::from_i64(v)),
            Err(_) => Err(EncodeError::IntegerOutOfRange),
        }
    }

    fn serialize_u8(self, v: u8) -> Result<Value, EncodeError> {
        Ok(Value::from(v))
    }

    fn serialize_u16(self, v: u16) -> Result<Value, EncodeError> {
        Ok(Value::from(v))
    }

    fn serialize_u32(self, v: u32) -> Result<Value, EncodeError> {
        Ok(Value::from(v))
    }

    fn serialize_u64(self, v: u64) -> Result<Value, EncodeError> {
        Self::number(Number::from_u64(v))
    }

    fn serialize_u128(self, v: u128) -> Result<Value, EncodeError> {
        match u64::try_from(v) {
            Ok(v) => Self::number(Number::from_u64(v)),
            Err(_) => Err(EncodeError::IntegerOutOfRange),
        }
    }

    fn serialize_f32(self, v: f32) -> Result<Value, EncodeError> {
        if !v.is_finite() {
            return Err(EncodeError::NotFinite);
        }
        // Widening an `f32` would write `0.1_f32` as 0.10000000149011612.
        // The value the author meant is the shortest decimal that reads back
        // as that `f32`, which is what every other implementation prints.
        match ryu_js::Buffer::new().format_finite(v).parse::<f64>() {
            Ok(wide) => Self::double(wide),
            Err(_) => Err(EncodeError::NotFinite),
        }
    }

    fn serialize_f64(self, v: f64) -> Result<Value, EncodeError> {
        Self::double(v)
    }

    fn serialize_char(self, v: char) -> Result<Value, EncodeError> {
        Ok(Value::String(v.to_string()))
    }

    fn serialize_str(self, v: &str) -> Result<Value, EncodeError> {
        Ok(Value::from(v))
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<Value, EncodeError> {
        // As an array of numbers, as `serde_json` writes bytes. JSON has no
        // byte string, and choosing base64 here would be the type's decision.
        self.enter()?;
        Ok(Value::Array(
            v.iter().map(|byte| Value::from(*byte)).collect(),
        ))
    }

    fn serialize_none(self) -> Result<Value, EncodeError> {
        Ok(Value::Null)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Value, EncodeError> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Value, EncodeError> {
        Ok(Value::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Value, EncodeError> {
        Ok(Value::Null)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<Value, EncodeError> {
        Ok(Value::from(variant))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Value, EncodeError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _index: u32,
        name: &'static str,
        value: &T,
    ) -> Result<Value, EncodeError> {
        let inner = Self {
            depth: self.enter()?,
        };
        Ok(variant(name, value.serialize(inner)?))
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<SeqBuilder, EncodeError> {
        // The length is a hint from the type and is not trusted to reserve
        // memory. The vector grows with the elements that arrive.
        Ok(SeqBuilder {
            depth: self.enter()?,
            items: Vec::new(),
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<SeqBuilder, EncodeError> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<SeqBuilder, EncodeError> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<VariantSeqBuilder, EncodeError> {
        // The variant's object and the array inside it are two levels.
        let object_depth = self.enter()?;
        let array_depth = Self {
            depth: object_depth,
        }
        .enter()?;
        Ok(VariantSeqBuilder {
            name: variant,
            inner: SeqBuilder {
                depth: array_depth,
                items: Vec::new(),
            },
        })
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<MapBuilder, EncodeError> {
        Ok(MapBuilder {
            depth: self.enter()?,
            object: Object::new(),
            key: None,
        })
    }

    fn serialize_struct(self, _name: &'static str, len: usize) -> Result<MapBuilder, EncodeError> {
        self.serialize_map(Some(len))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<VariantMapBuilder, EncodeError> {
        let object_depth = self.enter()?;
        let inner_depth = Self {
            depth: object_depth,
        }
        .enter()?;
        Ok(VariantMapBuilder {
            name: variant,
            inner: MapBuilder {
                depth: inner_depth,
                object: Object::new(),
                key: None,
            },
        })
    }
}

/// Collects the elements of an array.
pub(crate) struct SeqBuilder {
    /// The depth of the elements.
    depth: usize,
    items: Vec<Value>,
}

impl SeqBuilder {
    fn push<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), EncodeError> {
        self.items
            .push(value.serialize(ValueSerializer { depth: self.depth })?);
        Ok(())
    }
}

impl SerializeSeq for SeqBuilder {
    type Ok = Value;
    type Error = EncodeError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), EncodeError> {
        self.push(value)
    }

    fn end(self) -> Result<Value, EncodeError> {
        Ok(Value::Array(self.items))
    }
}

impl SerializeTuple for SeqBuilder {
    type Ok = Value;
    type Error = EncodeError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), EncodeError> {
        self.push(value)
    }

    fn end(self) -> Result<Value, EncodeError> {
        Ok(Value::Array(self.items))
    }
}

impl SerializeTupleStruct for SeqBuilder {
    type Ok = Value;
    type Error = EncodeError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), EncodeError> {
        self.push(value)
    }

    fn end(self) -> Result<Value, EncodeError> {
        Ok(Value::Array(self.items))
    }
}

/// Collects the fields of a tuple variant, written as `{"Name": [...]}`.
pub(crate) struct VariantSeqBuilder {
    name: &'static str,
    inner: SeqBuilder,
}

impl SerializeTupleVariant for VariantSeqBuilder {
    type Ok = Value;
    type Error = EncodeError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), EncodeError> {
        self.inner.push(value)
    }

    fn end(self) -> Result<Value, EncodeError> {
        Ok(variant(self.name, Value::Array(self.inner.items)))
    }
}

/// Collects the members of an object.
pub(crate) struct MapBuilder {
    /// The depth of the member values.
    depth: usize,
    object: Object,
    /// A key that `serialize_key` has taken and `serialize_value` has not.
    key: Option<String>,
}

impl MapBuilder {
    fn insert<T: ?Sized + Serialize>(
        &mut self,
        name: String,
        value: &T,
    ) -> Result<(), EncodeError> {
        let value = value.serialize(ValueSerializer { depth: self.depth })?;
        self.object
            .insert(name, value)
            .map_err(|_| EncodeError::DuplicateKey)
    }
}

impl SerializeMap for MapBuilder {
    type Ok = Value;
    type Error = EncodeError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), EncodeError> {
        self.key = Some(key.serialize(KeySerializer)?);
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), EncodeError> {
        // A value without a key is a bug in the type's `Serialize`. It is
        // refused rather than written under a made-up name.
        let name = self
            .key
            .take()
            .ok_or_else(|| <EncodeError as ser::Error>::custom("a map value came without a key"))?;
        self.insert(name, value)
    }

    fn end(self) -> Result<Value, EncodeError> {
        if self.key.is_some() {
            return Err(<EncodeError as ser::Error>::custom(
                "a map key came without a value",
            ));
        }
        Ok(Value::Object(self.object))
    }
}

impl SerializeStruct for MapBuilder {
    type Ok = Value;
    type Error = EncodeError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), EncodeError> {
        self.insert(key.to_owned(), value)
    }

    fn end(self) -> Result<Value, EncodeError> {
        Ok(Value::Object(self.object))
    }
}

/// Collects the fields of a struct variant, written as `{"Name": {...}}`.
pub(crate) struct VariantMapBuilder {
    name: &'static str,
    inner: MapBuilder,
}

impl SerializeStructVariant for VariantMapBuilder {
    type Ok = Value;
    type Error = EncodeError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), EncodeError> {
        self.inner.insert(key.to_owned(), value)
    }

    fn end(self) -> Result<Value, EncodeError> {
        Ok(variant(self.name, Value::Object(self.inner.object)))
    }
}

/// Accepts a map key if, and only if, it is text.
struct KeySerializer;

/// Refuses every kind of map key that is not text.
macro_rules! key_must_be_text {
    ($($method:ident($($argument:ty),*);)*) => {$(
        fn $method(self $(, _: $argument)*) -> Result<String, EncodeError> {
            Err(EncodeError::KeyNotString)
        }
    )*};
}

impl ser::Serializer for KeySerializer {
    type Ok = String;
    type Error = EncodeError;
    type SerializeSeq = Impossible<String, EncodeError>;
    type SerializeTuple = Impossible<String, EncodeError>;
    type SerializeTupleStruct = Impossible<String, EncodeError>;
    type SerializeTupleVariant = Impossible<String, EncodeError>;
    type SerializeMap = Impossible<String, EncodeError>;
    type SerializeStruct = Impossible<String, EncodeError>;
    type SerializeStructVariant = Impossible<String, EncodeError>;

    fn serialize_str(self, v: &str) -> Result<String, EncodeError> {
        Ok(v.to_owned())
    }

    fn serialize_char(self, v: char) -> Result<String, EncodeError> {
        Ok(v.to_string())
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<String, EncodeError> {
        Ok(variant.to_owned())
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<String, EncodeError> {
        value.serialize(self)
    }

    key_must_be_text! {
        serialize_bool(bool);
        serialize_i8(i8);
        serialize_i16(i16);
        serialize_i32(i32);
        serialize_i64(i64);
        serialize_i128(i128);
        serialize_u8(u8);
        serialize_u16(u16);
        serialize_u32(u32);
        serialize_u64(u64);
        serialize_u128(u128);
        serialize_f32(f32);
        serialize_f64(f64);
        serialize_bytes(&[u8]);
        serialize_none();
        serialize_unit();
        serialize_unit_struct(&'static str);
    }

    fn serialize_some<T: ?Sized + Serialize>(self, _value: &T) -> Result<String, EncodeError> {
        Err(EncodeError::KeyNotString)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<String, EncodeError> {
        Err(EncodeError::KeyNotString)
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, EncodeError> {
        Err(EncodeError::KeyNotString)
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, EncodeError> {
        Err(EncodeError::KeyNotString)
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, EncodeError> {
        Err(EncodeError::KeyNotString)
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, EncodeError> {
        Err(EncodeError::KeyNotString)
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, EncodeError> {
        Err(EncodeError::KeyNotString)
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, EncodeError> {
        Err(EncodeError::KeyNotString)
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, EncodeError> {
        Err(EncodeError::KeyNotString)
    }
}
