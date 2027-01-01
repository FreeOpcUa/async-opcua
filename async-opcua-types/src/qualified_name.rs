// OPCUA for Rust
// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2017-2024 Adam Lock

//! Contains the definition of `QualifiedName`.
use std::{
    fmt::{self, Display},
    io::{Read, Write},
    str::FromStr,
    sync::LazyLock,
};

use crate::{
    encoding::{BinaryDecodable, BinaryEncodable, EncodingResult},
    node_id::{percent_encode_uri, try_parse_node_id_uri_part},
    string::*,
    NamespaceMap, StatusCode, UaNullable,
};

#[allow(unused)]
mod opcua {
    pub(super) use crate as types;
}

/// A name qualified by a namespace.
#[derive(PartialEq, Debug, Clone, Eq, Hash)]
pub struct QualifiedName {
    /// The namespace index
    pub namespace_index: u16,
    /// The name.
    pub name: UAString,
}

impl UaNullable for QualifiedName {
    fn is_ua_null(&self) -> bool {
        self.is_null()
    }
}

#[cfg(feature = "xml")]
mod xml {
    use crate::{xml::*, UAString};

    use super::QualifiedName;

    impl XmlType for QualifiedName {
        const TAG: &'static str = "QualifiedName";
    }

    impl XmlEncodable for QualifiedName {
        fn encode(
            &self,
            writer: &mut XmlStreamWriter<&mut dyn std::io::Write>,
            context: &Context<'_>,
        ) -> EncodingResult<()> {
            let namespace_index = context.resolve_namespace_index_inverse(self.namespace_index)?;
            writer.encode_child("NamespaceIndex", &namespace_index, context)?;
            writer.encode_child("Name", &self.name, context)?;
            Ok(())
        }
    }

    impl XmlDecodable for QualifiedName {
        fn decode(
            read: &mut XmlStreamReader<&mut dyn std::io::Read>,
            context: &Context<'_>,
        ) -> Result<Self, Error> {
            let mut namespace_index = None;
            let mut name: Option<UAString> = None;

            read.iter_children(
                |key, stream, ctx| {
                    match key.as_str() {
                        "NamespaceIndex" => {
                            namespace_index = Some(XmlDecodable::decode(stream, ctx)?)
                        }
                        "Name" => name = Some(XmlDecodable::decode(stream, ctx)?),
                        _ => {
                            stream.skip_value()?;
                        }
                    }
                    Ok(())
                },
                context,
            )?;

            let Some(name) = name else {
                return Ok(QualifiedName::null());
            };

            if let Some(namespace_index) = namespace_index {
                Ok(QualifiedName {
                    namespace_index: context.resolve_namespace_index(namespace_index)?,
                    name,
                })
            } else {
                Ok(QualifiedName::new(0, name))
            }
        }
    }
}

#[cfg(feature = "json")]
mod json {
    use super::QualifiedName;

    use crate::json::*;

    // JSON encoding for QualifiedName is special, see 5.3.1.14.
    impl JsonEncodable for QualifiedName {
        fn encode(
            &self,
            stream: &mut JsonStreamWriter<&mut dyn std::io::Write>,
            _ctx: &crate::Context<'_>,
        ) -> crate::EncodingResult<()> {
            if self.is_null() {
                stream.null_value()?;
                return Ok(());
            }
            stream.string_value(&self.to_string())?;
            Ok(())
        }
    }

    impl JsonDecodable for QualifiedName {
        fn decode(
            stream: &mut JsonStreamReader<&mut dyn std::io::Read>,
            ctx: &Context<'_>,
        ) -> crate::EncodingResult<Self> {
            if matches!(stream.peek()?, ValueType::Null) {
                return Ok(QualifiedName::null());
            }

            // Abnormal state occurs when the decoder cannot convert a NamespaceUri to a NamespaceIndex.
            // If this occurs the decoder shall set the NamespaceIndex to 0 and the Name to the
            // raw JSON string that includes the NamespaceUri that cannot be decoded.

            let raw = stream.next_str()?;
            Ok(
                QualifiedName::from_str_with_namespaces(raw, ctx.namespaces())
                    .unwrap_or_else(|_| QualifiedName::new(0, raw)),
            )
        }
    }
}

impl Default for QualifiedName {
    fn default() -> Self {
        Self::null()
    }
}

impl<'a> From<&'a str> for QualifiedName {
    fn from(value: &'a str) -> Self {
        Self {
            namespace_index: 0,
            name: UAString::from(value),
        }
    }
}

impl From<&String> for QualifiedName {
    fn from(value: &String) -> Self {
        Self {
            namespace_index: 0,
            name: UAString::from(value),
        }
    }
}

impl From<String> for QualifiedName {
    fn from(value: String) -> Self {
        Self {
            namespace_index: 0,
            name: UAString::from(value),
        }
    }
}

impl BinaryEncodable for QualifiedName {
    fn byte_len(&self, ctx: &opcua::types::Context<'_>) -> usize {
        let mut size: usize = 0;
        size += self.namespace_index.byte_len(ctx);
        size += self.name.byte_len(ctx);
        size
    }

    fn encode<S: Write + ?Sized>(
        &self,
        stream: &mut S,
        ctx: &crate::Context<'_>,
    ) -> EncodingResult<()> {
        self.namespace_index.encode(stream, ctx)?;
        self.name.encode(stream, ctx)
    }
}
impl BinaryDecodable for QualifiedName {
    fn decode<S: Read + ?Sized>(stream: &mut S, ctx: &crate::Context<'_>) -> EncodingResult<Self> {
        let namespace_index = u16::decode(stream, ctx)?;
        let name = UAString::decode(stream, ctx)?;
        Ok(QualifiedName {
            namespace_index,
            name,
        })
    }
}

static MAP: LazyLock<NamespaceMap> = LazyLock::new(NamespaceMap::new);

impl Display for QualifiedName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.fmt_internal(f, &MAP)
    }
}

impl FromStr for QualifiedName {
    type Err = StatusCode;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str_with_namespaces(s, &MAP)
    }
}

impl QualifiedName {
    /// Create a new qualified name from namespace index and name.
    pub fn new<T>(namespace_index: u16, name: T) -> QualifiedName
    where
        T: Into<UAString>,
    {
        QualifiedName {
            namespace_index,
            name: name.into(),
        }
    }

    /// Create a new empty QualifiedName.
    pub fn null() -> QualifiedName {
        QualifiedName {
            namespace_index: 0,
            name: UAString::null(),
        }
    }

    /// Return `true` if this is the null QualifiedName.
    pub fn is_null(&self) -> bool {
        self.namespace_index == 0 && self.name.is_null()
    }

    /// Parses a qualified name from a string using the format specified in 5.1.12 part 6
    pub fn from_str_with_namespaces(
        s: &str,
        namespaces: &NamespaceMap,
    ) -> Result<Self, StatusCode> {
        // <qualified-name> = <name>
        // <qualified-name> =/ <short-index> ":" <name>
        // <qualified-name> =/ <namespace-uri> ";" <name>
        // <name>           = 1*(UNICODE)
        // <short-index>    = 1*DIGIT
        // <namespace-uri>	= "nsu=" ENCODEDURI
        //
        // The form without a prefix shall only be used for QualifiedNames in the OPC UA Namespace.
        // This is unambiguous because the Name portion of a QualifiedName in the OPC UA Namespace
        // starting with a sequence of digits followed by a colon is prohibited.

        let mut ns_name = match s.split_once(':') {
            Some((ns, name)) => ns.parse::<u16>().ok().map(|ns| (ns, name)),
            None => None,
        };

        if ns_name.is_none() {
            ns_name = match try_parse_node_id_uri_part(s, "nsu=") {
                Ok(Some((nsu, name))) => {
                    let Some(ns) = namespaces.get_index(nsu.as_str()) else {
                        return Err(StatusCode::BadNodeIdInvalid);
                    };
                    Some((ns, name))
                }
                _ => None,
            }
        }

        let (ns, name) = ns_name.unwrap_or((0, s));

        Ok(QualifiedName::new(ns, name))
    }

    /// Formats a qualified name as a string using the format specified in 5.1.12 part 6
    pub fn to_string_with_namespaces(&self, namespaces: &NamespaceMap) -> String {
        let mut s = String::new();
        self.fmt_internal(&mut s, namespaces).unwrap();
        s
    }

    fn fmt_internal(&self, w: &mut impl fmt::Write, namespaces: &NamespaceMap) -> fmt::Result {
        if self.namespace_index == 0 {
            return write!(w, "{}", self.name);
        }

        let nsu = namespaces
            .known_namespaces()
            .iter()
            .find_map(|(ns, idx)| (*idx == self.namespace_index).then_some(ns));

        match nsu {
            Some(nsu) => write!(w, "nsu={};{}", percent_encode_uri(nsu), self.name),
            None => write!(w, "{}:{}", self.namespace_index, self.name),
        }
    }
}
