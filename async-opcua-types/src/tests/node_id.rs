use std::{
    collections::HashMap,
    hash::{Hash, Hasher},
    str::FromStr,
};

use crate::node_id::IntoNodeIdRef;

use crate::*;

#[test]
fn parse_invalid_node_id() {
    // These are all malformed node ids that should fail parsing
    [
        "",
        "ns=2",
        "i= 0",
        "ns=2;i=0 ",
        " ns=2;i=0 ",
        "ns=99 ;i=35",
        "ns=99;i=x",
        "ns=;s=valid str",
        "ns=;g=efa38e40-f232-497a-a534-f205e800d73", // Missing char
        "ns=65537;s=valid str",
    ]
    .iter()
    .for_each(|s| {
        assert!(NodeId::from_str(s).is_err());
    });
}

#[test]
fn parse_node_id_integer() {
    // Integer
    let node_id = NodeId::from_str("i=13").unwrap();
    assert_eq!(node_id.namespace, 0);
    assert_eq!(node_id.identifier, Identifier::Numeric(13));
    assert_eq!(format!("{node_id}"), "i=13");

    let node_id = NodeId::from_str("ns=99;i=35").unwrap();
    assert_eq!(node_id.namespace, 99);
    assert_eq!(node_id.identifier, Identifier::Numeric(35));
    assert_eq!(format!("{node_id}"), "ns=99;i=35");
}

#[test]
fn parse_node_id_string() {
    // String
    let node_id = NodeId::from_str("ns=1;s=Hello World").unwrap();
    assert_eq!(node_id.namespace, 1);
    assert_eq!(
        node_id.identifier,
        Identifier::String(UAString::from("Hello World"))
    );
    assert_eq!(format!("{node_id}"), "ns=1;s=Hello World");

    let node_id = NodeId::from_str("s=No NS this time").unwrap();
    assert_eq!(node_id.namespace, 0);
    assert_eq!(
        node_id.identifier,
        Identifier::String(UAString::from("No NS this time"))
    );
    assert_eq!(format!("{node_id}"), "s=No NS this time");
}

#[test]
fn parse_node_id_guid() {
    // Guid (note the mixed case)
    let node_id = NodeId::from_str("g=72962B91-FA75-4ae6-8D28-B404DC7DAF63").unwrap();
    assert_eq!(node_id.namespace, 0);
    assert_eq!(
        node_id.identifier,
        Identifier::Guid(Guid::from_str("72962B91-FA75-4ae6-8D28-B404DC7DAF63").unwrap())
    );
    // All lower case when returned
    assert_eq!(
        format!("{node_id}"),
        "g=72962b91-fa75-4ae6-8d28-b404dc7daf63"
    );
}

#[test]
fn parse_node_id_byte_string() {
    // ByteString (sample bytes comes from OPC UA spec)
    let node_id = NodeId::from_str("ns=1;b=M/RbKBsRVkePCePcx24oRA==").unwrap();
    assert_eq!(node_id.namespace, 1);
    assert_eq!(
        node_id.identifier,
        Identifier::ByteString(ByteString::from_base64("M/RbKBsRVkePCePcx24oRA==").unwrap())
    );
    // Turn byte string back to string, compare to original
    assert_eq!(format!("{node_id}"), "ns=1;b=M/RbKBsRVkePCePcx24oRA==");
}

#[test]
fn parse_node_id_with_namespaces() {
    let mut map = NamespaceMap::new();
    let ns = map.add_namespace("foo");
    assert_eq!(
        NodeId::from_str_with_namespaces("nsu=foo;s=bar", &map)
            .unwrap()
            .namespace,
        ns
    );
    assert_eq!(
        NodeId::from_str_with_namespaces("nsu=baz;s=bar", &map),
        Err(StatusCode::BadNodeIdInvalid)
    );
}

#[test]
fn format_node_id_with_namespaces() {
    let mut map = NamespaceMap::new();
    let ns = map.add_namespace("foo");
    let node_id = NodeId {
        namespace: ns,
        identifier: Identifier::String("bar".into()),
    };
    assert_eq!(node_id.to_string_with_namespaces(&map), "nsu=foo;s=bar");
    let node_id = NodeId {
        namespace: 20,
        identifier: Identifier::String("bar".into()),
    };
    assert_eq!(node_id.to_string_with_namespaces(&map), "ns=20;s=bar");
}

#[test]
fn expanded_node_id() {
    // Parse invalid expanded node ids
    [
        "",
        " ns=1;s=Hello World",
        "svr=33;nsu=http://foo;i=10 ",
        "svr=;nsu=foo;s=Hello World",
        "svr=5;ns=;s=Hello World",
        "svr=5;ns=5;",
        "svr=5;ns=5;x=",
        "svr=5;ns u=foo;s=Hello World",
        "svr=5;nsu=foo;ns=5;s=Hello World",
        "svr=5;ns=5;nsu=foo;s=Hello World",
        "svr=5;nsu=foo;ns=0;s=Hello World",
    ]
    .iter()
    .for_each(|s| {
        assert!(
            ExpandedNodeId::from_str(s).is_err(),
            "{s} is supposed to be invalid expanded node id"
        );
    });

    assert!(ExpandedNodeId::from_str("svr=5;ns=22;s=Hello World").is_ok());
    assert!(ExpandedNodeId::from_str("svr=5;nsu=foo;s=Hello World").is_ok());

    // Test escaping from a string
    let node_id = ExpandedNodeId::from_str("svr=5;nsu=foo%3b%25;i=22").unwrap();
    assert_eq!(node_id.server_index, 5);
    assert_eq!(node_id.namespace_uri.as_ref(), "foo;%");
    assert_eq!(node_id.node_id, NodeId::from_str("i=22").unwrap());

    // Test escaping into a string
    let node_id = ExpandedNodeId {
        node_id: NodeId::from_str("ns=1;s=Hello World").unwrap(), // Note: ns=1 should not display because the urn is present
        namespace_uri: UAString::from("http://foo;blah%"),        // Contains escaped chars ; and %
        server_index: 33,
    };
    assert_eq!(
        format!("{node_id}"),
        "svr=33;nsu=http://foo%3Bblah%25;s=Hello World"
    );

    // Turn node into and out of a string, ensure equals itself
    let node_id = ExpandedNodeId {
        node_id: NodeId::from_str("ns=1;s=Hello World").unwrap(),
        namespace_uri: UAString::null(),
        server_index: 33,
    };
    assert_eq!(format!("{node_id}"), "svr=33;ns=1;s=Hello World");
    assert_eq!(
        ExpandedNodeId::from_str("svr=33;ns=1;s=Hello World").unwrap(),
        node_id
    );

    // Server index is optional
    assert_eq!(
        ExpandedNodeId::from_str("ns=1;s=Hello World").unwrap(),
        ExpandedNodeId::from_str("svr=0;ns=1;s=Hello World").unwrap(),
    );
    assert_eq!(
        ExpandedNodeId::from_str("nsu=foo;s=Hello World").unwrap(),
        ExpandedNodeId::from_str("svr=0;nsu=foo;s=Hello World").unwrap(),
    );

    // So is ns or nsu
    assert_eq!(
        ExpandedNodeId::from_str("s=Hello World").unwrap(),
        ExpandedNodeId::from_str("svr=0;ns=0;s=Hello World").unwrap(),
    );

    // http://opcfoundation.org/UA/ is not written
    assert_eq!(
        ExpandedNodeId::from_str("svr=0;nsu=http://opcfoundation.org/UA/;s=Hello World")
            .unwrap()
            .to_string(),
        String::from("s=Hello World")
    );
}

#[test]
fn parse_expanded_node_id_with_servers() {
    let mut map = HashMap::new();
    map.insert("test", 1u32);
    assert_eq!(
        ExpandedNodeId::from_str_with_servers("svu=test;nsu=foo;s=bar", |v| map.get(v).copied())
            .unwrap()
            .server_index,
        1
    );
    assert_eq!(
        ExpandedNodeId::from_str_with_servers("svu=unknown;nsu=baz;s=bar", |v| map.get(v).copied()),
        Err(StatusCode::BadNodeIdInvalid)
    );
}

#[test]
fn format_expanded_node_id_with_servers() {
    let mut map = HashMap::new();
    map.insert(1u32, "test");
    let expanded_node_id = ExpandedNodeId {
        server_index: 1,
        namespace_uri: "foo".into(),
        node_id: NodeId {
            namespace: 0,
            identifier: Identifier::String("bar".into()),
        },
    };
    assert_eq!(
        expanded_node_id.to_string_with_servers(|v| map.get(&v)),
        "svu=test;nsu=foo;s=bar"
    );
    let expanded_node_id = ExpandedNodeId {
        server_index: 20,
        namespace_uri: "foo".into(),
        node_id: NodeId {
            namespace: 0,
            identifier: Identifier::String("bar".into()),
        },
    };
    assert_eq!(
        expanded_node_id.to_string_with_servers(|v| map.get(&v)),
        "svr=20;nsu=foo;s=bar"
    );
}

#[test]
fn test_hash_node_id() {
    fn hash<T: Hash>(value: &T) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    assert_eq!(
        hash(&NodeId::new(1, "test")),
        hash(&(1, "test").into_node_id_ref())
    );
    assert_eq!(hash(&NodeId::new(1, 2)), hash(&(1, 2).into_node_id_ref()));
    assert_eq!(
        hash(&NodeId::new(
            1,
            Guid::from_str("72962B91-FA75-4ae6-8D28-B404DC7DAF63").unwrap()
        )),
        hash(
            &(
                1,
                &Guid::from_str("72962B91-FA75-4ae6-8D28-B404DC7DAF63").unwrap()
            )
                .into_node_id_ref()
        )
    );
    assert_eq!(
        hash(&NodeId::new(1, UAString::from("test"))),
        hash(&(1, &UAString::from("test")).into_node_id_ref())
    );
    assert_eq!(
        hash(&NodeId::new(1, ByteString::from(&[1, 2, 3]))),
        hash(&(1, &[1u8, 2, 3] as &[u8]).into_node_id_ref())
    );
}
