use std::{collections::HashMap, sync::atomic::Ordering, time::Duration};

use crate::utils::{client_user_token, default_server, Tester};

use super::utils::{array_value, read_value_id, read_value_ids, setup};
use chrono::TimeDelta;
use futures::TryStreamExt;
use opcua::{
    client::HistoryReadAction,
    server::address_space::{
        AccessLevel, DataTypeBuilder, EventNotifier, MethodBuilder, ObjectBuilder,
        ObjectTypeBuilder, ReferenceTypeBuilder, VariableBuilder, VariableTypeBuilder, ViewBuilder,
    },
    types::{
        AttributeId, DataTypeId, DataValue, DateTime, HistoryData, HistoryReadValueId, NodeClass,
        NodeId, ObjectId, ObjectTypeId, QualifiedName, ReadRawModifiedDetails, ReadValueId,
        ReferenceTypeId, StatusCode, TimestampsToReturn, VariableId, VariableTypeId, Variant,
        WriteMask,
    },
};
use opcua_client::{
    browser::BrowseFilter, custom_types::DataTypeTreeBuilder, services::Read, DefaultRetryPolicy,
    ExponentialBackoff, UARequest,
};
use opcua_types::{custom::DataTypeTree, BrowseResultMaskFlags, TryFromVariant};

#[tokio::test]
async fn read() {
    let (tester, _nm, session) = setup().await;

    // Read the service level, plus the ServerArray, which must contain this
    // server's application URI at index 0 (OPC UA Part 5, 6.3.1).
    tester.handle.set_service_level(123);
    let r = session
        .read(
            &[
                read_value_id(AttributeId::Value, VariableId::Server_ServiceLevel),
                read_value_id(AttributeId::Value, VariableId::Server_ServerArray),
            ],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();
    assert_eq!(2, r.len());
    assert_eq!(&Variant::Byte(123), r[0].value.as_ref().unwrap());
    assert_eq!(Some(StatusCode::Good), r[1].status);
    assert_eq!(
        array_value(&r[1]),
        &vec![Variant::String("urn:integration_server".into())]
    );
}

#[tokio::test]
async fn read_configured_server_capabilities() {
    use opcua_client::browser::BrowseFilter;
    use VariableId::*;

    for (max_items, diagnostics) in [(11, true), (0, false)] {
        let mut server = default_server()
            .max_sessions(7)
            .locale_ids(vec!["ko-KR".into(), "en".into()])
            .diagnostics_enabled(diagnostics);
        let limits = &mut server.limits_mut().subscriptions;
        limits.max_subscriptions_per_session = 3;
        limits.max_monitored_items_per_sub = max_items;
        limits.max_monitored_item_queue_size = 9;
        let mut tester = Tester::new(server, false).await;
        let session = tester
            .connect_and_wait(
                opcua_crypto::SecurityPolicy::None,
                opcua_types::MessageSecurityMode::None,
                opcua_client::IdentityToken::Anonymous,
            )
            .await
            .unwrap();

        let properties = [
            (
                Server_ServerCapabilities_LocaleIdArray,
                Some(vec!["ko-KR".to_owned(), "en".to_owned()].into()),
            ),
            (Server_ServerCapabilities_MaxSessions, Some(7u32.into())),
            (
                Server_ServerCapabilities_MaxSubscriptionsPerSession,
                Some(3u32.into()),
            ),
            (
                Server_ServerCapabilities_MaxMonitoredItemsPerSubscription,
                (max_items > 0).then_some(11u32.into()),
            ),
            (
                Server_ServerCapabilities_MaxMonitoredItemsQueueSize,
                Some(9u32.into()),
            ),
            (Server_ServerCapabilities_MaxSubscriptions, None),
            (Server_ServerCapabilities_MaxMonitoredItems, None),
            (Server_ServerCapabilities_MaxSelectClauseParameters, None),
            (Server_ServerCapabilities_MaxWhereClauseParameters, None),
        ];
        let cap = BrowseFilter::new_hierarchical()
            .new_description_from_node(ObjectId::Server_ServerCapabilities.into());
        let browse = session.browse(&[cap], 1000, None).await.unwrap();
        let references = browse[0].references.as_ref().unwrap();
        for (id, value) in &properties {
            assert_eq!(
                references.iter().any(|r| r.node_id.node_id == *id),
                value.is_some(),
                "{id:?}"
            );
        }

        let mut expected = Vec::from(properties);
        expected.push((
            Server_ServerDiagnostics_EnabledFlag,
            Some(diagnostics.into()),
        ));
        let nodes: Vec<_> = expected
            .iter()
            .map(|(id, _)| ReadValueId::new_value((*id).into()))
            .collect();
        let results = session
            .read(&nodes, TimestampsToReturn::Both, 0.0)
            .await
            .unwrap();
        assert_eq!(results.len(), nodes.len());
        for (dv, (id, value)) in results.into_iter().zip(expected) {
            if let Some(value) = value {
                assert_eq!(dv.status(), StatusCode::Good, "{id:?}");
                assert_eq!(dv.value, Some(value), "{id:?}");
            } else {
                assert_eq!(dv.status(), StatusCode::BadNodeIdUnknown, "{id:?}");
            }
        }
    }
}

#[tokio::test]
async fn read_variable() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .historizing(true)
            .array_dimensions(&[2])
            .value(vec![1, 2])
            .description("Description")
            .value_rank(1)
            .data_type(DataTypeId::Int32)
            .access_level(AccessLevel::CURRENT_READ)
            .user_access_level(AccessLevel::CURRENT_READ)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&VariableTypeId::BaseDataVariableType.into()),
        Vec::new(),
    );

    let r = session
        .read(
            &read_value_ids(
                &[
                    AttributeId::Value,
                    AttributeId::Historizing,
                    AttributeId::ArrayDimensions,
                    AttributeId::Description,
                    AttributeId::ValueRank,
                    AttributeId::DataType,
                    AttributeId::AccessLevel,
                    AttributeId::UserAccessLevel,
                    AttributeId::DisplayName,
                    AttributeId::BrowseName,
                    AttributeId::NodeClass,
                    AttributeId::NodeId,
                ],
                &id,
            ),
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(
        array_value(&r[0]),
        &vec![Variant::Int32(1), Variant::Int32(2)]
    );
    assert_eq!(r[1].value, Some(Variant::Boolean(true)));
    assert_eq!(array_value(&r[2]), &vec![Variant::UInt32(2)]);
    assert_eq!(
        r[3].value,
        Some(Variant::LocalizedText(Box::new("Description".into())))
    );
    assert_eq!(r[4].value, Some(Variant::Int32(1)));
    assert_eq!(
        r[5].value,
        Some(Variant::NodeId(Box::new(DataTypeId::Int32.into())))
    );
    assert_eq!(r[6].value, Some(Variant::Byte(1)));
    assert_eq!(r[7].value, Some(Variant::Byte(1)));
    assert_eq!(
        r[8].value,
        Some(Variant::LocalizedText(Box::new("TestVar1".into())))
    );
    assert_eq!(
        r[9].value,
        Some(Variant::QualifiedName(Box::new("TestVar1".into())))
    );
    assert_eq!(
        r[10].value,
        Some(Variant::Int32(NodeClass::Variable as i32))
    );
    assert_eq!(r[11].value, Some(Variant::NodeId(Box::new(id))));
}

#[tokio::test]
async fn read_object() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        ObjectBuilder::new(&id, "TestObj1", "TestObj1")
            .description("Description")
            .event_notifier(EventNotifier::SUBSCRIBE_TO_EVENTS)
            .write_mask(WriteMask::DISPLAY_NAME)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&ObjectTypeId::FolderType.into()),
        Vec::new(),
    );

    let r = session
        .read(
            &read_value_ids(
                &[
                    AttributeId::Description,
                    AttributeId::DisplayName,
                    AttributeId::BrowseName,
                    AttributeId::NodeClass,
                    AttributeId::NodeId,
                    AttributeId::EventNotifier,
                    AttributeId::WriteMask,
                ],
                &id,
            ),
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(
        r[0].value,
        Some(Variant::LocalizedText(Box::new("Description".into())))
    );
    assert_eq!(
        r[1].value,
        Some(Variant::LocalizedText(Box::new("TestObj1".into())))
    );
    assert_eq!(
        r[2].value,
        Some(Variant::QualifiedName(Box::new("TestObj1".into())))
    );
    assert_eq!(r[3].value, Some(Variant::Int32(NodeClass::Object as i32)));
    assert_eq!(r[4].value, Some(Variant::NodeId(Box::new(id))));
    assert_eq!(
        r[5].value,
        Some(Variant::Byte(EventNotifier::SUBSCRIBE_TO_EVENTS.bits()))
    );
    assert_eq!(
        r[6].value,
        Some(Variant::UInt32(WriteMask::DISPLAY_NAME.bits()))
    );
}

#[tokio::test]
async fn read_view() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        ViewBuilder::new(&id, "TestView1", "TestView1")
            .description("Description")
            .event_notifier(EventNotifier::SUBSCRIBE_TO_EVENTS)
            .contains_no_loops(true)
            .write_mask(WriteMask::DISPLAY_NAME)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        None,
        Vec::new(),
    );

    let r = session
        .read(
            &read_value_ids(
                &[
                    AttributeId::Description,
                    AttributeId::DisplayName,
                    AttributeId::BrowseName,
                    AttributeId::NodeClass,
                    AttributeId::NodeId,
                    AttributeId::EventNotifier,
                    AttributeId::WriteMask,
                    AttributeId::ContainsNoLoops,
                ],
                &id,
            ),
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(
        r[0].value,
        Some(Variant::LocalizedText(Box::new("Description".into())))
    );
    assert_eq!(
        r[1].value,
        Some(Variant::LocalizedText(Box::new("TestView1".into())))
    );
    assert_eq!(
        r[2].value,
        Some(Variant::QualifiedName(Box::new("TestView1".into())))
    );
    assert_eq!(r[3].value, Some(Variant::Int32(NodeClass::View as i32)));
    assert_eq!(r[4].value, Some(Variant::NodeId(Box::new(id))));
    assert_eq!(
        r[5].value,
        Some(Variant::Byte(EventNotifier::SUBSCRIBE_TO_EVENTS.bits()))
    );
    assert_eq!(
        r[6].value,
        Some(Variant::UInt32(WriteMask::DISPLAY_NAME.bits()))
    );
    assert_eq!(r[7].value, Some(Variant::Boolean(true)));
}

#[tokio::test]
async fn read_method() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        MethodBuilder::new(&id, "TestMethod1", "TestMethod1")
            .description("Description")
            .user_executable(false)
            .write_mask(WriteMask::DISPLAY_NAME)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        None,
        Vec::new(),
    );

    let r = session
        .read(
            &read_value_ids(
                &[
                    AttributeId::Description,
                    AttributeId::DisplayName,
                    AttributeId::BrowseName,
                    AttributeId::NodeClass,
                    AttributeId::NodeId,
                    AttributeId::WriteMask,
                    AttributeId::Executable,
                    AttributeId::UserExecutable,
                ],
                &id,
            ),
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(
        r[0].value,
        Some(Variant::LocalizedText(Box::new("Description".into())))
    );
    assert_eq!(
        r[1].value,
        Some(Variant::LocalizedText(Box::new("TestMethod1".into())))
    );
    assert_eq!(
        r[2].value,
        Some(Variant::QualifiedName(Box::new("TestMethod1".into())))
    );
    assert_eq!(r[3].value, Some(Variant::Int32(NodeClass::Method as i32)));
    assert_eq!(r[4].value, Some(Variant::NodeId(Box::new(id))));
    assert_eq!(
        r[5].value,
        Some(Variant::UInt32(WriteMask::DISPLAY_NAME.bits()))
    );
    assert_eq!(r[6].value, Some(Variant::Boolean(true)));
    assert_eq!(r[7].value, Some(Variant::Boolean(false)));
}

#[tokio::test]
async fn read_object_type() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        ObjectTypeBuilder::new(&id, "TestObjectType1", "TestObjectType1")
            .description("Description")
            .is_abstract(true)
            .write_mask(WriteMask::DISPLAY_NAME)
            .build()
            .into(),
        &ObjectTypeId::BaseObjectType.into(),
        &ReferenceTypeId::HasSubtype.into(),
        None,
        Vec::new(),
    );

    let r = session
        .read(
            &read_value_ids(
                &[
                    AttributeId::Description,
                    AttributeId::DisplayName,
                    AttributeId::BrowseName,
                    AttributeId::NodeClass,
                    AttributeId::NodeId,
                    AttributeId::WriteMask,
                    AttributeId::IsAbstract,
                ],
                &id,
            ),
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(
        r[0].value,
        Some(Variant::LocalizedText(Box::new("Description".into())))
    );
    assert_eq!(
        r[1].value,
        Some(Variant::LocalizedText(Box::new("TestObjectType1".into())))
    );
    assert_eq!(
        r[2].value,
        Some(Variant::QualifiedName(Box::new("TestObjectType1".into())))
    );
    assert_eq!(
        r[3].value,
        Some(Variant::Int32(NodeClass::ObjectType as i32))
    );
    assert_eq!(r[4].value, Some(Variant::NodeId(Box::new(id))));
    assert_eq!(
        r[5].value,
        Some(Variant::UInt32(WriteMask::DISPLAY_NAME.bits()))
    );
    assert_eq!(r[6].value, Some(Variant::Boolean(true)));
}

#[tokio::test]
async fn read_variable_type() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableTypeBuilder::new(&id, "TestVariableType1", "TestVariableType1")
            .description("Description")
            .is_abstract(true)
            .data_type(DataTypeId::Int32)
            .array_dimensions(&[2])
            .value(vec![1, 2])
            .value_rank(1)
            .write_mask(WriteMask::DISPLAY_NAME)
            .build()
            .into(),
        &ObjectTypeId::BaseObjectType.into(),
        &ReferenceTypeId::HasSubtype.into(),
        None,
        Vec::new(),
    );

    let r = session
        .read(
            &read_value_ids(
                &[
                    AttributeId::Description,
                    AttributeId::DisplayName,
                    AttributeId::BrowseName,
                    AttributeId::NodeClass,
                    AttributeId::NodeId,
                    AttributeId::WriteMask,
                    AttributeId::IsAbstract,
                    AttributeId::DataType,
                    AttributeId::ArrayDimensions,
                    AttributeId::ValueRank,
                    AttributeId::Value,
                ],
                &id,
            ),
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(
        r[0].value,
        Some(Variant::LocalizedText(Box::new("Description".into())))
    );
    assert_eq!(
        r[1].value,
        Some(Variant::LocalizedText(Box::new("TestVariableType1".into())))
    );
    assert_eq!(
        r[2].value,
        Some(Variant::QualifiedName(Box::new("TestVariableType1".into())))
    );
    assert_eq!(
        r[3].value,
        Some(Variant::Int32(NodeClass::VariableType as i32))
    );
    assert_eq!(r[4].value, Some(Variant::NodeId(Box::new(id))));
    assert_eq!(
        r[5].value,
        Some(Variant::UInt32(WriteMask::DISPLAY_NAME.bits()))
    );
    assert_eq!(r[6].value, Some(Variant::Boolean(true)));
    assert_eq!(
        r[7].value,
        Some(Variant::NodeId(Box::new(DataTypeId::Int32.into())))
    );
    assert_eq!(array_value(&r[8]), &vec![Variant::UInt32(2)]);
    assert_eq!(r[9].value, Some(Variant::Int32(1)));
    assert_eq!(
        array_value(&r[10]),
        &vec![Variant::Int32(1), Variant::Int32(2)]
    );
}

#[tokio::test]
async fn read_data_type() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        DataTypeBuilder::new(&id, "TestDataType1", "TestDataType1")
            .description("Description")
            .is_abstract(true)
            .write_mask(WriteMask::DISPLAY_NAME)
            .build()
            .into(),
        &DataTypeId::BaseDataType.into(),
        &ReferenceTypeId::HasSubtype.into(),
        None,
        Vec::new(),
    );

    let r = session
        .read(
            &read_value_ids(
                &[
                    AttributeId::Description,
                    AttributeId::DisplayName,
                    AttributeId::BrowseName,
                    AttributeId::NodeClass,
                    AttributeId::NodeId,
                    AttributeId::WriteMask,
                    AttributeId::IsAbstract,
                ],
                &id,
            ),
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(
        r[0].value,
        Some(Variant::LocalizedText(Box::new("Description".into())))
    );
    assert_eq!(
        r[1].value,
        Some(Variant::LocalizedText(Box::new("TestDataType1".into())))
    );
    assert_eq!(
        r[2].value,
        Some(Variant::QualifiedName(Box::new("TestDataType1".into())))
    );
    assert_eq!(r[3].value, Some(Variant::Int32(NodeClass::DataType as i32)));
    assert_eq!(r[4].value, Some(Variant::NodeId(Box::new(id))));
    assert_eq!(
        r[5].value,
        Some(Variant::UInt32(WriteMask::DISPLAY_NAME.bits()))
    );
    assert_eq!(r[6].value, Some(Variant::Boolean(true)));
}

#[tokio::test]
async fn read_reference_type() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        ReferenceTypeBuilder::new(&id, "TestReferenceType1", "TestReferenceType1")
            .description("Description")
            .is_abstract(true)
            .symmetric(true)
            .inverse_name("Inverse")
            .write_mask(WriteMask::DISPLAY_NAME)
            .build()
            .into(),
        &ReferenceTypeId::References.into(),
        &ReferenceTypeId::HasSubtype.into(),
        None,
        Vec::new(),
    );

    let r = session
        .read(
            &read_value_ids(
                &[
                    AttributeId::Description,
                    AttributeId::DisplayName,
                    AttributeId::BrowseName,
                    AttributeId::NodeClass,
                    AttributeId::NodeId,
                    AttributeId::WriteMask,
                    AttributeId::IsAbstract,
                    AttributeId::Symmetric,
                    AttributeId::InverseName,
                ],
                &id,
            ),
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(
        r[0].value,
        Some(Variant::LocalizedText(Box::new("Description".into())))
    );
    assert_eq!(
        r[1].value,
        Some(Variant::LocalizedText(Box::new(
            "TestReferenceType1".into()
        )))
    );
    assert_eq!(
        r[2].value,
        Some(Variant::QualifiedName(Box::new(
            "TestReferenceType1".into()
        )))
    );
    assert_eq!(
        r[3].value,
        Some(Variant::Int32(NodeClass::ReferenceType as i32))
    );
    assert_eq!(r[4].value, Some(Variant::NodeId(Box::new(id))));
    assert_eq!(
        r[5].value,
        Some(Variant::UInt32(WriteMask::DISPLAY_NAME.bits()))
    );
    assert_eq!(r[6].value, Some(Variant::Boolean(true)));
    assert_eq!(r[7].value, Some(Variant::Boolean(true)));
    assert_eq!(
        r[8].value,
        Some(Variant::LocalizedText(Box::new("Inverse".into())))
    );
}

#[tokio::test]
async fn read_mixed() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .historizing(true)
            .value("value")
            .description("Description")
            .value_rank(1)
            .data_type(DataTypeId::String)
            .access_level(AccessLevel::CURRENT_READ)
            .user_access_level(AccessLevel::CURRENT_READ)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&VariableTypeId::BaseDataVariableType.into()),
        Vec::new(),
    );

    // Read from various nodes in different node managers
    tester.handle.set_service_level(200);
    let r = session
        .read(
            &[
                read_value_id(AttributeId::DisplayName, &id),
                read_value_id(AttributeId::Value, &id),
                read_value_id(AttributeId::Value, VariableId::Server_ServiceLevel),
                read_value_id(AttributeId::DisplayName, ObjectId::Server),
                // Wrong attribute
                read_value_id(AttributeId::Value, ObjectId::Server),
                // Invalid node, valid namespace
                read_value_id(AttributeId::Value, nm.inner().next_node_id()),
                // Invalid namespace
                read_value_id(AttributeId::Value, NodeId::new(100, 1)),
                // Index range on non-value
                ReadValueId {
                    node_id: VariableId::Server_ServiceLevel.into(),
                    attribute_id: AttributeId::Value as u32,
                    index_range: opcua_types::NumericRange::Index(1),
                    ..Default::default()
                },
                // Invalid encoding
                ReadValueId {
                    node_id: VariableId::Server_ServiceLevel.into(),
                    attribute_id: AttributeId::Value as u32,
                    data_encoding: QualifiedName::from("foo"),
                    ..Default::default()
                },
            ],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(
        r[0].value,
        Some(Variant::LocalizedText(Box::new("TestVar1".into())))
    );
    assert_eq!(r[1].value, Some(Variant::String("value".into())));
    assert_eq!(r[2].value, Some(Variant::Byte(200)));
    assert_eq!(
        r[3].value,
        Some(Variant::LocalizedText(Box::new("Server".into())))
    );
    assert_eq!(r[4].status, Some(StatusCode::BadAttributeIdInvalid));
    assert_eq!(r[4].value, None);
    assert_eq!(r[5].status, Some(StatusCode::BadNodeIdUnknown));
    assert_eq!(r[5].value, None);
    assert_eq!(r[6].status, Some(StatusCode::BadNodeIdUnknown));
    assert_eq!(r[6].value, None);
    assert_eq!(r[7].status, Some(StatusCode::BadIndexRangeDataMismatch));
    assert_eq!(r[7].value, None);
    assert_eq!(r[8].status, Some(StatusCode::BadDataEncodingInvalid));
    assert_eq!(r[8].value, None);
}

#[tokio::test]
async fn read_limits() {
    let (tester, _nm, session) = setup().await;

    let read_limit = tester
        .handle
        .info()
        .config
        .limits
        .operational
        .max_nodes_per_read;

    // Read zero
    let r = session
        .read(&[], TimestampsToReturn::Both, 0.0)
        .await
        .unwrap_err();
    assert_eq!(r.status(), StatusCode::BadNothingToDo);

    // Invalid max age
    let r = session
        .read(
            &[read_value_id(AttributeId::DisplayName, ObjectId::Server)],
            TimestampsToReturn::Both,
            -15.0,
        )
        .await
        .unwrap_err();
    assert_eq!(r.status(), StatusCode::BadMaxAgeInvalid);

    // Invalid timestamps to return
    let r = session
        .read(
            &[read_value_id(AttributeId::DisplayName, ObjectId::Server)],
            TimestampsToReturn::Invalid,
            0.0,
        )
        .await
        .unwrap_err();
    assert_eq!(r.status(), StatusCode::BadTimestampsToReturnInvalid);

    // Too many operations
    let ops: Vec<_> = (0..(read_limit + 1))
        .map(|r| read_value_id(AttributeId::Value, NodeId::new(2, r as u32)))
        .collect();
    let r = session
        .read(&ops, TimestampsToReturn::Both, 0.0)
        .await
        .unwrap_err();
    assert_eq!(r.status(), StatusCode::BadTooManyOperations);

    // Exact number of operations, should not fail, though the reads will probably fail, mostly.
    let ops: Vec<_> = (0..read_limit)
        .map(|r| read_value_id(AttributeId::Value, NodeId::new(2, r as u32)))
        .collect();
    session
        .read(&ops, TimestampsToReturn::Both, 0.0)
        .await
        .unwrap();
}

#[tokio::test]
async fn history_read_raw() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .historizing(true)
            .value(0)
            .description("Description")
            .data_type(DataTypeId::Int32)
            .access_level(AccessLevel::CURRENT_READ | AccessLevel::HISTORY_READ)
            .user_access_level(AccessLevel::CURRENT_READ | AccessLevel::HISTORY_READ)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&VariableTypeId::BaseDataVariableType.into()),
        Vec::new(),
    );

    let start = DateTime::now() - TimeDelta::try_seconds(1000).unwrap();

    nm.inner().add_history(
        &id,
        (0..1000).map(|v| DataValue {
            value: Some((v as i32).into()),
            status: Some(StatusCode::Good),
            source_timestamp: Some(start + TimeDelta::try_seconds(v).unwrap()),
            server_timestamp: Some(start + TimeDelta::try_seconds(v).unwrap()),
            ..Default::default()
        }),
    );

    let action = HistoryReadAction::ReadRawModifiedDetails(ReadRawModifiedDetails {
        is_read_modified: false,
        start_time: start,
        end_time: start + TimeDelta::try_seconds(2000).unwrap(),
        num_values_per_node: 100,
        return_bounds: false,
    });

    // Read up to 100, should get the 100 first.
    let r = session
        .history_read(
            action.clone(),
            TimestampsToReturn::Both,
            false,
            &[HistoryReadValueId {
                node_id: id.clone(),
                index_range: Default::default(),
                data_encoding: Default::default(),
                continuation_point: Default::default(),
            }],
        )
        .await
        .unwrap();

    assert_eq!(r.len(), 1);
    let v = &r[0];
    assert!(!v.continuation_point.is_null());
    assert_eq!(v.status_code, StatusCode::Good);
    let mut data = v
        .history_data
        .inner_as::<HistoryData>()
        .unwrap()
        .data_values
        .clone()
        .unwrap();

    assert_eq!(data.len(), 100);

    let mut cp = v.continuation_point.clone();

    // Read the 100 next in a loop until we reach the end.
    for i in 0..9 {
        let r = session
            .history_read(
                action.clone(),
                TimestampsToReturn::Both,
                false,
                &[HistoryReadValueId {
                    node_id: id.clone(),
                    index_range: Default::default(),
                    data_encoding: Default::default(),
                    continuation_point: cp,
                }],
            )
            .await
            .unwrap();

        assert_eq!(r.len(), 1);
        let v = &r[0];
        if i == 8 {
            assert!(v.continuation_point.is_null());
        } else {
            assert!(!v.continuation_point.is_null(), "Expected cp for i = {i}");
        }
        assert_eq!(v.status_code, StatusCode::Good);
        let next_data = v
            .history_data
            .inner_as::<HistoryData>()
            .unwrap()
            .data_values
            .as_ref()
            .unwrap();

        assert_eq!(next_data.len(), 100);
        data.extend(next_data.iter().cloned());

        cp = v.continuation_point.clone();
    }

    // Data should be from 0 to 999, with the correct timestamps
    // This part is more a test of the test node manager,
    // but it's good to verify that continuation points work as expected.
    assert_eq!(1000, data.len());
    for (idx, it) in data.into_iter().enumerate() {
        let v = match it.value.as_ref().unwrap() {
            Variant::Int32(v) => *v,
            _ => panic!("Wrong value type: {:?}", it.value),
        };
        assert_eq!(idx as i32, v);
        assert_eq!(
            it.source_timestamp,
            Some(start + TimeDelta::try_seconds(idx as i64).unwrap())
        );
    }
}

#[tokio::test]
async fn history_read_release_continuation_points() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .historizing(true)
            .value(0)
            .description("Description")
            .data_type(DataTypeId::Int32)
            .access_level(AccessLevel::CURRENT_READ | AccessLevel::HISTORY_READ)
            .user_access_level(AccessLevel::CURRENT_READ | AccessLevel::HISTORY_READ)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&VariableTypeId::BaseDataVariableType.into()),
        Vec::new(),
    );

    let start = DateTime::now() - TimeDelta::try_seconds(1000).unwrap();

    nm.inner().add_history(
        &id,
        (0..1000).map(|v| DataValue {
            value: Some((v as i32).into()),
            status: Some(StatusCode::Good),
            source_timestamp: Some(start + TimeDelta::try_seconds(v).unwrap()),
            server_timestamp: Some(start + TimeDelta::try_seconds(v).unwrap()),
            ..Default::default()
        }),
    );

    let action = HistoryReadAction::ReadRawModifiedDetails(ReadRawModifiedDetails {
        is_read_modified: false,
        start_time: start,
        end_time: start + TimeDelta::try_seconds(2000).unwrap(),
        num_values_per_node: 100,
        return_bounds: false,
    });

    let r = session
        .history_read(
            action.clone(),
            TimestampsToReturn::Both,
            false,
            &[HistoryReadValueId {
                node_id: id.clone(),
                index_range: Default::default(),
                data_encoding: Default::default(),
                continuation_point: Default::default(),
            }],
        )
        .await
        .unwrap();

    assert_eq!(r.len(), 1);
    let v = &r[0];
    assert!(!v.continuation_point.is_null());
    assert_eq!(v.status_code, StatusCode::Good);
    let data = v
        .history_data
        .inner_as::<HistoryData>()
        .unwrap()
        .data_values
        .as_ref()
        .unwrap();

    assert_eq!(data.len(), 100);

    let cp = v.continuation_point.clone();

    let r = session
        .history_read(
            action,
            TimestampsToReturn::Both,
            true,
            &[HistoryReadValueId {
                node_id: id.clone(),
                index_range: Default::default(),
                data_encoding: Default::default(),
                continuation_point: cp,
            }],
        )
        .await
        .unwrap();

    assert_eq!(r.len(), 1);
    let v = &r[0];
    assert!(v.continuation_point.is_null());
    assert_eq!(v.status_code, StatusCode::Good);
    assert!(v.history_data.is_null());
}

#[tokio::test]
async fn history_read_fail() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .historizing(true)
            .value(0)
            .description("Description")
            .data_type(DataTypeId::Int32)
            .access_level(AccessLevel::CURRENT_READ)
            .user_access_level(AccessLevel::CURRENT_READ)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&VariableTypeId::BaseDataVariableType.into()),
        Vec::new(),
    );

    let start = DateTime::now() - TimeDelta::try_seconds(1000).unwrap();

    let action = HistoryReadAction::ReadRawModifiedDetails(ReadRawModifiedDetails {
        is_read_modified: false,
        start_time: start,
        end_time: start + TimeDelta::try_seconds(2000).unwrap(),
        num_values_per_node: 100,
        return_bounds: false,
    });

    // Read nothing
    let r = session
        .history_read(action.clone(), TimestampsToReturn::Both, false, &[])
        .await
        .unwrap_err();
    assert_eq!(r.status(), StatusCode::BadNothingToDo);

    let history_read_limit = tester
        .handle
        .info()
        .config
        .limits
        .operational
        .max_nodes_per_history_read_data;

    // Read too many
    let r = session
        .history_read(
            action.clone(),
            TimestampsToReturn::Both,
            false,
            &(0..(history_read_limit + 1))
                .map(|i| HistoryReadValueId {
                    node_id: NodeId::new(2, i as u32),
                    index_range: Default::default(),
                    data_encoding: Default::default(),
                    continuation_point: Default::default(),
                })
                .collect::<Vec<_>>(),
        )
        .await
        .unwrap_err();
    assert_eq!(r.status(), StatusCode::BadTooManyOperations);

    // Read without access
    let r = session
        .history_read(
            action.clone(),
            TimestampsToReturn::Both,
            false,
            &[HistoryReadValueId {
                node_id: id.clone(),
                index_range: Default::default(),
                data_encoding: Default::default(),
                continuation_point: Default::default(),
            }],
        )
        .await
        .unwrap();

    assert_eq!(r[0].status_code, StatusCode::BadUserAccessDenied);

    // Read node that doesn't exist
    let r = session
        .history_read(
            action,
            TimestampsToReturn::Both,
            false,
            &[HistoryReadValueId {
                node_id: NodeId::new(2, 100),
                index_range: Default::default(),
                data_encoding: Default::default(),
                continuation_point: Default::default(),
            }],
        )
        .await
        .unwrap();

    assert_eq!(r[0].status_code, StatusCode::BadNodeIdUnknown);
}

#[tokio::test]
async fn read_retry() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .historizing(true)
            .value(1)
            .description("Description")
            .data_type(DataTypeId::Int32)
            .access_level(AccessLevel::CURRENT_READ)
            .user_access_level(AccessLevel::CURRENT_READ)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&VariableTypeId::BaseDataVariableType.into()),
        Vec::new(),
    );
    // Tell the node manager to fail fatally three times.
    nm.inner().issues().fatal_read.store(3, Ordering::Relaxed);

    // Make one request first, it should fail
    let e = session
        .read(
            &[ReadValueId {
                node_id: id.clone(),
                attribute_id: AttributeId::Value as u32,
                ..Default::default()
            }],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status(), StatusCode::BadInternalError);

    // Use the retry method to send the remaining requests, two more will fail, then
    // the request will succeed.
    let r = session
        .send_with_retry(
            Read::new(&session).node(ReadValueId {
                node_id: id,
                attribute_id: AttributeId::Value as u32,
                ..Default::default()
            }),
            DefaultRetryPolicy::new(ExponentialBackoff::new(
                Duration::from_millis(1000),
                Some(3),
                Duration::from_millis(50),
            )),
        )
        .await
        .unwrap();

    assert_eq!(
        r.results.unwrap_or_default().first().unwrap().value,
        Some(Variant::Int32(1))
    );
}

#[tokio::test]
async fn test_diagnostics() {
    let server = default_server().diagnostics_enabled(true);
    let mut tester = Tester::new(server, false).await;
    let (session, lp) = tester
        .connect(
            opcua_crypto::SecurityPolicy::Aes128Sha256RsaOaep,
            opcua_types::MessageSecurityMode::SignAndEncrypt,
            client_user_token(),
        )
        .await
        .unwrap();
    lp.spawn();
    tokio::time::timeout(Duration::from_secs(5), session.wait_for_connection())
        .await
        .unwrap();

    // Make a request that should fail
    session
        .read(
            &[read_value_id(AttributeId::DisplayName, ObjectId::Server)],
            TimestampsToReturn::Both,
            -15.0,
        )
        .await
        .unwrap_err();

    // Fetch a few diagnostics
    let diagnostics = session
        .read(
            &[ReadValueId::new_value(
                VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_CumulatedSessionCount
                    .into(),
            ), ReadValueId::new_value(
                VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_CurrentSessionCount
                    .into(),
            ), ReadValueId::new_value(
                VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_RejectedRequestsCount
                    .into(),
            ), ReadValueId::new_value(
                VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_SecurityRejectedRequestsCount
                    .into(),
            )],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(4, diagnostics.len());
    assert_eq!(diagnostics[0].value, Some(Variant::UInt32(1)));
    assert_eq!(diagnostics[1].value, Some(Variant::UInt32(1)));
    assert_eq!(diagnostics[2].value, Some(Variant::UInt32(1)));
    assert_eq!(diagnostics[3].value, Some(Variant::UInt32(0)));
}

#[tokio::test]
async fn test_read_timeout() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .value(1)
            .description("Description")
            .data_type(DataTypeId::Int32)
            .access_level(AccessLevel::CURRENT_READ)
            .user_access_level(AccessLevel::CURRENT_READ)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&VariableTypeId::BaseDataVariableType.into()),
        Vec::new(),
    );

    // First, read normally.
    let r = session
        .read(
            &read_value_ids(&[AttributeId::Value], &id),
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();
    assert_eq!(r[0].value, Some(Variant::Int32(1)));

    // Next, make read slow, and set a timeout on the client shorter than the time it takes to read, so that the request will timeout.
    nm.inner().issues().slow_read.store(true, Ordering::Relaxed);
    let r = Read::new(&session)
        .node(read_value_id(AttributeId::Value, id.clone()))
        .timeout(Duration::from_millis(100))
        .send(session.channel())
        .await
        .unwrap_err();
    assert!(matches!(r.status(), StatusCode::BadTimeout));

    // Now, wait for a bit, so that the client receives the late response from the server.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Send another request. It shouldn't fail.
    session
        .read(
            &read_value_ids(&[AttributeId::Value], &id),
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();
}

fn is_data_type_nullable(dt: &NodeId, type_tree: &DataTypeTree) -> bool {
    // Should be unreachable. Just assume any we don't hit are structures of some sort.
    let Some(dt) = type_tree.parent_ids().get_builtin_type(dt) else {
        return true;
    };
    dt.is_nullable()
}

#[tokio::test]
async fn check_server_data_types() {
    let (_tester, _, session) = setup().await;

    // List all variables under the server node.
    // The filter needs to contain other node classes as well, as we want to traverse the entire hierarchy.
    let filter = BrowseFilter::new_hierarchical()
        .result_mask(BrowseResultMaskFlags::NodeClass | BrowseResultMaskFlags::DisplayName);
    let initial = vec![filter.new_description_from_node(ObjectId::Server.into())];
    let browser = session.browser().handler(filter).run(initial);
    let results: Vec<_> = browser.try_collect().await.unwrap();

    let type_tree = DataTypeTreeBuilder::new(|f| f.namespace <= 2)
        .build(&session)
        .await
        .unwrap();

    // For each resulting node, get the data type and value, in chunks of 1000 read value IDs at a time.
    let mut variable_requests = Vec::new();
    for n in results.into_iter().flat_map(|r| r.into_results().1) {
        if n.node_class == NodeClass::Variable {
            variable_requests.push(ReadValueId::new(
                n.node_id.node_id.clone(),
                AttributeId::DataType,
            ));
            variable_requests.push(ReadValueId::new_value(n.node_id.node_id));
        }
    }
    let mut var_info = HashMap::new();

    for chunk in variable_requests.chunks(1000) {
        let values = session
            .read(chunk, TimestampsToReturn::Neither, 0.0)
            .await
            .unwrap();
        for (req, res) in chunk.chunks(2).zip(values.chunks(2)) {
            var_info.insert(
                req[0].node_id.clone(),
                (
                    NodeId::try_from_variant(res[0].value.clone().unwrap()).unwrap(),
                    res[1].clone(),
                ),
            );
        }
    }

    // Check that each variable has the correct results.
    let mut errors = Vec::new();
    for (id, (dt, dv)) in var_info {
        let nullable = is_data_type_nullable(&dt, &type_tree);
        let status = dv.status.unwrap_or_default();
        let Some(val) = &dv.value else {
            if !nullable && status.is_good() {
                errors.push(format!(
                    "{id} is null, but has a non-nullable data type {dt}"
                ));
            }
            continue;
        };
        if val.is_empty() {
            if !nullable && status.is_good() {
                errors.push(format!(
                    "{id} is null, but has a non-nullable data type {dt}"
                ));
            }
            continue;
        }

        // If it's an empty array then technically anything is valid.
        if let Variant::Array(a) = val {
            if a.values.is_empty() {
                continue;
            }
        }

        if val
            .data_type()
            .is_none_or(|v| !type_tree.parent_ids().is_descendant_of(&dt, &v.node_id)
                // Special case enumerations, they are returned as integers, but types descend from Enumeration
                && (v.node_id != DataTypeId::Int32 || !type_tree.parent_ids().is_descendant_of(&dt, &DataTypeId::Enumeration.into()))
            )
        {
            errors.push(format!(
                "{id} does not have the expected data type {dt}, but is instead {} ({})",
                val.data_type()
                    .map_or_else(|| "None".to_owned(), |n| n.node_id.to_string()),
                val
            ));
        }
    }
    if !errors.is_empty() {
        panic!("One or more errors: {}", errors.join("\n"));
    }
}

#[tokio::test]
async fn read_server_status_has_a_current_time() {
    let (_tester, _nm, session) = setup().await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let r = session
        .read(
            &[read_value_id(
                AttributeId::Value,
                VariableId::Server_ServerStatus,
            )],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();
    let status = r[0]
        .value
        .clone()
        .unwrap()
        .try_cast_to::<opcua::types::ServerStatusDataType>()
        .unwrap();

    assert!(status.start_time <= status.current_time);
    let age = DateTime::now().as_chrono() - status.current_time.as_chrono();
    assert!(age < TimeDelta::seconds(1), "current time is {age} old");
}

#[tokio::test]
async fn read_variable_without_read_access() {
    let (tester, nm, session) = setup().await;

    let add_variable = |access_level, user_access_level| {
        let id = nm.inner().next_node_id();
        nm.inner().add_node(
            nm.address_space(),
            tester.handle.type_tree(),
            VariableBuilder::new(&id, "TestVar", "TestVar")
                .data_type(DataTypeId::Int32)
                .value(1)
                .access_level(access_level)
                .user_access_level(user_access_level)
                .build()
                .into(),
            &ObjectId::ObjectsFolder.into(),
            &ReferenceTypeId::Organizes.into(),
            Some(&VariableTypeId::BaseDataVariableType.into()),
            Vec::new(),
        );
        id
    };
    let read_write = AccessLevel::CURRENT_READ | AccessLevel::CURRENT_WRITE;
    let write_only = add_variable(AccessLevel::CURRENT_WRITE, AccessLevel::CURRENT_WRITE);
    let denied_to_user = add_variable(read_write, AccessLevel::CURRENT_WRITE);

    let r = session
        .read(
            &[
                read_value_id(AttributeId::Value, &write_only),
                read_value_id(AttributeId::Value, &denied_to_user),
                read_value_id(AttributeId::AccessLevel, &write_only),
                read_value_id(AttributeId::UserAccessLevel, &denied_to_user),
            ],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(r[0].status, Some(StatusCode::BadNotReadable));
    assert_eq!(r[1].status, Some(StatusCode::BadUserAccessDenied));
    assert_eq!(
        r[2].value,
        Some(Variant::Byte(AccessLevel::CURRENT_WRITE.bits()))
    );
    assert_eq!(
        r[3].value,
        Some(Variant::Byte(AccessLevel::CURRENT_WRITE.bits()))
    );
}
