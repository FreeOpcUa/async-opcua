use std::{collections::HashMap, time::Duration};

use crate::utils::{
    default_client, default_server, test_server, ChannelNotifications, TestNodeManager, Tester,
};

use super::utils::setup;
use chrono::DateTime;
use futures::StreamExt;
use opcua::{
    server::{
        address_space::{AccessLevel, VariableBuilder},
        diagnostics::NamespaceMetadata,
        node_manager::memory::simple_node_manager,
        ServerHandle,
    },
    types::{
        AttributeId, DataTypeId, DataValue, MonitoredItemCreateRequest, MonitoredItemModifyRequest,
        MonitoringMode, MonitoringParameters, NodeId, ObjectId, ReadValueId, ReferenceTypeId,
        StatusCode, TimestampsToReturn, VariableTypeId, Variant,
    },
};
use opcua_client::{
    services::{
        CreateMonitoredItems, CreateSubscription, DeleteSubscriptions, Publish, Republish,
        TransferSubscriptions,
    },
    IdentityToken, Session, SessionConnectMode, SessionPollResult, Subscription, UARequest,
};
use opcua_core_namespace::events::{
    AuditHistoryBulkInsertEventType, AuditSecurityEventType, ProgressEventType,
};
use opcua_crypto::{random, SecurityPolicy};
use opcua_nodes::Event;
use opcua_types::{
    ContentFilterBuilder, DataChangeFilter, DataChangeTrigger, DeadbandType, EventFilter,
    ExtensionObject, LiteralOperand, MessageSecurityMode, ObjectTypeId, Operand, Range,
    SimpleAttributeOperand,
};
use tokio::{sync::mpsc::UnboundedReceiver, time::timeout};

#[tokio::test]
async fn simple_subscriptions() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .value(-1)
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

    let (notifs, mut data, _) = ChannelNotifications::new();

    // Create a subscription
    let sub_id = session
        .create_subscription(Duration::from_millis(100), 100, 20, 1000, 0, true, notifs)
        .await
        .unwrap();

    // Create a monitored item on that subscription
    let res = session
        .create_monitored_items(
            sub_id,
            TimestampsToReturn::Both,
            vec![MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId {
                    node_id: id.clone(),
                    attribute_id: AttributeId::Value as u32,
                    ..Default::default()
                },
                monitoring_mode: opcua::types::MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters {
                    sampling_interval: 0.0,
                    queue_size: 10,
                    discard_oldest: true,
                    ..Default::default()
                },
            }],
        )
        .await
        .unwrap();
    assert_eq!(res.len(), 1);
    let it = &res[0];
    assert_eq!(it.result.status_code, StatusCode::Good);

    // We should quickly get a data value, this is due to the initial queued publish request.
    let (r, v) = timeout(Duration::from_millis(500), data.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.node_id, id);
    let val = match v.value {
        Some(Variant::Int32(v)) => v,
        _ => panic!("Expected integer value"),
    };
    assert_eq!(-1, val);

    // Update the value
    nm.set_value(
        tester.handle.subscriptions(),
        &id,
        None,
        DataValue::new_now(1),
    )
    .unwrap();
    // Now we should get a value once we've sent another publish.
    let (r, v) = timeout(Duration::from_millis(500), data.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.node_id, id);
    let val = match v.value {
        Some(Variant::Int32(v)) => v,
        _ => panic!("Expected integer value"),
    };
    assert_eq!(1, val);

    // Finally, delete the subscription
    session.delete_subscription(sub_id).await.unwrap();
}

async fn recv_n<T>(recv: &mut UnboundedReceiver<T>, n: usize) -> Vec<T> {
    let mut res = Vec::with_capacity(n);
    for _ in 0..n {
        res.push(recv.recv().await.unwrap());
    }
    res
}

#[tokio::test]
async fn many_subscriptions() {
    let (tester, nm, session) = setup().await;

    let mut ids = Vec::new();
    for i in 0..1000 {
        let id = nm.inner().next_node_id();
        nm.inner().add_node(
            nm.address_space(),
            tester.handle.type_tree(),
            VariableBuilder::new(&id, format!("Var{i}"), format!("Var{i}"))
                .data_type(DataTypeId::Int32)
                .value(-1)
                .access_level(AccessLevel::CURRENT_READ)
                .user_access_level(AccessLevel::CURRENT_READ)
                .build()
                .into(),
            &ObjectId::ObjectsFolder.into(),
            &ReferenceTypeId::HasComponent.into(),
            Some(&VariableTypeId::BaseDataVariableType.into()),
            Vec::new(),
        );
        ids.push(id);
    }

    let (notifs, mut data, _) = ChannelNotifications::new();

    // Create a subscription
    let sub_id = session
        .create_subscription(Duration::from_millis(100), 100, 20, 100, 0, true, notifs)
        .await
        .unwrap();

    let res = session
        .create_monitored_items(
            sub_id,
            TimestampsToReturn::Both,
            ids.into_iter()
                .map(|id| MonitoredItemCreateRequest {
                    item_to_monitor: ReadValueId {
                        node_id: id,
                        attribute_id: AttributeId::Value as u32,
                        ..Default::default()
                    },
                    monitoring_mode: opcua::types::MonitoringMode::Reporting,
                    requested_parameters: MonitoringParameters {
                        sampling_interval: 0.0,
                        queue_size: 10,
                        discard_oldest: true,
                        ..Default::default()
                    },
                })
                .collect(),
        )
        .await
        .unwrap();

    for r in res {
        assert_eq!(r.result.status_code, StatusCode::Good);
    }

    // Should get 1000 notifications, note that since the max notifications per publish is 100,
    // this should require 10 publish requests. No current way to measure that, unfortunately.
    // TODO: Once we have proper server metrics, check those here.
    let its = tokio::time::timeout(Duration::from_millis(800), recv_n(&mut data, 1000))
        .await
        .unwrap();
    assert_eq!(1000, its.len());
    for (_id, v) in its {
        let val = match v.value {
            Some(Variant::Int32(v)) => v,
            _ => panic!("Expected integer value"),
        };
        assert_eq!(-1, val);
    }
}

#[tokio::test]
async fn modify_subscription() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .value(-1)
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

    let (notifs, _data, _) = ChannelNotifications::new();

    // Create a subscription
    let sub_id = session
        .create_subscription(Duration::from_millis(100), 100, 20, 1000, 0, true, notifs)
        .await
        .unwrap();

    // Create a monitored item on that subscription
    let res = session
        .create_monitored_items(
            sub_id,
            TimestampsToReturn::Both,
            vec![MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId {
                    node_id: id.clone(),
                    attribute_id: AttributeId::Value as u32,
                    ..Default::default()
                },
                monitoring_mode: opcua::types::MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters {
                    sampling_interval: 0.0,
                    queue_size: 10,
                    discard_oldest: true,
                    ..Default::default()
                },
            }],
        )
        .await
        .unwrap();
    assert_eq!(res.len(), 1);
    let it = &res[0];
    assert_eq!(it.result.status_code, StatusCode::Good);
    let monitored_item_id = it.result.monitored_item_id;

    let session_id = session.server_session_id();
    println!("{session_id:?}");
    let opcua::types::Identifier::Numeric(session_id_num) = &session_id.identifier else {
        panic!("Expected numeric session ID");
    };
    let sess_subs = tester
        .handle
        .subscriptions()
        .get_session_subscriptions(*session_id_num)
        .unwrap();
    {
        let lck = sess_subs.lock();
        let sub = lck.get(sub_id).unwrap();

        assert_eq!(sub.len(), 1);
        assert_eq!(sub.publishing_interval(), Duration::from_millis(100));
        assert_eq!(sub.priority(), 0);
        assert!(sub.publishing_enabled());
        assert_eq!(sub.max_notifications_per_publish(), 1000);

        let item = sub.get(&monitored_item_id).unwrap();
        assert_eq!(id, item.item_to_monitor().node_id);
        assert_eq!(MonitoringMode::Reporting, item.monitoring_mode());
        assert_eq!(100.0, item.sampling_interval());
        assert_eq!(10, item.queue_size());
        assert!(item.discard_oldest());
    }

    // Modify the subscription, we're mostly just checking that nothing blows up here.
    session
        .modify_subscription(sub_id, Duration::from_millis(200), 100, 20, 500, 1)
        .await
        .unwrap();

    // Modify the monitored item
    session
        .modify_monitored_items(
            sub_id,
            TimestampsToReturn::Both,
            &[MonitoredItemModifyRequest {
                monitored_item_id,
                requested_parameters: MonitoringParameters {
                    sampling_interval: 200.0,
                    queue_size: 5,
                    discard_oldest: false,
                    ..Default::default()
                },
            }],
        )
        .await
        .unwrap();

    {
        let lck = sess_subs.lock();
        let sub = lck.get(sub_id).unwrap();

        assert_eq!(sub.len(), 1);
        assert_eq!(sub.publishing_interval(), Duration::from_millis(200));
        assert_eq!(sub.priority(), 1);
        assert!(sub.publishing_enabled());
        assert_eq!(sub.max_notifications_per_publish(), 500);

        let item = sub.get(&monitored_item_id).unwrap();
        assert_eq!(id, item.item_to_monitor().node_id);
        assert_eq!(MonitoringMode::Reporting, item.monitoring_mode());
        assert_eq!(200.0, item.sampling_interval());
        assert_eq!(5, item.queue_size());
        assert!(!item.discard_oldest());
    }

    // Disable publishing
    session.set_publishing_mode(&[sub_id], false).await.unwrap();

    // Set monitoring mode to sampling
    session
        .set_monitoring_mode(sub_id, MonitoringMode::Sampling, &[monitored_item_id])
        .await
        .unwrap();

    {
        let lck = sess_subs.lock();
        let sub = lck.get(sub_id).unwrap();

        assert_eq!(sub.len(), 1);
        assert_eq!(sub.publishing_interval(), Duration::from_millis(200));
        assert_eq!(sub.priority(), 1);
        assert!(!sub.publishing_enabled());
        assert_eq!(sub.max_notifications_per_publish(), 500);

        let item = sub.get(&monitored_item_id).unwrap();
        assert_eq!(id, item.item_to_monitor().node_id);
        assert_eq!(MonitoringMode::Sampling, item.monitoring_mode());
        assert_eq!(200.0, item.sampling_interval());
        assert_eq!(5, item.queue_size());
        assert!(!item.discard_oldest());
    }

    // Delete monitored item
    session
        .delete_monitored_items(sub_id, &[monitored_item_id])
        .await
        .unwrap();

    // Delete subscription
    session.delete_subscription(sub_id).await.unwrap();
}

#[tokio::test]
async fn subscription_limits() {
    let (tester, _nm, session) = setup().await;

    let limit = tester
        .handle
        .info()
        .config
        .limits
        .subscriptions
        .max_subscriptions_per_session;
    let (notifs, _data, _) = ChannelNotifications::new();
    let mut subs = Vec::new();
    // Create too many subscriptions
    for _ in 0..limit {
        subs.push(
            session
                .create_subscription(
                    Duration::from_secs(1),
                    100,
                    20,
                    1000,
                    0,
                    true,
                    notifs.clone(),
                )
                .await
                .unwrap(),
        )
    }
    let e = session
        .create_subscription(Duration::from_secs(1), 100, 20, 1000, 0, true, notifs)
        .await
        .unwrap_err();
    assert_eq!(StatusCode::BadTooManySubscriptions, e.status());
    for sub in subs.iter().skip(1) {
        session.delete_subscription(*sub).await.unwrap();
    }

    let sub = subs[0];

    // Monitored items.
    let limits = tester
        .handle
        .info()
        .config
        .limits
        .operational
        .max_monitored_items_per_call;

    // Create zero
    let e = session
        .create_monitored_items(sub, TimestampsToReturn::Both, vec![])
        .await
        .unwrap_err();
    assert_eq!(StatusCode::BadNothingToDo, e.status());

    // Create too many
    let e = session
        .create_monitored_items(
            sub,
            TimestampsToReturn::Both,
            (0..(limits + 1))
                .map(|i| MonitoredItemCreateRequest {
                    item_to_monitor: ReadValueId {
                        node_id: NodeId::new(2, i as u32),
                        attribute_id: AttributeId::Value as u32,
                        ..Default::default()
                    },
                    monitoring_mode: MonitoringMode::Reporting,
                    requested_parameters: MonitoringParameters {
                        client_handle: i as u32,
                        sampling_interval: 100.0,
                        ..Default::default()
                    },
                })
                .collect(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.status(), StatusCode::BadTooManyOperations);
}

#[tokio::test]
async fn transfer_subscriptions() {
    let server = test_server();
    let mut tester = Tester::new(server, false).await;
    let nm = tester
        .handle
        .node_managers()
        .get_of_type::<TestNodeManager>()
        .unwrap();
    // Need to use an encrypted connection, or transfer won't work.
    let (session, lp) = tester
        .connect(
            SecurityPolicy::Aes256Sha256RsaPss,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    lp.spawn();
    tokio::time::timeout(Duration::from_secs(2), session.wait_for_connection())
        .await
        .unwrap();

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .value(-1)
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

    let (notifs, mut data, _) = ChannelNotifications::new();

    // Create a subscription
    let sub_id = session
        .create_subscription(Duration::from_millis(100), 100, 20, 1000, 0, true, notifs)
        .await
        .unwrap();

    // Create a monitored item on that subscription
    let res = session
        .create_monitored_items(
            sub_id,
            TimestampsToReturn::Both,
            vec![MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId {
                    node_id: id.clone(),
                    attribute_id: AttributeId::Value as u32,
                    ..Default::default()
                },
                monitoring_mode: opcua::types::MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters {
                    sampling_interval: 0.0,
                    queue_size: 10,
                    discard_oldest: true,
                    ..Default::default()
                },
            }],
        )
        .await
        .unwrap();
    assert_eq!(res.len(), 1);
    let it = &res[0];
    assert_eq!(it.result.status_code, StatusCode::Good);

    // We should quickly get a data value, this is due to the initial queued publish request.
    let (r, v) = timeout(Duration::from_millis(500), data.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.node_id, id);
    let val = match v.value {
        Some(Variant::Int32(v)) => v,
        _ => panic!("Expected integer value"),
    };
    assert_eq!(-1, val);

    // Fetch the existing monitored item from the subscription.
    let old_item = {
        let state = session.subscription_state().lock();
        let sub = state.get(sub_id).unwrap();
        let mut items = sub.monitored_items();
        items.next().unwrap().clone()
    };

    // Now, close the session without clearing subscriptions.
    session
        .disconnect_without_delete_subscriptions()
        .await
        .unwrap();

    // Create a new session
    let (session, lp) = tester
        .connect(
            SecurityPolicy::Aes256Sha256RsaPss,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    lp.spawn();
    tokio::time::timeout(Duration::from_secs(2), session.wait_for_connection())
        .await
        .unwrap();

    // Manually add the subscription with a monitored item.
    let (notifs, mut data, _) = ChannelNotifications::new();
    let mut sub = Subscription::new(
        sub_id,
        Duration::from_millis(100),
        100,
        20,
        1000,
        0,
        true,
        Box::new(notifs),
    );
    sub.insert_existing_monitored_item(old_item);
    {
        let mut state = session.subscription_state().lock();
        state.add_subscription(sub);
    }

    // Call transfer subscriptions.
    let r = TransferSubscriptions::new(&session)
        .subscription(sub_id)
        .send_initial_values(true)
        .send(session.channel())
        .await
        .unwrap();
    assert_eq!(r.results.unwrap()[0].status_code, StatusCode::Good);
    session.trigger_publish_now();

    // Expect a value
    let (r, v) = timeout(Duration::from_millis(500), data.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.node_id, id);
    let val = match v.value {
        Some(Variant::Int32(v)) => v,
        _ => panic!("Expected integer value"),
    };
    assert_eq!(-1, val);
}

#[tokio::test]
async fn test_data_change_filters() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    // Add a pair of nodes
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .value(0.0f64)
            .data_type(DataTypeId::Double)
            .access_level(AccessLevel::CURRENT_READ)
            .user_access_level(AccessLevel::CURRENT_READ)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&VariableTypeId::BaseDataVariableType.into()),
        Vec::new(),
    );
    let id2 = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id2, "TestVar2", "TestVar2")
            .value(6.0f64)
            .data_type(DataTypeId::Double)
            .access_level(AccessLevel::CURRENT_READ)
            .user_access_level(AccessLevel::CURRENT_READ)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&VariableTypeId::BaseDataVariableType.into()),
        Vec::new(),
    );
    let prop_id = nm.inner().next_node_id();
    // And an EURange property
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&prop_id, "EURange", "EURange")
            .value(Range {
                low: 5.0,
                high: 15.0,
            })
            .data_type(DataTypeId::Range)
            .access_level(AccessLevel::CURRENT_READ)
            .user_access_level(AccessLevel::CURRENT_READ)
            .build()
            .into(),
        &id2,
        &ReferenceTypeId::HasProperty.into(),
        Some(&VariableTypeId::PropertyType.into()),
        Vec::new(),
    );

    let (notifs, mut data, _) = ChannelNotifications::new();

    // Create a subscription
    let sub_id = session
        .create_subscription(Duration::from_millis(100), 100, 20, 1000, 0, true, notifs)
        .await
        .unwrap();

    let res = session
        .create_monitored_items(
            sub_id,
            TimestampsToReturn::Both,
            vec![
                MonitoredItemCreateRequest {
                    item_to_monitor: ReadValueId {
                        node_id: id.clone(),
                        attribute_id: AttributeId::Value as u32,
                        ..Default::default()
                    },
                    monitoring_mode: opcua::types::MonitoringMode::Reporting,
                    requested_parameters: MonitoringParameters {
                        sampling_interval: 0.0,
                        queue_size: 10,
                        discard_oldest: true,
                        filter: ExtensionObject::from_message(DataChangeFilter {
                            trigger: DataChangeTrigger::StatusValue,
                            deadband_type: DeadbandType::Absolute as u32,
                            deadband_value: 2.0,
                        }),
                        ..Default::default()
                    },
                },
                MonitoredItemCreateRequest {
                    item_to_monitor: ReadValueId {
                        node_id: id2.clone(),
                        attribute_id: AttributeId::Value as u32,
                        ..Default::default()
                    },
                    monitoring_mode: opcua::types::MonitoringMode::Reporting,
                    requested_parameters: MonitoringParameters {
                        sampling_interval: 0.0,
                        queue_size: 10,
                        discard_oldest: true,
                        filter: ExtensionObject::from_message(DataChangeFilter {
                            trigger: DataChangeTrigger::StatusValue,
                            deadband_type: DeadbandType::Percent as u32,
                            // 20% change is equal to a change of 2, since the range is from 5 to 15
                            deadband_value: 20.0,
                        }),
                        ..Default::default()
                    },
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(res.len(), 2);
    let it = &res[0];
    assert_eq!(it.result.status_code, StatusCode::Good);
    let it = &res[1];
    assert_eq!(it.result.status_code, StatusCode::Good);

    // We should quickly get two data values, this is due to the initial queued publish request.
    let (r1, v1) = timeout(Duration::from_millis(500), data.recv())
        .await
        .unwrap()
        .unwrap();
    let (r2, v2) = timeout(Duration::from_millis(500), data.recv())
        .await
        .unwrap()
        .unwrap();
    let mut by_id = HashMap::new();
    by_id.insert(r1.node_id, v1);
    by_id.insert(r2.node_id, v2);

    assert_eq!(
        &Variant::Double(0.0),
        by_id.get(&id).as_ref().unwrap().value.as_ref().unwrap()
    );
    assert_eq!(
        &Variant::Double(6.0),
        by_id.get(&id2).as_ref().unwrap().value.as_ref().unwrap()
    );

    // Update the first node with a change that won't trigger the filter.
    nm.set_value(
        tester.handle.subscriptions(),
        &id,
        None,
        DataValue::new_now(1.0),
    )
    .unwrap();

    // Update it again, this time with something that would trigger a notification.
    nm.set_value(
        tester.handle.subscriptions(),
        &id,
        None,
        DataValue::new_now(3.0),
    )
    .unwrap();

    let (r, v) = timeout(Duration::from_millis(500), data.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.node_id, id);
    assert_eq!(v.value.unwrap(), Variant::Double(3.0));

    // Do the same with the second node.
    nm.set_value(
        tester.handle.subscriptions(),
        &id2,
        None,
        DataValue::new_now(7.0),
    )
    .unwrap();

    nm.set_value(
        tester.handle.subscriptions(),
        &id2,
        None,
        DataValue::new_now(9.0),
    )
    .unwrap();
    let (r, v) = timeout(Duration::from_millis(500), data.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.node_id, id2);
    assert_eq!(v.value.unwrap(), Variant::Double(9.0));
}

#[tokio::test]
async fn test_manual_republish() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .value(-1)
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

    // Create a subscription
    let res = CreateSubscription::new(&session)
        .publishing_interval(Duration::from_millis(100))
        .max_lifetime_count(100)
        .max_keep_alive_count(20)
        .max_notifications_per_publish(1000)
        .priority(0)
        .publishing_enabled(true)
        .send(session.channel())
        .await
        .unwrap();
    let sub_id = res.subscription_id;

    let res = CreateMonitoredItems::new(sub_id, &session)
        .item(MonitoredItemCreateRequest {
            item_to_monitor: ReadValueId {
                node_id: id.clone(),
                attribute_id: AttributeId::Value as u32,
                ..Default::default()
            },
            monitoring_mode: opcua::types::MonitoringMode::Reporting,
            requested_parameters: MonitoringParameters {
                sampling_interval: 0.0,
                queue_size: 10,
                discard_oldest: true,
                ..Default::default()
            },
        })
        .timestamps_to_return(TimestampsToReturn::Both)
        .send(session.channel())
        .await
        .unwrap();

    assert_eq!(res.results.len(), 1);
    let it = &res.results[0];
    assert_eq!(it.result.status_code, StatusCode::Good);

    // Send a publish request, this should return a notification.
    let pubres = Publish::new(&session)
        .timeout(Duration::from_millis(500))
        .send(session.channel())
        .await
        .unwrap();

    assert_eq!(pubres.subscription_id, sub_id);
    let sequence_number = pubres.notification_message.sequence_number;
    let notifs = pubres.notification_message.into_notifications().unwrap().0;
    assert_eq!(notifs.len(), 1);
    let notif = &notifs[0];
    let items = notif.monitored_items.as_ref().unwrap();
    assert_eq!(items.len(), 1);
    let value = items[0].value.value.as_ref().unwrap();
    assert_eq!(value, &Variant::Int32(-1));

    // Then, request a re-publish of the same notification.
    let res = Republish::new(sub_id, sequence_number, &session)
        .timeout(Duration::from_millis(500))
        .send(session.channel())
        .await
        .unwrap();
    let notifs = res.notification_message.into_notifications().unwrap().0;
    assert_eq!(notifs.len(), 1);
    let notif = &notifs[0];
    let items = notif.monitored_items.as_ref().unwrap();
    assert_eq!(items.len(), 1);
    let value = items[0].value.value.as_ref().unwrap();
    assert_eq!(value, &Variant::Int32(-1));
}

#[tokio::test]
async fn test_keep_alive_sequence_not_retransmitted() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "TestVar1", "TestVar1")
            .value(-1)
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

    let res = CreateSubscription::new(&session)
        .publishing_interval(Duration::from_millis(100))
        .max_lifetime_count(100)
        .max_keep_alive_count(1)
        .max_notifications_per_publish(1000)
        .priority(0)
        .publishing_enabled(true)
        .send(session.channel())
        .await
        .unwrap();
    let sub_id = res.subscription_id;

    let res = CreateMonitoredItems::new(sub_id, &session)
        .item(MonitoredItemCreateRequest {
            item_to_monitor: ReadValueId {
                node_id: id.clone(),
                attribute_id: AttributeId::Value as u32,
                ..Default::default()
            },
            monitoring_mode: opcua::types::MonitoringMode::Reporting,
            requested_parameters: MonitoringParameters {
                sampling_interval: 0.0,
                queue_size: 10,
                discard_oldest: true,
                ..Default::default()
            },
        })
        .timestamps_to_return(TimestampsToReturn::Both)
        .send(session.channel())
        .await
        .unwrap();

    assert_eq!(res.results.len(), 1);
    assert_eq!(res.results[0].result.status_code, StatusCode::Good);

    let data_publish = Publish::new(&session)
        .timeout(Duration::from_millis(500))
        .send(session.channel())
        .await
        .unwrap();

    assert_eq!(data_publish.subscription_id, sub_id);
    let data_sequence_number = data_publish.notification_message.sequence_number;
    assert!(data_publish
        .notification_message
        .notification_data
        .is_some());
    assert_eq!(
        data_publish.available_sequence_numbers,
        Some(vec![data_sequence_number])
    );

    let keep_alive_publish = Publish::new(&session)
        .timeout(Duration::from_millis(1500))
        .send(session.channel())
        .await
        .unwrap();

    assert_eq!(keep_alive_publish.subscription_id, sub_id);
    assert!(keep_alive_publish
        .notification_message
        .notification_data
        .is_none());

    let keep_alive_sequence_number = keep_alive_publish.notification_message.sequence_number;
    assert_eq!(keep_alive_sequence_number, data_sequence_number + 1);
    assert_eq!(
        keep_alive_publish.available_sequence_numbers,
        Some(vec![data_sequence_number])
    );
    assert!(!keep_alive_publish
        .available_sequence_numbers
        .as_ref()
        .unwrap()
        .contains(&keep_alive_sequence_number));

    let republish_keep_alive = Republish::new(sub_id, keep_alive_sequence_number, &session)
        .timeout(Duration::from_millis(500))
        .send(session.channel())
        .await;
    assert_eq!(
        republish_keep_alive.unwrap_err().status(),
        StatusCode::BadMessageNotAvailable
    );
}

#[tokio::test]
async fn test_event_subscriptions() {
    let (tester, _nm, session) = setup().await;

    // Create a subscription
    let (notifs, _, mut events) = ChannelNotifications::new();
    let sub_id = session
        .create_subscription(Duration::from_millis(100), 100, 20, 1000, 0, true, notifs)
        .await
        .unwrap();

    // Create a monitored item for audit events with OfType filter and a simple equality filter on Status.
    session
        .create_monitored_items(
            sub_id,
            TimestampsToReturn::Both,
            vec![MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId {
                    node_id: ObjectId::Server.into(),
                    attribute_id: AttributeId::EventNotifier as u32,
                    ..Default::default()
                },
                monitoring_mode: opcua::types::MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters {
                    sampling_interval: 0.0,
                    queue_size: 10,
                    discard_oldest: true,
                    filter: ExtensionObject::new(EventFilter {
                        select_clauses: Some(vec![
                            SimpleAttributeOperand::new_value(
                                ObjectTypeId::BaseEventType,
                                "EventId",
                            ),
                            SimpleAttributeOperand::new_value(
                                ObjectTypeId::BaseEventType,
                                "Message",
                            ),
                            SimpleAttributeOperand::new_value(
                                ObjectTypeId::AuditEventType,
                                "Status",
                            ),
                            SimpleAttributeOperand::new_value(
                                ObjectTypeId::AuditHistoryBulkInsertEventType,
                                "StartTime",
                            ),
                        ]),
                        where_clause: ContentFilterBuilder::new()
                            .and(Operand::element(1), Operand::element(2))
                            .of_type(LiteralOperand::from(ObjectTypeId::AuditEventType))
                            .eq(
                                LiteralOperand::from(true),
                                SimpleAttributeOperand::new_value(
                                    ObjectTypeId::AuditEventType,
                                    "Status",
                                ),
                            )
                            .build(),
                    }),
                    ..Default::default()
                },
            }],
        )
        .await
        .unwrap();

    // Publish a few events.
    let miss_evt_1 = ProgressEventType::new_event_now(
        ProgressEventType::event_type_id(),
        random::byte_string(6),
        "Hello",
        tester.handle.type_tree().read().namespaces(),
    );
    let miss_evt_2 = AuditSecurityEventType::new_event_now(
        AuditSecurityEventType::event_type_id(),
        random::byte_string(6),
        "Hello 2",
        tester.handle.type_tree().read().namespaces(),
    );
    let mut hit_evt = AuditHistoryBulkInsertEventType::new_event_now(
        AuditHistoryBulkInsertEventType::event_type_id(),
        random::byte_string(6),
        "Hello 3",
        tester.handle.type_tree().read().namespaces(),
    );
    hit_evt.base.status = true;
    hit_evt.start_time = DateTime::from_timestamp(10_000, 0).unwrap().into();
    hit_evt.base.base.severity = 50;

    let server_id = ObjectId::Server.into();
    tester.handle.subscriptions().notify_events(
        [
            (&miss_evt_1 as &dyn Event, &server_id),
            (&miss_evt_2, &server_id),
            (&hit_evt, &server_id),
        ]
        .into_iter(),
    );

    // Only the last event should be received, due to the filter.
    let (r1, v1) = timeout(Duration::from_millis(500), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r1.node_id, server_id);
    let evt = v1.unwrap();
    assert_eq!(4, evt.len());
    assert_eq!(Variant::from(hit_evt.base.base.event_id.clone()), evt[0]);
    assert_eq!(Variant::from(hit_evt.base.base.message.clone()), evt[1]);
    assert_eq!(Variant::from(hit_evt.base.status), evt[2]);
    assert_eq!(
        Variant::from(DateTime::from_timestamp(10_000, 0).unwrap()),
        evt[3]
    );
}

/// Number of monitored items the server still notifies when the value of `id` changes.
fn notified_items(handle: &ServerHandle, id: &NodeId) -> usize {
    let mut notifier = handle.subscriptions().data_notifier();
    let batch = notifier.notify_for(id, AttributeId::Value);
    batch.map_or(0, |batch| batch.entries().count())
}

async fn wait_for_no_notified_items(handle: &ServerHandle, id: &NodeId) {
    timeout(Duration::from_secs(10), async {
        while notified_items(handle, id) > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("monitored items were left in the subscription cache");
}

/// Creates a variable, and a short lived subscription with one data change item on it.
async fn monitor_new_variable(
    tester: &Tester,
    nm: &TestNodeManager,
    session: &Session,
) -> (u32, NodeId) {
    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "LeakVar", "LeakVar")
            .value(0)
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

    let (notifs, _data, _) = ChannelNotifications::new();
    // The subscription expires after 3 * 2 publishing intervals with no Publish request.
    let sub_id = session
        .create_subscription(Duration::from_millis(100), 6, 2, 1000, 0, true, notifs)
        .await
        .unwrap();
    let res = session
        .create_monitored_items(sub_id, TimestampsToReturn::Both, vec![id.clone().into()])
        .await
        .unwrap();
    assert_eq!(res[0].result.status_code, StatusCode::Good);
    assert_eq!(notified_items(&tester.handle, &id), 1);

    (sub_id, id)
}

#[tokio::test]
async fn deleted_subscription_leaves_no_monitored_item() {
    let (tester, nm, session) = setup().await;
    let (sub_id, id) = monitor_new_variable(&tester, &nm, &session).await;

    session.delete_subscription(sub_id).await.unwrap();

    wait_for_no_notified_items(&tester.handle, &id).await;
}

#[tokio::test]
async fn expired_subscription_leaves_no_monitored_item() {
    let mut tester = Tester::new_custom_client(test_server(), default_client(0, false)).await;
    let nm = tester
        .handle
        .node_managers()
        .get_of_type::<TestNodeManager>()
        .unwrap();
    let (session, event_loop) = tester.connect_default().await.unwrap();
    let task = event_loop.spawn();
    timeout(Duration::from_secs(2), session.wait_for_connection())
        .await
        .unwrap();
    let (_, id) = monitor_new_variable(&tester, &nm, &session).await;

    // Drop the connection without CloseSession: no Publish request comes anymore.
    task.abort();
    let _ = task.await;

    wait_for_no_notified_items(&tester.handle, &id).await;
}

/// A client that goes away without CloseSession leaves its session to expire. No Publish request
/// then comes for its subscriptions, and the server must still remove them when they expire.
#[tokio::test]
async fn subscriptions_of_an_expired_session_are_removed() {
    let mut tester = Tester::new_custom_client(
        test_server(),
        default_client(0, false).session_timeout(1_000),
    )
    .await;
    let (session, event_loop) = tester.connect_default().await.unwrap();
    let task = event_loop.spawn();
    timeout(Duration::from_secs(2), session.wait_for_connection())
        .await
        .unwrap();

    let (notifs, _data, _) = ChannelNotifications::new();
    // The subscription expires after 3 * 2 publishing intervals with no Publish request.
    session
        .create_subscription(Duration::from_millis(100), 6, 2, 1000, 0, true, notifs)
        .await
        .unwrap();

    let opcua::types::Identifier::Numeric(session_id) = session.server_session_id().identifier
    else {
        panic!("Expected numeric session ID");
    };
    let subscriptions = tester.handle.subscriptions().clone();
    assert!(subscriptions
        .get_session_subscriptions(session_id)
        .is_some());

    // Drop the connection without CloseSession.
    task.abort();
    let _ = task.await;

    timeout(Duration::from_secs(10), async {
        while subscriptions
            .get_session_subscriptions(session_id)
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the subscriptions of the expired session were not removed");
}

/// After the client replaced a session the server no longer accepts, a request pinned to the old
/// session is refused before it is sent, even when the subscription ID it names is live on the new
/// session, and the old session's subscriptions can be dropped from client state without a
/// `DeleteSubscriptions` being sent.
#[tokio::test]
async fn pinned_requests_are_refused_after_a_new_session_replaced_the_old_one() {
    let mut tester = Tester::new_custom_client(
        test_server(),
        default_client(0, false).recreate_subscriptions(false),
    )
    .await;
    // Transferring a subscription between anonymous sessions needs a signed channel.
    let (session, event_loop) = tester
        .connect(
            SecurityPolicy::Aes256Sha256RsaPss,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    let (modes_tx, mut modes) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut stream = std::pin::pin!(event_loop.enter());
        while let Some(Ok(activity)) = stream.next().await {
            if let SessionPollResult::Reconnected(mode) = activity {
                let _ = modes_tx.send(mode);
            }
        }
    });
    let first = timeout(Duration::from_secs(5), modes.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(first, SessionConnectMode::NewSession(_)));

    let numeric_server_session_id = || {
        let opcua::types::Identifier::Numeric(id) = session.server_session_id().identifier else {
            panic!("Expected numeric session ID");
        };
        id
    };
    let subscriptions = tester.handle.subscriptions().clone();
    let server_has = |server_session: u32, id: u32| {
        subscriptions
            .get_session_subscriptions(server_session)
            .is_some_and(|subs| subs.lock().contains(id))
    };

    let old_session = session.session_id();
    let old_server_session = numeric_server_session_id();
    let mut subscription_ids = Vec::new();
    for _ in 0..3 {
        let (notifs, _data, _) = ChannelNotifications::new();
        subscription_ids.push(
            session
                .create_subscription(Duration::from_millis(100), 1000, 20, 1000, 0, true, notifs)
                .await
                .unwrap(),
        );
    }
    let [deleted, transferred, abandoned] = subscription_ids[..] else {
        unreachable!()
    };

    let response = DeleteSubscriptions::new(&session)
        .subscription(deleted)
        .pin_session(old_session)
        .send(session.channel())
        .await
        .unwrap();
    assert_eq!(response.results.unwrap(), vec![StatusCode::Good]);
    assert!(!server_has(old_server_session, deleted));

    // Close the session without deleting its subscriptions and drop the connection, so the
    // event loop cannot reactivate it and creates a new session instead. Not awaited: it waits
    // to see the session disconnected, which it can miss once the reconnect is that fast.
    let closing = session.clone();
    tokio::spawn(async move { closing.disconnect_inner(false, false).await });
    let mode = timeout(Duration::from_secs(5), modes.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(mode, SessionConnectMode::NewSession(_)));
    assert_ne!(session.session_id(), old_session);
    let new_server_session = numeric_server_session_id();

    // Make the old ID name a live subscription of the new session, as a reused ID would after a
    // server restart.
    let response = TransferSubscriptions::new(&session)
        .subscription(transferred)
        .send(session.channel())
        .await
        .unwrap();
    assert_eq!(response.results.unwrap()[0].status_code, StatusCode::Good);
    assert!(server_has(new_server_session, transferred));

    let err = DeleteSubscriptions::new(&session)
        .subscription(transferred)
        .pin_session(old_session)
        .send(session.channel())
        .await
        .unwrap_err();
    assert_eq!(err.status(), StatusCode::BadSessionIdInvalid);
    assert!(server_has(new_server_session, transferred));

    // With `recreate_subscriptions(false)` the old session's subscriptions stay in client state
    // until they are removed.
    {
        let mut state = session.subscription_state().lock();
        assert!(state.delete_subscription(abandoned).is_some());
        assert!(!state.subscription_exists(abandoned));
    }
    assert!(server_has(old_server_session, abandoned));
}

// TODO: Add more detailed high level tests on subscriptions.

#[tokio::test]
async fn monitor_unknown_node() {
    let namespace = NamespaceMetadata {
        namespace_uri: "urn:simple".to_owned(),
        ..Default::default()
    };
    let server = default_server().with_node_manager(simple_node_manager(namespace, "simple"));
    let mut tester = Tester::new(server, false).await;
    let session = tester
        .connect_and_wait(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    let simple_namespace = tester.handle.get_namespace_index("urn:simple").unwrap();

    let (notifs, _data, _) = ChannelNotifications::new();
    let sub_id = session
        .create_subscription(Duration::from_millis(100), 100, 20, 1000, 0, true, notifs)
        .await
        .unwrap();
    let res = session
        .create_monitored_items(
            sub_id,
            TimestampsToReturn::Both,
            vec![
                NodeId::new(0, "DoesNotExist").into(),
                NodeId::new(simple_namespace, "DoesNotExist").into(),
            ],
        )
        .await
        .unwrap();

    assert_eq!(res[0].result.status_code, StatusCode::BadNodeIdUnknown);
    assert_eq!(res[1].result.status_code, StatusCode::BadNodeIdUnknown);
}

/// Notifications emitted by a node manager while it is creating a monitored item must reach the
/// client. They supersede the initial value read during the create call.
#[tokio::test]
async fn notification_during_create_monitored_items_is_delivered() {
    let (tester, nm, session) = setup().await;
    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "NotifyOnCreate", "NotifyOnCreate")
            .value(0)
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
    *nm.inner().issues().notify_on_create.lock() = Some(Variant::from(42i32));

    let (notifs, mut data, _) = ChannelNotifications::new();
    let sub_id = session
        .create_subscription(Duration::from_millis(100), 100, 20, 1000, 0, true, notifs)
        .await
        .unwrap();
    let res = session
        .create_monitored_items(sub_id, TimestampsToReturn::Both, vec![id.clone().into()])
        .await
        .unwrap();
    assert_eq!(res[0].result.status_code, StatusCode::Good);

    let (_, value) = timeout(Duration::from_secs(2), data.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(value.value, Some(Variant::from(42i32)));

    // The superseded initial value is not delivered after the notification.
    assert!(timeout(Duration::from_millis(300), data.recv())
        .await
        .is_err());
}

/// Deleting a subscription while node managers are still creating monitored items in it must
/// not leave the items behind, neither in the subscription cache nor in the node managers.
#[tokio::test]
async fn subscription_deleted_during_create_monitored_items() {
    let (tester, nm, session) = setup().await;
    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "SlowCreate", "SlowCreate")
            .value(0)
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
    // Node manager create calls block until the gate is opened.
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    *nm.inner().issues().create_gate.lock() = Some(gate.clone());

    let (notifs, _data, _) = ChannelNotifications::new();
    let sub_id = session
        .create_subscription(Duration::from_millis(100), 100, 20, 1000, 0, true, notifs)
        .await
        .unwrap();

    let create =
        session.create_monitored_items(sub_id, TimestampsToReturn::Both, vec![id.clone().into()]);
    let delete = async {
        // The item is registered as pending before the node manager is called, and the node
        // manager cannot finish until the gate is opened, so the delete is guaranteed to happen
        // while the item is pending.
        timeout(Duration::from_secs(2), async {
            while notified_items(&tester.handle, &id) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let res = session.delete_subscription(sub_id).await;
        gate.add_permits(1);
        res
    };
    let (create_res, delete_res) = tokio::join!(create, delete);
    assert!(delete_res.is_ok());
    assert!(create_res.is_err());

    assert_eq!(notified_items(&tester.handle, &id), 0);
    assert!(nm.inner().deleted_monitored_items().contains(&id));
}

/// Connects to a server that allows `max_per_sub` monitored items per subscription
/// (0 = unlimited) and creates one empty subscription.
async fn setup_with_item_limit(max_per_sub: usize) -> (Tester, std::sync::Arc<Session>, u32) {
    let mut server = default_server();
    server
        .limits_mut()
        .subscriptions
        .max_monitored_items_per_sub = max_per_sub;
    let mut tester = Tester::new(server, false).await;
    let session = tester
        .connect_and_wait(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    let (notifs, _data, _) = ChannelNotifications::new();
    let sub_id = session
        .create_subscription(Duration::from_millis(100), 100, 20, 1000, 0, true, notifs)
        .await
        .unwrap();
    (tester, session, sub_id)
}

/// Nodes that exist in the core namespace, so creating them succeeds.
fn existing_nodes(n: usize) -> Vec<MonitoredItemCreateRequest> {
    use opcua::types::VariableId::*;
    let all: [NodeId; 6] = [
        Server_ServerStatus_State.into(),
        Server_ServerStatus_CurrentTime.into(),
        Server_ServerStatus_StartTime.into(),
        Server_ServerStatus_BuildInfo_ProductName.into(),
        Server_ServerStatus_BuildInfo_ProductUri.into(),
        Server_ServerStatus_BuildInfo_SoftwareVersion.into(),
    ];
    all[..n].iter().cloned().map(Into::into).collect()
}

// The result type is not re-exported by the client, so this cannot be a function.
macro_rules! statuses {
    ($res:expr) => {
        $res.iter()
            .map(|r| r.result.status_code)
            .collect::<Vec<StatusCode>>()
    };
}

/// A call that does not fit in the subscription creates what fits, and marks the rest
/// per item, in request order.
#[tokio::test]
async fn create_monitored_items_over_subscription_limit_creates_what_fits() {
    let (_tester, session, sub) = setup_with_item_limit(3).await;
    let res = session
        .create_monitored_items(sub, TimestampsToReturn::Both, existing_nodes(5))
        .await
        .unwrap();
    assert_eq!(
        statuses!(res),
        vec![
            StatusCode::Good,
            StatusCode::Good,
            StatusCode::Good,
            StatusCode::BadTooManyMonitoredItems,
            StatusCode::BadTooManyMonitoredItems,
        ]
    );
    // Rejected items must not occupy a slot, and the subscription stays full.
    let res = session
        .create_monitored_items(sub, TimestampsToReturn::Both, existing_nodes(1))
        .await
        .unwrap();
    assert_eq!(statuses!(res), vec![StatusCode::BadTooManyMonitoredItems]);
}

#[tokio::test]
async fn create_monitored_items_exactly_at_subscription_limit() {
    let (_tester, session, sub) = setup_with_item_limit(3).await;
    let res = session
        .create_monitored_items(sub, TimestampsToReturn::Both, existing_nodes(3))
        .await
        .unwrap();
    assert_eq!(statuses!(res), vec![StatusCode::Good; 3]);
}

/// Capacity left by items created in earlier calls is what a later call can use.
#[tokio::test]
async fn create_monitored_items_uses_remaining_capacity_of_subscription() {
    let (_tester, session, sub) = setup_with_item_limit(3).await;
    let res = session
        .create_monitored_items(sub, TimestampsToReturn::Both, existing_nodes(2))
        .await
        .unwrap();
    assert_eq!(statuses!(res), vec![StatusCode::Good; 2]);

    let res = session
        .create_monitored_items(sub, TimestampsToReturn::Both, existing_nodes(3))
        .await
        .unwrap();
    assert_eq!(
        statuses!(res),
        vec![
            StatusCode::Good,
            StatusCode::BadTooManyMonitoredItems,
            StatusCode::BadTooManyMonitoredItems,
        ]
    );
}

/// An item that fails validation does not use up capacity that a valid item behind it needs.
#[tokio::test]
async fn invalid_items_do_not_consume_subscription_capacity() {
    let (_tester, session, sub) = setup_with_item_limit(1).await;
    let mut nodes = existing_nodes(1);
    nodes.insert(
        0,
        MonitoredItemCreateRequest {
            item_to_monitor: ReadValueId {
                node_id: NodeId::new(0, "DoesNotExist"),
                attribute_id: 9999,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let res = session
        .create_monitored_items(sub, TimestampsToReturn::Both, nodes)
        .await
        .unwrap();
    assert_eq!(
        statuses!(res),
        vec![StatusCode::BadAttributeIdInvalid, StatusCode::Good]
    );
}

#[tokio::test]
async fn create_monitored_items_unlimited_when_subscription_limit_is_zero() {
    let (_tester, session, sub) = setup_with_item_limit(0).await;
    let res = session
        .create_monitored_items(sub, TimestampsToReturn::Both, existing_nodes(6))
        .await
        .unwrap();
    assert_eq!(statuses!(res), vec![StatusCode::Good; 6]);
}

/// The per-call limit is unchanged: it still rejects the whole call.
#[tokio::test]
async fn per_call_limit_still_rejects_whole_call() {
    let (tester, session, sub) = setup_with_item_limit(100).await;
    let per_call = tester
        .handle
        .info()
        .config
        .limits
        .operational
        .max_monitored_items_per_call;
    let nodes = (0..per_call + 1)
        .map(|i| NodeId::new(2, i as u32).into())
        .collect::<Vec<MonitoredItemCreateRequest>>();
    let e = session
        .create_monitored_items(sub, TimestampsToReturn::Both, nodes)
        .await
        .unwrap_err();
    assert_eq!(e.status(), StatusCode::BadTooManyOperations);
}

/// Two calls on the same subscription that run at the same time cannot go past the limit
/// together. The first call is held between reading the subscription and registering its
/// items, by blocking the EURange read of a percent deadband item, while the second call
/// fills the subscription.
#[tokio::test]
async fn concurrent_create_monitored_items_do_not_exceed_subscription_limit() {
    let mut server = test_server();
    server
        .limits_mut()
        .subscriptions
        .max_monitored_items_per_sub = 2;
    let mut tester = Tester::new(server, false).await;
    let nm = tester
        .handle
        .node_managers()
        .get_of_type::<TestNodeManager>()
        .unwrap();
    let (session, lp) = tester.connect_default().await.unwrap();
    lp.spawn();
    timeout(Duration::from_secs(2), session.wait_for_connection())
        .await
        .unwrap();

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&id, "WithRange", "WithRange")
            .value(6.0f64)
            .data_type(DataTypeId::Double)
            .access_level(AccessLevel::CURRENT_READ)
            .user_access_level(AccessLevel::CURRENT_READ)
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&VariableTypeId::BaseDataVariableType.into()),
        Vec::new(),
    );
    let prop_id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        VariableBuilder::new(&prop_id, "EURange", "EURange")
            .value(Range {
                low: 5.0,
                high: 15.0,
            })
            .data_type(DataTypeId::Range)
            .access_level(AccessLevel::CURRENT_READ)
            .user_access_level(AccessLevel::CURRENT_READ)
            .build()
            .into(),
        &id,
        &ReferenceTypeId::HasProperty.into(),
        Some(&VariableTypeId::PropertyType.into()),
        Vec::new(),
    );

    let (notifs, _data, _) = ChannelNotifications::new();
    let sub = session
        .create_subscription(Duration::from_millis(100), 100, 20, 1000, 0, true, notifs)
        .await
        .unwrap();

    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    *nm.inner().issues().read_gate.lock() = Some(gate.clone());

    let held = session.create_monitored_items(
        sub,
        TimestampsToReturn::Both,
        vec![MonitoredItemCreateRequest {
            item_to_monitor: ReadValueId {
                node_id: id.clone(),
                attribute_id: AttributeId::Value as u32,
                ..Default::default()
            },
            monitoring_mode: MonitoringMode::Reporting,
            requested_parameters: MonitoringParameters {
                sampling_interval: 0.0,
                queue_size: 10,
                discard_oldest: true,
                filter: ExtensionObject::from_message(DataChangeFilter {
                    trigger: DataChangeTrigger::StatusValue,
                    deadband_type: DeadbandType::Percent as u32,
                    deadband_value: 20.0,
                }),
                ..Default::default()
            },
        }],
    );
    let fill = async {
        // Wait until the held call is blocked reading the EURange, which is after it has
        // looked up the subscription and before it registers its item.
        timeout(Duration::from_secs(2), async {
            while nm
                .inner()
                .issues()
                .reads_at_gate
                .load(std::sync::atomic::Ordering::Relaxed)
                == 0
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let res = session
            .create_monitored_items(sub, TimestampsToReturn::Both, existing_nodes(2))
            .await;
        *nm.inner().issues().read_gate.lock() = None;
        gate.add_permits(100);
        res
    };
    let (held_res, fill_res) = timeout(Duration::from_secs(5), async { tokio::join!(held, fill) })
        .await
        .unwrap();

    assert_eq!(statuses!(fill_res.unwrap()), vec![StatusCode::Good; 2]);
    assert_eq!(
        statuses!(held_res.unwrap()),
        vec![StatusCode::BadTooManyMonitoredItems]
    );
    // The subscription holds exactly the limit.
    let res = session
        .create_monitored_items(sub, TimestampsToReturn::Both, existing_nodes(1))
        .await
        .unwrap();
    assert_eq!(statuses!(res), vec![StatusCode::BadTooManyMonitoredItems]);
}
