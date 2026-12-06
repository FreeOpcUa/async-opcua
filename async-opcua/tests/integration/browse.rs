use super::utils::setup;
use opcua::{
    nodes::TypeTree,
    server::address_space::{ObjectBuilder, ReferenceDirection, VariableBuilder},
    types::{
        BrowseDescription, BrowseDirection, BrowsePath, BrowseResultMask, ByteString, DataTypeId,
        NodeClass, NodeClassMask, NodeId, ObjectId, ObjectTypeId, ReferenceTypeId, RelativePath,
        RelativePathElement, StatusCode, VariableTypeId,
    },
};
use opcua_client::{browser::BrowseFilter, Session};
use opcua_nodes::DefaultTypeTree;
use opcua_types::{
    AttributeId, BrowseResult, QualifiedName, ReadValueId, TimestampsToReturn, VariableId, Variant,
};

fn hierarchical_desc(node_id: NodeId) -> BrowseDescription {
    BrowseDescription {
        node_id,
        browse_direction: BrowseDirection::Forward,
        reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
        include_subtypes: true,
        node_class_mask: NodeClassMask::all().bits(),
        result_mask: BrowseResultMask::All as u32,
    }
}

#[tokio::test]
async fn browse() {
    let (tester, _nm, session) = setup().await;

    // Browse the server node and expect a few specific nodes.
    let r = session
        .browse(&[hierarchical_desc(ObjectId::Server.into())], 1000, None)
        .await
        .unwrap();

    assert_eq!(r.len(), 1);
    let it = &r[0];

    assert!(it.continuation_point.is_null());
    let refs = it.references.clone().unwrap_or_default();
    // Exact number may vary with new versions of the standard. This number may need to be changed
    // in the future. Keep the test as a sanity check.
    assert_eq!(refs.len(), 24);

    let server_cap_node = refs
        .iter()
        .find(|f| f.node_id.node_id == ObjectId::Server_ServerCapabilities)
        .unwrap();
    let type_tree = tester.handle.type_tree().read();
    for rf in &refs {
        assert!(rf.is_forward);
        assert!(type_tree.is_subtype_of(
            &rf.reference_type_id,
            &ReferenceTypeId::HierarchicalReferences.into()
        ));
    }

    assert_eq!(server_cap_node.browse_name, "ServerCapabilities".into());
    assert_eq!(server_cap_node.display_name, "ServerCapabilities".into());
    assert_eq!(server_cap_node.node_class, NodeClass::Object);
    assert!(server_cap_node.is_forward);
    assert_eq!(
        server_cap_node.type_definition.node_id,
        ObjectTypeId::ServerCapabilitiesType
    );
}

#[tokio::test]
async fn browse_filter() {
    let (_tester, _nm, session) = setup().await;

    // Browse the server node and expect a few specific nodes.
    let mut desc = hierarchical_desc(ObjectId::Server.into());
    desc.node_class_mask = NodeClassMask::OBJECT.bits();
    let r = session.browse(&[desc], 1000, None).await.unwrap();
    assert_eq!(r.len(), 1);
    let it = &r[0];

    assert!(it.continuation_point.is_null());
    let refs = it.references.clone().unwrap_or_default();
    // Exact number may vary with new versions of the standard. This number may need to be changed
    // in the future. Keep the test as a sanity check.
    assert_eq!(refs.len(), 12);
    for rf in &refs {
        assert!(rf.is_forward);
        assert_eq!(rf.node_class, NodeClass::Object);
    }
}

#[tokio::test]
async fn browse_reverse() {
    let (_tester, _nm, session) = setup().await;

    // Browse the server node and expect a few specific nodes.
    let mut desc = hierarchical_desc(ObjectId::Server.into());
    desc.browse_direction = BrowseDirection::Inverse;
    let r = session.browse(&[desc], 1000, None).await.unwrap();
    assert_eq!(r.len(), 1);
    let it = &r[0];

    assert!(it.continuation_point.is_null());
    let refs = it.references.clone().unwrap_or_default();
    // Exact number may vary with new versions of the standard. This number may need to be changed
    // in the future. Keep the test as a sanity check.
    assert_eq!(refs.len(), 1);
    let rf = &refs[0];
    assert!(!rf.is_forward);
    assert_eq!(rf.reference_type_id, ReferenceTypeId::Organizes);
    assert_eq!(rf.browse_name, "Objects".into());
    assert_eq!(rf.display_name, "Objects".into());
}

#[tokio::test]
async fn browse_multiple() {
    let (tester, nm, session) = setup().await;
    let id1 = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        ObjectBuilder::new(&id1, "TestObj1", "TestObj1")
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&ObjectTypeId::FolderType.into()),
        Vec::new(),
    );
    let id2 = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        ObjectBuilder::new(&id2, "TestObj2", "TestObj2")
            .build()
            .into(),
        &id1,
        &ReferenceTypeId::Organizes.into(),
        Some(&ObjectTypeId::FolderType.into()),
        Vec::new(),
    );

    let r = session
        .browse(
            &[
                hierarchical_desc(ObjectId::Server_Namespaces.into()),
                hierarchical_desc(ObjectId::ObjectsFolder.into()),
                hierarchical_desc(id1.clone()),
                hierarchical_desc(id2.clone()),
            ],
            1000,
            None,
        )
        .await
        .unwrap();

    assert_eq!(4, r.len());
    let it = &r[0];
    let refs = it.references.clone().unwrap_or_default();
    // Should be 3 namespaces.
    assert_eq!(3, refs.len());

    let it = &r[1];
    let refs = it.references.clone().unwrap_or_default();
    // The objects folder has three references, our custom node, the server node, and the aliases folder.
    // Note that future versions of the standard has more nodes here.
    assert_eq!(4, refs.len());
    let rf = refs.iter().find(|r| r.node_id.node_id == id1).unwrap();
    assert_eq!(rf.display_name, "TestObj1".into());

    // The first custom object should reference the second
    let it = &r[2];
    let refs = it.references.clone().unwrap_or_default();
    // The objects folder has one reference, our custom node.
    assert_eq!(1, refs.len());
    assert_eq!(refs[0].display_name, "TestObj2".into());

    // The second custom object has no hierarchical references.
    let it = &r[3];
    let refs = it.references.clone().unwrap_or_default();
    // The objects folder has one reference, our custom node.
    assert!(refs.is_empty());
}

#[tokio::test]
async fn browse_cross_node_manager() {
    let (tester, nm, session) = setup().await;
    let id1 = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        ObjectBuilder::new(&id1, "TestObj1", "TestObj1")
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&ObjectTypeId::FolderType.into()),
        Vec::new(),
    );

    // Add a non-hierarchical reference pointing into the main node manager.
    nm.inner().add_references(
        nm.address_space(),
        &id1,
        vec![(
            &ObjectId::Server.into(),
            ReferenceTypeId::HasCondition.into(),
            ReferenceDirection::Forward,
        )],
    );

    // Browse the server in inverse, and our custom node forward.
    // This should result in an external reference from our custom node manager,
    // which should be resolved by calling into the core node manager.
    let mut desc1 = hierarchical_desc(id1.clone());
    desc1.reference_type_id = ReferenceTypeId::NonHierarchicalReferences.into();
    let mut desc2 = hierarchical_desc(ObjectId::Server.into());
    desc2.reference_type_id = ReferenceTypeId::NonHierarchicalReferences.into();
    desc2.browse_direction = BrowseDirection::Inverse;
    let r = session.browse(&[desc1, desc2], 1000, None).await.unwrap();

    assert_eq!(2, r.len());
    let it = &r[0];
    let refs = it.references.clone().unwrap_or_default();
    // Expect two non-hierarchical references here, one for the type definition.
    assert_eq!(2, refs.len());
    let type_def_ref = refs
        .iter()
        .find(|r| r.reference_type_id == ReferenceTypeId::HasTypeDefinition)
        .unwrap();
    assert_eq!(type_def_ref.display_name, "FolderType".into());
    let server_ref = refs
        .iter()
        .find(|r| r.node_id.node_id == ObjectId::Server)
        .unwrap();
    assert_eq!(server_ref.display_name, "Server".into());
    assert_eq!(server_ref.type_definition, ObjectTypeId::ServerType.into());
    assert_eq!(server_ref.browse_name, "Server".into());
    assert_eq!(server_ref.reference_type_id, ReferenceTypeId::HasCondition);
    assert!(server_ref.is_forward);

    let it = &r[1];
    let refs = it.references.clone().unwrap_or_default();
    // Should only be one reference for now.
    assert_eq!(1, refs.len());
    let rf = &refs[0];
    assert_eq!(rf.display_name, "TestObj1".into());
}

#[tokio::test]
async fn browse_continuation_point() {
    let (tester, nm, session) = setup().await;
    let root_id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        ObjectBuilder::new(&root_id, "TestObj1", "TestObj1")
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&ObjectTypeId::FolderType.into()),
        Vec::new(),
    );
    for i in 0..1000 {
        let id = nm.inner().next_node_id();
        nm.inner().add_node(
            nm.address_space(),
            tester.handle.type_tree(),
            VariableBuilder::new(&id, format!("Var{i}"), format!("Var{i}"))
                .data_type(DataTypeId::Int32)
                .build()
                .into(),
            &root_id,
            &ReferenceTypeId::HasComponent.into(),
            Some(&VariableTypeId::BaseDataVariableType.into()),
            Vec::new(),
        );
    }

    let desc = hierarchical_desc(root_id);
    let r = session.browse(&[desc], 100, None).await.unwrap();
    assert_eq!(1, r.len());
    let it = &r[0];
    assert_eq!(StatusCode::Good, it.status_code);
    assert!(!it.continuation_point.is_null());

    let mut results = it.references.clone().unwrap();
    let mut cp = it.continuation_point.clone();
    assert_eq!(100, results.len());
    for i in 0..9 {
        let r = session.browse_next(false, &[cp.clone()]).await.unwrap();
        assert_eq!(1, r.len());
        let it = &r[0];
        assert_eq!(StatusCode::Good, it.status_code);
        if i == 8 {
            assert!(it.continuation_point.is_null());
        } else {
            assert!(!it.continuation_point.is_null());
        }
        cp = it.continuation_point.clone();
        results.extend(it.references.clone().into_iter().flatten());
    }

    assert_eq!(1000, results.len());
}

#[tokio::test]
async fn browse_release_continuation_point() {
    let (tester, nm, session) = setup().await;
    let root_id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        ObjectBuilder::new(&root_id, "TestObj1", "TestObj1")
            .build()
            .into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&ObjectTypeId::FolderType.into()),
        Vec::new(),
    );
    for i in 0..1000 {
        let id = nm.inner().next_node_id();
        nm.inner().add_node(
            nm.address_space(),
            tester.handle.type_tree(),
            VariableBuilder::new(&id, format!("Var{i}"), format!("Var{i}"))
                .data_type(DataTypeId::Int32)
                .build()
                .into(),
            &root_id,
            &ReferenceTypeId::HasComponent.into(),
            Some(&VariableTypeId::BaseDataVariableType.into()),
            Vec::new(),
        );
    }

    let desc = hierarchical_desc(root_id);
    let r = session.browse(&[desc], 100, None).await.unwrap();
    assert_eq!(1, r.len());
    let it = &r[0];
    assert!(!it.continuation_point.is_null());

    let cp = it.continuation_point.clone();
    let r = session
        .browse_next(true, std::slice::from_ref(&cp))
        .await
        .unwrap();
    assert_eq!(1, r.len());
    let it = &r[0];
    assert_eq!(StatusCode::Good, it.status_code);
    let refs = it.references.clone().unwrap_or_default();
    assert!(refs.is_empty());
}

#[tokio::test]
async fn browse_limits() {
    let (tester, _nm, session) = setup().await;

    let browse_limit = tester
        .handle
        .info()
        .config
        .limits
        .operational
        .max_nodes_per_browse;

    // Browse zero
    let r = session.browse(&[], 1000, None).await.unwrap_err();
    assert_eq!(r.status(), StatusCode::BadNothingToDo);

    // Too many operations
    let ops: Vec<_> = (0..(browse_limit + 1))
        .map(|r| hierarchical_desc(NodeId::new(2, r as u32)))
        .collect();
    let r = session.browse(&ops, 1000, None).await.unwrap_err();
    assert_eq!(r.status(), StatusCode::BadTooManyOperations);

    // Browse next zero
    let r = session.browse_next(false, &[]).await.unwrap_err();
    assert_eq!(r.status(), StatusCode::BadNothingToDo);

    // Too many operations
    let ops: Vec<_> = (0..(browse_limit + 1))
        .map(|_| ByteString::from(vec![1u8]))
        .collect();
    let r = session.browse_next(false, &ops).await.unwrap_err();
    assert_eq!(r.status(), StatusCode::BadTooManyOperations);
}

#[tokio::test]
async fn translate_browse_path() {
    let (tester, nm, session) = setup().await;
    // Make a tree of five nodes under each other Obj0 -> Obj1 -> ... -> Obj4
    let mut id = nm.inner().next_node_id();
    let mut parent: NodeId = ObjectId::ObjectsFolder.into();
    let root_id = id.clone();
    for i in 0..5 {
        nm.inner().add_node(
            nm.address_space(),
            tester.handle.type_tree(),
            ObjectBuilder::new(&id, format!("Obj{i}"), format!("Obj{i}"))
                .build()
                .into(),
            &parent,
            &ReferenceTypeId::HasComponent.into(),
            Some(&ObjectTypeId::FolderType.into()),
            Vec::new(),
        );
        parent = id;
        id = nm.inner().next_node_id();
    }

    let r = session
        .translate_browse_paths_to_node_ids(&[BrowsePath {
            starting_node: root_id,
            relative_path: RelativePath {
                elements: Some(
                    (1..5)
                        .map(|i| RelativePathElement {
                            reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
                            is_inverse: false,
                            include_subtypes: true,
                            target_name: format!("Obj{i}").into(),
                        })
                        .collect(),
                ),
            },
        }])
        .await
        .unwrap();
    assert_eq!(1, r.len());
    let it = &r[0];
    assert_eq!(StatusCode::Good, it.status_code);
    let targets = it.targets.clone().unwrap_or_default();
    assert_eq!(1, targets.len());
    let t = &targets[0];
    assert_eq!(t.remaining_path_index, u32::MAX);
    // Parent will be the last node ID.
    assert_eq!(t.target_id.node_id, parent);
}

#[tokio::test]
async fn translate_browse_path_cross_node_manager() {
    // Same test as above, but start the translate process from the objects folder,
    // so we have to traverse through two node managers.
    let (tester, nm, session) = setup().await;
    // Make a tree of five nodes under each other Obj0 -> Obj1 -> ... -> Obj4
    let mut id = nm.inner().next_node_id();
    let mut parent: NodeId = ObjectId::ObjectsFolder.into();
    for i in 0..5 {
        nm.inner().add_node(
            nm.address_space(),
            tester.handle.type_tree(),
            ObjectBuilder::new(&id, format!("Obj{i}"), format!("Obj{i}"))
                .build()
                .into(),
            &parent,
            &ReferenceTypeId::HasComponent.into(),
            Some(&ObjectTypeId::FolderType.into()),
            Vec::new(),
        );
        parent = id;
        id = nm.inner().next_node_id();
    }

    let r = session
        .translate_browse_paths_to_node_ids(&[BrowsePath {
            starting_node: ObjectId::ObjectsFolder.into(),
            relative_path: RelativePath {
                elements: Some(
                    (0..5)
                        .map(|i| RelativePathElement {
                            reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
                            is_inverse: false,
                            include_subtypes: true,
                            target_name: format!("Obj{i}").into(),
                        })
                        .collect(),
                ),
            },
        }])
        .await
        .unwrap();
    assert_eq!(1, r.len());
    let it = &r[0];
    assert_eq!(StatusCode::Good, it.status_code);
    let targets = it.targets.clone().unwrap_or_default();
    assert_eq!(1, targets.len());
    let t = &targets[0];
    assert_eq!(t.remaining_path_index, u32::MAX);
    // Parent will be the last node ID.
    assert_eq!(t.target_id.node_id, parent);
}

#[tokio::test]
async fn translate_browse_paths_limits() {
    let (tester, _nm, session) = setup().await;

    let limit = tester
        .handle
        .info()
        .config
        .limits
        .operational
        .max_nodes_per_translate_browse_paths_to_node_ids;

    // Translate none
    let r = session
        .translate_browse_paths_to_node_ids(&[])
        .await
        .unwrap_err();
    assert_eq!(r.status(), StatusCode::BadNothingToDo);

    // Translate too many
    let ops: Vec<_> = (0..(limit + 1))
        .map(|r| BrowsePath {
            starting_node: NodeId::new(2, r as u32),
            relative_path: RelativePath { elements: None },
        })
        .collect();
    let r = session
        .translate_browse_paths_to_node_ids(&ops)
        .await
        .unwrap_err();
    assert_eq!(r.status(), StatusCode::BadTooManyOperations);
}

#[tokio::test]
async fn translate_browse_paths_auto_impl() {
    let (_tester, _nm, session) = setup().await;

    // Do a translate browse paths call into the diagnostics node manager.
    let r = session
        .translate_browse_paths_to_node_ids(&[BrowsePath {
            starting_node: ObjectId::Server.into(),
            relative_path: RelativePath {
                elements: Some(
                    [
                        (0, "Namespaces"),
                        (2, "urn:rustopcuatestserver"),
                        (0, "DefaultAccessRestrictions"),
                    ]
                    .iter()
                    .map(|v| RelativePathElement {
                        reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
                        is_inverse: false,
                        include_subtypes: true,
                        target_name: opcua_types::QualifiedName {
                            namespace_index: v.0,
                            name: v.1.into(),
                        },
                    })
                    .collect(),
                ),
            },
        }])
        .await
        .unwrap();
    assert_eq!(1, r.len());
    let it = &r[0];
    assert_eq!(StatusCode::Good, it.status_code);
    let targets = it.targets.clone().unwrap_or_default();
    assert_eq!(1, targets.len());
    let t = &targets[0];
    assert_eq!(t.remaining_path_index, u32::MAX);
    let node_id = t.target_id.node_id.clone();

    let r = session
        .read(
            &[ReadValueId {
                node_id,
                attribute_id: AttributeId::DisplayName as u32,
                ..Default::default()
            }],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();
    assert_eq!(
        r[0].value,
        Some(Variant::LocalizedText(Box::new(
            "DefaultAccessRestrictions".into()
        )))
    );
}

#[tokio::test]
async fn test_recursive_browser() {
    let (_tester, _nm, session) = setup().await;

    let filter = BrowseFilter::new_hierarchical();
    let to_browse = vec![filter.new_description_from_node(ObjectId::TypesFolder.into())];
    let res = session
        .browser()
        .max_concurrent_requests(3)
        .handler(filter)
        .run_into_result(to_browse)
        .await
        .unwrap();

    // Note: This value is expected to change with new versions of the standard.
    assert_eq!(3890, res.nodes.len());

    // Try to get some event fields.
    let rs: Vec<_> = res
        .references
        .find_references(
            &ObjectTypeId::BaseEventType.into(),
            None::<(NodeId, _)>,
            &DefaultTypeTree::new(),
            BrowseDirection::Forward,
        )
        .collect();

    assert_eq!(rs.len(), 21);

    assert!(rs
        .iter()
        .any(|r| *r.target_node == VariableId::BaseEventType_EventId));
}

// Test that the future returned by `browser.run...` is `Send`
fn assert_send<R: Send>(v: R) -> R {
    v
}

#[tokio::test]
// Hit the same node multiple times.
async fn test_recursive_browser_multi_hit() {
    let (_tester, _nm, session) = setup().await;

    let filter = BrowseFilter::new(BrowseDirection::Forward, ReferenceTypeId::References, true);

    let to_browse = vec![filter.new_description_from_node(ObjectId::TypesFolder.into())];
    let res = assert_send(
        session
            .browser()
            .max_concurrent_requests(3)
            .handler(filter)
            .run_into_result(to_browse),
    )
    .await
    .unwrap();

    // Note: This value is expected to change with new versions of the standard.
    assert_eq!(4402, res.nodes.len());

    // This one will be referenced from many places.
    assert!(res
        .nodes
        .contains_key(&NodeId::from(ObjectId::ModellingRule_Mandatory)));

    // Get the nodes that have a mandatory modelling rule
    let rs: Vec<_> = res
        .references
        .find_references(
            &ObjectId::ModellingRule_Mandatory.into(),
            None::<(NodeId, _)>,
            &DefaultTypeTree::new(),
            BrowseDirection::Inverse,
        )
        .collect();

    // Note: This value is expected to change with new versions of the standard.
    assert_eq!(rs.len(), 2247);
}

#[tokio::test]
async fn browse_unknown_node() {
    let (_tester, nm, session) = setup().await;

    let unknown_core_node = NodeId::new(0, "DoesNotExist");
    let unknown_custom_node = nm.inner().next_node_id();
    let r = session
        .browse(
            &[
                hierarchical_desc(unknown_core_node),
                hierarchical_desc(unknown_custom_node),
            ],
            1000,
            None,
        )
        .await
        .unwrap();

    assert_eq!(r[0].status_code, StatusCode::BadNodeIdUnknown);
    assert_eq!(r[1].status_code, StatusCode::BadNodeIdUnknown);
}

#[tokio::test]
async fn browse_continuation_point_cross_node_manager() {
    let (tester, nm, session) = setup().await;

    let id = nm.inner().next_node_id();
    nm.inner().add_node(
        nm.address_space(),
        tester.handle.type_tree(),
        ObjectBuilder::new(&id, "TestObj", "TestObj").build().into(),
        &ObjectId::ObjectsFolder.into(),
        &ReferenceTypeId::Organizes.into(),
        Some(&ObjectTypeId::BaseObjectType.into()),
        Vec::new(),
    );

    let desc = hierarchical_desc(ObjectId::ObjectsFolder.into());
    let all_at_once = session
        .browse(std::slice::from_ref(&desc), 1000, None)
        .await
        .unwrap();
    let expected = all_at_once[0].references.clone().unwrap_or_default().len();
    assert!(expected >= 2);

    let mut result = session.browse(&[desc], 1, None).await.unwrap().remove(0);
    let mut found = 0;
    loop {
        assert_eq!(result.status_code, StatusCode::Good);
        found += result.references.unwrap_or_default().len();
        if result.continuation_point.is_null() {
            break;
        }
        result = session
            .browse_next(false, &[result.continuation_point])
            .await
            .unwrap()
            .remove(0);
    }
    assert_eq!(found, expected);
}

#[tokio::test]
async fn browse_continuation_point_keeps_order() {
    let (_tester, _nm, session) = setup().await;

    let desc = hierarchical_desc(ObjectId::Server.into());
    let all_at_once = session
        .browse(std::slice::from_ref(&desc), 1000, None)
        .await
        .unwrap();
    let expected = all_at_once[0].references.clone().unwrap();

    let mut result = session.browse(&[desc], 5, None).await.unwrap().remove(0);
    let mut found = result.references.take().unwrap();
    while !result.continuation_point.is_null() {
        result = session
            .browse_next(false, &[result.continuation_point])
            .await
            .unwrap()
            .remove(0);
        found.extend(result.references.take().unwrap());
    }

    assert_eq!(found, expected);
}

#[tokio::test]
async fn browse_namespace_metadata_node() {
    let (_tester, _nm, session) = setup().await;
    let metadata_node = namespace_metadata_node(&session).await;

    let r = session
        .browse(&[hierarchical_desc(metadata_node)], 1000, None)
        .await
        .unwrap();

    assert_eq!(r[0].status_code, StatusCode::Good);
    assert!(!r[0].references.as_ref().unwrap().is_empty());
}

async fn namespace_metadata_node(session: &Session) -> NodeId {
    let namespaces = session
        .browse(
            &[hierarchical_desc(ObjectId::Server_Namespaces.into())],
            1000,
            None,
        )
        .await
        .unwrap();
    let references = namespaces[0].references.as_ref().unwrap();
    let metadata = references
        .iter()
        .find(|r| r.node_id.node_id.namespace != 0)
        .unwrap();
    metadata.node_id.node_id.clone()
}

fn browse_names(result: &BrowseResult) -> Vec<QualifiedName> {
    let references = result.references.as_ref().unwrap();
    references.iter().map(|r| r.browse_name.clone()).collect()
}

#[tokio::test]
async fn browse_namespace_metadata_node_with_continuation_points() {
    let (_tester, _nm, session) = setup().await;
    let metadata_node = namespace_metadata_node(&session).await;
    let description = hierarchical_desc(metadata_node);

    let all_at_once = session
        .browse(std::slice::from_ref(&description), 1000, None)
        .await
        .unwrap();
    let expected = browse_names(&all_at_once[0]);

    let mut page = session.browse(&[description], 3, None).await.unwrap();
    let mut paged = browse_names(&page[0]);
    while !page[0].continuation_point.is_null() {
        let point = page[0].continuation_point.clone();
        page = session.browse_next(false, &[point]).await.unwrap();
        assert_eq!(page[0].status_code, StatusCode::Good);
        paged.extend(browse_names(&page[0]));
    }

    assert!(expected.len() > 6);
    assert_eq!(paged, expected);
}
