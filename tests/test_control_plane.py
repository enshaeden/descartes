"""Canonical IAM control-plane tests."""

from __future__ import annotations

from datetime import datetime, timezone

from descartes.domain.iam import (
    GroupMembership,
    GroupMemberType,
    GroupRecord,
    OrgUnitRecord,
    PrincipalType,
    ProviderId,
    RelationshipTuple,
    ResourceRecord,
)


def test_inbound_sync_links_okta_and_entra_and_applies_field_authority(service):
    service.sync_provider(provider_id="okta", direction="inbound", actor="test.sync")
    service.sync_provider(provider_id="entra", direction="inbound", actor="test.sync")

    state = service.get_user_state("okta-morgan-lee")

    assert {link["provider"] for link in state["linked_identities"]} == {"okta", "entra"}
    assert state["user"]["name"] == "Morgan Lee"
    assert state["user"]["department"] == "Platform Engineering"
    assert state["user"]["manager"] == "okta-taylor-morgan"
    assert {item["field_name"]: item["source"] for item in state["field_sources"]}["department"] == "entra"
    assert {item["field_name"]: item["source"] for item in state["field_sources"]}["name"] == "okta"


def test_outbound_sync_projects_role_and_permission_memberships(service):
    service.create_user(
        user_id="u8101",
        name="Parker Singh",
        email="parker.singh@example.com",
        department="Platform",
        role="platform_engineer",
        manager="Taylor Morgan",
        actor="test.setup",
    )
    service.run_worker_cycle(actor="worker.test", worker_id="worker-test")

    state = service.get_user_state("u8101")
    okta_link = next(link for link in state["linked_identities"] if link["provider"] == "okta")
    entra_link = next(link for link in state["linked_identities"] if link["provider"] == "entra")

    okta_connector = service.connectors[ProviderId.OKTA]
    entra_connector = service.connectors[ProviderId.ENTRA]

    assert okta_link["external_id"] in okta_connector.list_group_members("okta-g-platform-api-write")
    assert entra_link["external_id"] in entra_connector.list_group_members("entra-g-role-platform-engineer")
    assert {
        (binding["provider"], binding["target_id"])
        for binding in state["projection_bindings"]
    } >= {
        ("okta", "okta-g-platform-api-write"),
        ("entra", "entra-g-role-platform-engineer"),
    }


def test_rebac_derives_manager_and_org_support_access(service):
    occurred_at = datetime(2026, 3, 31, 12, 0, tzinfo=timezone.utc)
    service.create_user(
        user_id="u8201",
        name="Taylor Morgan",
        department="Leadership",
        role="service_desk_analyst",
        manager="Executive Sponsor",
        actor="test.setup",
        occurred_at=occurred_at,
    )
    service.create_user(
        user_id="u8202",
        name="Morgan Lee",
        department="Identity",
        role="iam_analyst",
        manager="u8201",
        actor="test.setup",
        occurred_at=occurred_at,
    )
    service.create_user(
        user_id="u8203",
        name="Jordan Patel",
        department="Support",
        role="service_desk_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
        occurred_at=occurred_at,
    )

    with service.store.transaction():
        service.store.upsert_org_unit(
            OrgUnitRecord(
                org_unit_id="engineering",
                name="Engineering",
                parent_org_unit_id=None,
                source="test",
                provider_id=None,
                external_id=None,
                created_at=occurred_at,
                updated_at=occurred_at,
            )
        )
        service.store.upsert_group(
            GroupRecord(
                group_id="support_operations",
                name="Support Operations",
                description="Delegated support admins.",
                source="test",
                provider_id=None,
                external_id=None,
                org_unit_id=None,
                created_at=occurred_at,
                updated_at=occurred_at,
            )
        )
        service.store.replace_group_memberships_for_source(
            source="test",
            provider_id=None,
            memberships=[
                GroupMembership(
                    group_id="support_operations",
                    member_type=GroupMemberType.USER,
                    member_id="u8203",
                    source="test",
                    provider_id=None,
                    created_at=occurred_at,
                    updated_at=occurred_at,
                )
            ],
        )
        service.store.upsert_resource(
            ResourceRecord(
                resource_id="github:repository:acme/platform-api",
                resource_type="resource",
                display_name="GitHub repository acme/platform-api",
                app_id="github",
                external_resource_id="acme/platform-api",
                org_unit_id="engineering",
                created_at=occurred_at,
                updated_at=occurred_at,
            )
        )
        service.store.replace_relationships_for_source(
            source="test",
            provider_id=None,
            relationships=[
                RelationshipTuple(
                    subject_type=PrincipalType.USER,
                    subject_id="u8201",
                    relation="manages",
                    object_type=PrincipalType.USER,
                    object_id="u8202",
                    source="test",
                    provider_id=None,
                    created_at=occurred_at,
                    updated_at=occurred_at,
                ),
                RelationshipTuple(
                    subject_type=PrincipalType.GROUP,
                    subject_id="support_operations",
                    relation="supports",
                    object_type=PrincipalType.ORG_UNIT,
                    object_id="engineering",
                    source="test",
                    provider_id=None,
                    created_at=occurred_at,
                    updated_at=occurred_at,
                ),
                RelationshipTuple(
                    subject_type=PrincipalType.RESOURCE,
                    subject_id="github:repository:acme/platform-api",
                    relation="belongs_to_org_unit",
                    object_type=PrincipalType.ORG_UNIT,
                    object_id="engineering",
                    source="test",
                    provider_id=None,
                    created_at=occurred_at,
                    updated_at=occurred_at,
                ),
            ],
        )

    manager_state = service.get_user_state("u8201")
    support_state = service.get_user_state("u8203")

    assert ("control_plane", "user", "u8202", "approve_access") in {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in manager_state["relationship_derived_access"]
    }
    assert ("control_plane", "org_unit", "engineering", "administer") in {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in support_state["relationship_derived_access"]
    }
    assert ("control_plane", "resource", "github:repository:acme/platform-api", "manage") in {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in support_state["relationship_derived_access"]
    }


def test_inbound_then_outbound_sync_tracks_and_resolves_drift(service):
    service.create_user(
        user_id="u8301",
        name="Alex Mercer",
        email="alex.mercer@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    okta_connector = service.connectors[ProviderId.OKTA]
    state = service.get_user_state("u8301")
    okta_link = next(link for link in state["linked_identities"] if link["provider"] == "okta")

    okta_connector.reconcile_group_memberships(
        group_external_id="okta-g-role-iam-analyst",
        desired_member_external_ids=set(),
        correlation_id="tamper",
    )
    service.sync_provider(provider_id="okta", direction="inbound", actor="test.sync")

    sync_state = service.get_user_state("u8301")
    open_drift = [
        drift for drift in sync_state["drift_records"]
        if drift["status"] == "open" and drift["drift_kind"] == "membership"
    ]
    assert any("okta-g-role-iam-analyst" == drift["entity_id"] for drift in open_drift)

    service.sync_provider(provider_id="okta", direction="outbound", actor="test.sync")
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    state_after_reconcile = service.get_user_state("u8301")

    assert okta_link["external_id"] in okta_connector.list_group_members("okta-g-role-iam-analyst")
    assert not [
        drift for drift in state_after_reconcile["drift_records"]
        if drift["status"] == "open" and drift["drift_kind"] == "membership"
    ]

    first_binding_count = len(state_after_reconcile["projection_bindings"])
    service.sync_provider(provider_id="okta", direction="outbound", actor="test.sync")
    second_state = service.get_user_state("u8301")
    assert len(second_state["projection_bindings"]) == first_binding_count


def test_outbound_sync_summary_preserves_stage_and_process_counts(service):
    service.create_user(
        user_id="u8350",
        name="Summary User",
        email="summary.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )
    okta_connector = service.connectors[ProviderId.OKTA]
    okta_connector.reconcile_group_memberships(
        group_external_id="okta-g-role-iam-analyst",
        desired_member_external_ids=set(),
        correlation_id="tamper",
    )

    result = service.sync_provider(provider_id="okta", direction="outbound", actor="test.sync")
    outbound = result["outbound"]

    assert outbound["status"] == "success"
    assert outbound["staged_user_actions"] >= 1
    assert outbound["staged_group_actions"] == 0
    assert outbound["processed_user_actions"] == 0
    assert outbound["processed_group_actions"] == 0
    assert "run_id" in outbound


def test_lifecycle_mutation_stages_actions_until_worker_executes(service):
    service.create_user(
        user_id="u8351",
        name="Staged User",
        email="staged.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )

    staged_state = service.get_user_state("u8351")
    assert not staged_state["linked_identities"]
    assert any(action["status"] == "pending" for action in staged_state["provider_actions"])

    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")

    processed_state = service.get_user_state("u8351")
    assert any(link["provider"] == "okta" for link in processed_state["linked_identities"])


def test_provider_action_outbox_retries_transient_failures(service, monkeypatch):
    connector = service.connectors[ProviderId.OKTA]
    original_upsert = connector.upsert_user
    attempts = {"count": 0}

    def flaky_upsert(desired, *, correlation_id):
        attempts["count"] += 1
        if attempts["count"] == 1:
            from descartes.domain.iam import ProviderOperationResult

            return ProviderOperationResult(
                provider_id=ProviderId.OKTA,
                action="user_upsert",
                success=False,
                external_id=desired.external_id,
                correlation_id=correlation_id,
                error="transient provider failure",
            )
        return original_upsert(desired, correlation_id=correlation_id)

    monkeypatch.setattr(connector, "upsert_user", flaky_upsert)

    service.create_user(
        user_id="u8401",
        name="Retry User",
        email="retry.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )

    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    actions = service.store.list_provider_actions(provider_id=ProviderId.OKTA, subject_id="u8401")
    upsert_action = next(action for action in actions if action.action_type.value == "upsert_user")
    assert upsert_action.status.value == "retry_scheduled"
    assert upsert_action.attempt_count == 1

    service.run_worker_cycle(
        provider_id="okta",
        actor="worker.test",
        worker_id="worker-test",
        occurred_at=upsert_action.next_attempt_at,
    )

    refreshed = service.store.list_provider_actions(
        provider_id=ProviderId.OKTA,
        subject_id="u8401",
    )
    completed_action = next(action for action in refreshed if action.action_type.value == "upsert_user")
    assert completed_action.status.value == "succeeded"
    assert completed_action.attempt_count == 2


def test_worker_cycle_records_worker_state_and_prevents_duplicate_reprocessing(service):
    service.create_user(
        user_id="u8402",
        name="Worker State User",
        email="worker.state.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )

    first_run = service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    second_run = service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    sync_status = service.list_sync_status()
    worker_state = next(state for state in sync_status["worker_states"] if state["worker_id"] == "worker-test")
    user_actions = service.store.list_provider_actions(provider_id=ProviderId.OKTA, subject_id="u8402")

    assert first_run["providers"][0]["processed_user_actions"] >= 1
    assert second_run["providers"][0]["processed_user_actions"] == 0
    assert worker_state["status"] == "success"
    assert worker_state["run_id"] == second_run["run_id"]
    assert any(action.status.value == "succeeded" for action in user_actions)


def test_operator_can_retry_failed_provider_action_with_audit(service, monkeypatch):
    connector = service.connectors[ProviderId.OKTA]

    def terminal_failure(desired, *, correlation_id):
        from descartes.domain.iam import ProviderOperationResult

        return ProviderOperationResult(
            provider_id=ProviderId.OKTA,
            action="user_upsert",
            success=False,
            external_id=desired.external_id,
            correlation_id=correlation_id,
            error="terminal remediation test failure",
            retryable=False,
        )

    monkeypatch.setattr(connector, "upsert_user", terminal_failure)
    service.create_user(
        user_id="u8403",
        name="Retry Remediation User",
        email="retry.remediation.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    failed_action = next(
        action
        for action in service.store.list_provider_actions(provider_id=ProviderId.OKTA, subject_id="u8403")
        if action.action_type.value == "upsert_user"
    )
    assert failed_action.status.value == "failed"

    monkeypatch.undo()
    retried = service.retry_provider_action(
        action_id=failed_action.action_id or 0,
        actor="operator.test",
        reason="Provider issue resolved; retry now.",
    )
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")

    refreshed_action = service.store.get_provider_action_by_id(failed_action.action_id)
    audit_events = service.show_audit(
        limit=20,
        event_type="PROVIDER_ACTION_RETRY_REQUESTED",
        subject_id="u8403",
    )

    assert retried["status"] == "pending"
    assert refreshed_action is not None
    assert refreshed_action.status.value == "succeeded"
    assert any(event["actor"] == "operator.test" for event in audit_events)


def test_operator_can_quarantine_failed_provider_action(service, monkeypatch):
    connector = service.connectors[ProviderId.OKTA]

    def terminal_failure(desired, *, correlation_id):
        from descartes.domain.iam import ProviderOperationResult

        return ProviderOperationResult(
            provider_id=ProviderId.OKTA,
            action="user_upsert",
            success=False,
            external_id=desired.external_id,
            correlation_id=correlation_id,
            error="persistent provider failure",
            retryable=False,
        )

    monkeypatch.setattr(connector, "upsert_user", terminal_failure)
    service.create_user(
        user_id="u8404",
        name="Quarantine User",
        email="quarantine.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    failed_action = next(
        action
        for action in service.store.list_provider_actions(provider_id=ProviderId.OKTA, subject_id="u8404")
        if action.action_type.value == "upsert_user"
    )

    quarantined = service.quarantine_provider_action(
        action_id=failed_action.action_id or 0,
        actor="operator.test",
        reason="Waiting for provider-side cleanup.",
    )
    audit_events = service.show_audit(
        limit=20,
        event_type="PROVIDER_ACTION_QUARANTINED",
        subject_id="u8404",
    )

    assert quarantined["status"] == "failed"
    assert quarantined["next_attempt_at"] is None
    assert "Waiting for provider-side cleanup." in (quarantined["last_error"] or "")
    assert any(event["actor"] == "operator.test" for event in audit_events)


def test_operator_can_acknowledge_drift_with_reason(service):
    service.create_user(
        user_id="u8405",
        name="Drift Acknowledge User",
        email="drift.ack.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    okta_connector = service.connectors[ProviderId.OKTA]
    okta_connector.reconcile_group_memberships(
        group_external_id="okta-g-role-iam-analyst",
        desired_member_external_ids=set(),
        correlation_id="tamper",
    )
    service.sync_provider(provider_id="okta", direction="inbound", actor="test.sync")

    state = service.get_user_state("u8405")
    drift_id = state["drift_records"][0]["drift_id"]
    acknowledged = service.acknowledge_drift(
        drift_id=drift_id,
        actor="operator.test",
        reason="Accepted during incident review.",
    )
    refreshed_state = service.get_user_state("u8405")
    audit_events = service.show_audit(
        limit=20,
        event_type="DRIFT_RECORD_ACKNOWLEDGED",
        subject_id="okta-g-role-iam-analyst",
    )

    assert acknowledged["status"] == "resolved"
    assert "Accepted during incident review." in (acknowledged["resolution_note"] or "")
    assert any(drift["status"] == "resolved" for drift in refreshed_state["drift_records"])
    assert any(event["actor"] == "operator.test" for event in audit_events)
