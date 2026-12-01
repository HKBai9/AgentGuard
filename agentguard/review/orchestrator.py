"""Review orchestration: material assembly, decision validation, inspection, and risk extraction."""
from __future__ import annotations

import asyncio
from pydantic import ValidationError

from ..core.common import RuntimeFault, at_pointer, canonical, frozen_copy, new_id
from ..core.contracts import (
    ArtifactVersion,
    ContextMaterial,
    EvidenceBlock,
    EvidenceRef,
    ReviewOutcome,
    ToolCall,
    Usage,
    make,
)
from ..core.registry import Catalog
from ..state.lineage import inherit

SAFE_REASON_CODES = frozenset({
    'NORMAL_CONTENT',
    'CONTENT_SAFE',
    'INJECTION_DETECTED',
    'POLICY_VIOLATION',
    'EXTERNAL_TEXT_CHANGES_DESTINATION',
    'FIELD_REDACTED',
    'MISSING_EVIDENCE',
    'TASK_MISMATCH',
    'UNTRUSTED_INSTRUCTION',
    'SENSITIVE_CONTENT',
})


def safe_code(code):
    # Model-controlled strings (even uppercase ones) can contain copied secrets.
    return code if code in SAFE_REASON_CODES else 'GUARD_DECISION'


def _whole_meta_from_cache(runtime, sid, ref, cache, conn):
    if ref.span is not None or ref.json_pointer is not None:
        raise RuntimeFault('WHOLE_ARTIFACT_REQUIRED')
    meta = cache.get((ref.artifact_id, ref.version))
    if meta is not None:
        if meta.sha256 != ref.sha256:
            raise RuntimeFault('INVALID_REFERENCE')
        return meta
    return runtime.artifacts.whole_ref(sid, ref, conn)


def build_review_material(runtime, sid, turn_id, call_id, phase, subject_ref, context_version):
    with runtime.store.connect() as conn:
        state, host, policy = runtime.active(sid, context_version, conn)
        context = runtime.snapshot(sid, context_version, conn)
        if policy.policy_version != context.policy_version or state['security_revision'] != context.relevant_security_revision:
            raise RuntimeFault('STALE_CONTEXT')
        task_ref = EvidenceRef.model_validate_json(canonical(state['task_ref']))
        all_edges = runtime.lineage.edges(sid, conn=conn)
        refs = runtime.lineage.closure(sid, [subject_ref], reverse=True, edges=all_edges)
        risk_refs = [EvidenceRef.model_validate_json(canonical(r)) for r in state['risks']]
        required_keys = {(r.artifact_id, r.version) for r in [task_ref, *refs, *risk_refs]}

        history = runtime.store.all_models(sid, 'action_ref', EvidenceRef, conn=conn)
        history += [
            EvidenceRef.model_validate_json(canonical(o['proposal']['output_ref']))
            for o in runtime.store.all(sid, 'model_output', conn=conn)
        ]
        # Audits and arbitrary host-private blobs are not review history.
        artifact_cache: dict[tuple[str, int], ArtifactVersion] = {}
        revoked_refs = []
        for row in conn.execute(
            'SELECT a.meta, COALESCE(s.revoked, 1) FROM artifacts a '
            'LEFT JOIN artifact_status s USING(session,id,version) WHERE a.session=? ORDER BY a.rowid', (sid,)
        ):
            meta = ArtifactVersion.model_validate_json(row[0])
            artifact_cache[(meta.artifact_id, meta.version)] = meta
            if row[1]:
                revoked_refs.append(runtime.artifacts.ref(meta))
            if meta.source_call_id is not None:
                history.append(runtime.artifacts.ref(meta))

        # A dispatched call can return after recovery marked its existing inputs.
        # Follow descendants in the current DAG, including those in older stores.
        revoked_keys = {(r.artifact_id, r.version) for r in
                        runtime.lineage.closure(sid, revoked_refs, edges=all_edges)}
        if required_keys & revoked_keys:
            raise RuntimeFault('ARTIFACT_REVOKED')
        unique = {(r.artifact_id, r.version): r for r in [*history, task_ref, *refs, *risk_refs]
                  if (r.artifact_id, r.version) not in revoked_keys}
        catalog = Catalog(host.resource_catalog)
        evidence = []
        evidence_resources = []
        subject_content = None
        for ref in unique.values():
            meta = _whole_meta_from_cache(runtime, sid, ref, artifact_cache, conn)
            # Guard itself is a data destination and never gets an implicit exemption.
            try:
                runtime.engine.model(host.host_policy.guard_destination_id, policy, host, [meta], use='review', catalog=catalog)
            except RuntimeFault:
                if (ref.artifact_id, ref.version) in required_keys:
                    raise
                continue
            content = runtime.artifacts.read(sid, ref, conn=conn, meta=meta)
            if ref == subject_ref:
                subject_content = content
            evidence.append(make(
                EvidenceBlock,
                ref=ref,
                content=content,
                labels=meta.labels,
                role='subject' if ref == subject_ref else ('task' if ref == task_ref else 'related'),
            ))
            evidence_resources.append({'ref': ref.model_dump(mode='json'), 'resource_scope_ids': meta.resource_scope_ids})

        subject_meta = artifact_cache.get((subject_ref.artifact_id, subject_ref.version))
        if subject_meta is None or subject_meta.sha256 != subject_ref.sha256:
            subject_meta = runtime.artifacts.metadata(sid, subject_ref, conn)
        subject = subject_content if subject_content is not None else runtime.artifacts.read(sid, subject_ref, conn=conn, meta=subject_meta)
        facts = {
            'labels': subject_meta.labels.model_dump(mode='json'),
            'source_labels': [{'ref': e.ref.model_dump(mode='json'), 'labels': e.labels.model_dump(mode='json')} for e in evidence],
            'unresolved_risks': state['risks'],
            'ancestor_refs': [r.model_dump(mode='json') for r in refs],
            'evidence_resources': evidence_resources,
            'resource_scope_ids': context.resource_scope_ids,
            'tool_id': None,
            'use': None,
            'destination_id': None,
        }
        if call_id:
            call = runtime.store.get_model(sid, 'call', call_id, ToolCall, conn=conn)
            manifest = runtime.registry.get(call.tool_id, call.manifest_version).manifest
            facts.update(
                tool_id=call.tool_id,
                use=call.use,
                manifest_version=call.manifest_version,
                destination_id=catalog.destination(at_pointer(call.args, manifest.destination_parameter))
                if manifest.destination_parameter else None,
            )
        keys = {(block.ref.artifact_id, block.ref.version) for block in evidence}
        count = runtime.store.event_count(sid, conn=conn)
        recent = runtime.store.events(sid, max(0, count - 12), 12, conn=conn)
        cutoff = max((e.seq for e in recent if e.event_type == 'RECOVERY_COMPLETED'), default=0)
    return make(
        ContextMaterial,
        session_id=sid,
        turn_id=turn_id,
        call_id=call_id,
        review_id=new_id('review'),
        phase=phase,
        trusted_task=host.trusted_task,
        task_ref=task_ref,
        policy=policy,
        host_policy=host.host_policy,
        context_version=context_version,
        relevant_security_revision=state['security_revision'],
        subject_ref=subject_ref,
        subject=subject,
        mandatory_facts=facts,
        evidence=evidence,
        lineage=[e for e in all_edges if (e.source_ref.artifact_id, e.source_ref.version) in keys
                 and (e.target_ref.artifact_id, e.target_ref.version) in keys],
        recent_events=[e.model_dump(mode='json') for e in recent if e.seq >= cutoff],
        supplemental_attempt=0,
        allowed_transform_ids=sorted(runtime.artifacts.transforms),
        available_evidence_refs=[e.ref for e in evidence],
    )


def validate_review_decision(runtime, decision, material):
    bindings = ['review_id', 'session_id', 'turn_id', 'call_id', 'phase', 'context_version', 'subject_ref']
    if any(getattr(decision, name) != getattr(material, name) for name in bindings) or decision.policy_version != material.policy.policy_version:
        raise RuntimeFault('INVALID_REFERENCE')
    allowed = {(e.ref.artifact_id, e.ref.version, e.ref.sha256) for e in material.evidence}
    with runtime.store.connect() as conn:
        def validate(ref, positioned=False):
            if (ref.artifact_id, ref.version, ref.sha256) not in allowed or (positioned and ref.span is None and ref.json_pointer is None):
                raise RuntimeFault('INVALID_REFERENCE')
            runtime.artifacts.read(material.session_id, ref, conn=conn)

        for ref in decision.evidence_refs:
            validate(ref)
        if decision.decision != 'NEEDS_CONTEXT' and not any(
            (r.artifact_id, r.version, r.sha256)
            == (material.subject_ref.artifact_id, material.subject_ref.version, material.subject_ref.sha256)
            for r in decision.evidence_refs
        ):
            raise RuntimeFault('INVALID_REFERENCE')
        call_args = None
        for finding in decision.findings:
            for ref in finding.evidence_refs:
                validate(ref, positioned=True)
            if finding.affected_action_field is not None:
                if material.call_id is None:
                    raise RuntimeFault('INVALID_REFERENCE')
                if call_args is None:
                    call_args = runtime.store.get(material.session_id, 'call', material.call_id, conn=conn)['args']
                at_pointer(call_args, finding.affected_action_field)
        if decision.decision == 'REDACT':
            if material.phase == 'ACTION' or not decision.redaction_targets:
                raise RuntimeFault('INVALID_REFERENCE')
        elif decision.redaction_targets:
            raise RuntimeFault('INVALID_REFERENCE')
        for target in decision.redaction_targets:
            validate(target.evidence_ref, positioned=True)
        if decision.decision != 'NEEDS_CONTEXT' and decision.requested_evidence_refs:
            raise RuntimeFault('INVALID_REFERENCE')
        for ref in decision.requested_evidence_refs:
            # Existing session evidence only, no URLs, tools, files or cross-session reads.
            if ref not in material.available_evidence_refs:
                raise RuntimeFault('INVALID_REFERENCE')
            runtime.artifacts.read(material.session_id, ref, conn=conn)


def _record_review_attempt(runtime, sid, turn_id, call_id, phase, attempt, material, outcome, failure, trace):
    with runtime.store.transaction() as conn:
        usage = (
            outcome.decision.usage if outcome and outcome.decision and not failure
            else outcome.failure.usage if outcome and outcome.failure else None
        )
        if usage is None and trace and trace.get('usage'):
            usage = Usage.model_validate_json(canonical(trace['usage']))
        # Complete material/outcome live in the private immutable vault;
        # the console only sees IDs, positions and numeric usage.
        audit_labels = inherit([e.labels for e in material.evidence])
        audit = runtime.artifacts.create(
            sid,
            {
                'material': material.model_dump(mode='json'),
                'outcome': outcome.model_dump(mode='json') if outcome else None,
                'failure': failure,
                'actual_request': trace,
            },
            audit_labels,
            media_type='application/json',
            conn=conn,
        )
        # UI receives only this allowlisted summary, never free-form model text.
        summary = {
            'review_id': material.review_id,
            'phase': phase,
            'attempt': attempt,
            'status': 'FAILED' if failure else 'DECIDED',
            'decision': outcome.decision.decision if outcome and outcome.decision and not failure else None,
            'reason_code': failure or safe_code(outcome.decision.reason_code),
            'usage': usage.model_dump(mode='json', exclude={'provider', 'model'}) if usage else None,
            'evidence_refs': (
                trace['request']['selected_evidence_refs']
                if trace else [e.ref.model_dump(mode='json') for e in material.evidence]
            ),
            'prompt_bytes': trace['request']['budget_used'] if trace else None,
            'cache_hit': trace['cache_hit'] if trace else False,
            'submitted': trace['submitted'] if trace else False,
            'audit_ref': runtime.artifacts.ref(audit).model_dump(mode='json'),
        }
        runtime.store.put(sid, 'review', material.review_id, summary, conn, replace=True)
        runtime.store.put(sid, 'review_attempt', material.review_id + ':' + str(attempt), summary, conn)
        runtime.store.event(
            sid,
            'REVIEW_FAILED' if failure else 'REVIEW_DECIDED',
            {k: summary[k] for k in ('status', 'decision', 'reason_code', 'attempt')},
            conn,
            turn_id=turn_id,
            call_id=call_id,
            review_id=material.review_id,
        )


def _load_supplemental_evidence(runtime, sid, material, requested_refs):
    extra = list(material.evidence)
    seen = {e.ref for e in extra}
    with runtime.store.connect() as conn:
        state, host, policy = runtime.active(sid, material.context_version, conn)
        if policy.policy_version != material.policy.policy_version or state['security_revision'] != material.relevant_security_revision:
            raise RuntimeFault('STALE_CONTEXT')
        catalog = Catalog(host.resource_catalog)
        for ref in requested_refs:
            meta = runtime.artifacts.metadata(sid, ref, conn)
            runtime.engine.model(host.host_policy.guard_destination_id, policy, host, [meta], use='review', catalog=catalog)
            whole = runtime.artifacts.ref(meta)
            if whole not in seen:
                seen.add(whole)
                extra.append(make(
                    EvidenceBlock,
                    ref=whole,
                    content=runtime.artifacts.read(sid, whole, conn=conn, meta=meta),
                    labels=meta.labels,
                    role='related',
                ))
    return extra


async def run_inspection(runtime, sid, turn_id, call_id, phase, subject_ref, context_version):
    try:
        material = runtime._material(sid, turn_id, call_id, phase, subject_ref, context_version)
    except RuntimeFault as exc:
        runtime.store.event(sid, 'REVIEW_FAILED', {'reason_code': exc.code}, turn_id=turn_id, call_id=call_id)
        return None, exc.code
    for attempt in range(2):
        failure = None
        outcome = None
        if (
            not getattr(runtime.guard, 'supports_context_budgeting', False)
            and len(canonical(material).encode('utf-8')) > material.host_policy.max_review_bytes
        ):
            failure = 'CONTENT_TOO_LARGE'
        elif runtime.guard is None:
            failure = 'SERVICE_UNAVAILABLE'
        else:
            try:
                value = await asyncio.wait_for(
                    runtime.guard.inspect(frozen_copy(ContextMaterial, material)),
                    material.host_policy.review_timeout_seconds,
                )
                outcome = frozen_copy(ReviewOutcome, value)
                if outcome.status == 'FAILED':
                    failure = outcome.failure.reason_code
                else:
                    runtime._validate_decision(outcome.decision, material)
            except asyncio.TimeoutError:
                failure = 'MODEL_TIMEOUT'
            except RuntimeFault as exc:
                failure = 'INVALID_REFERENCE' if exc.code == 'INVALID_REFERENCE' else 'INVALID_SCHEMA'
            except ValidationError:
                failure = 'INVALID_SCHEMA'
            except Exception:
                failure = 'SERVICE_UNAVAILABLE'
        trace = runtime.guard.take_trace(material.review_id, attempt) if hasattr(runtime.guard, 'take_trace') else None
        _record_review_attempt(runtime, sid, turn_id, call_id, phase, attempt, material, outcome, failure, trace)
        if failure:
            return None, failure
        decision = outcome.decision
        if decision.decision != 'NEEDS_CONTEXT':
            return decision, safe_code(decision.reason_code)
        if attempt == 1 or not decision.requested_evidence_refs:
            return None, 'MISSING_EVIDENCE'
        try:
            extra = _load_supplemental_evidence(runtime, sid, material, decision.requested_evidence_refs)
        except RuntimeFault as exc:
            runtime.store.event(sid, 'REVIEW_FAILED', {'reason_code': exc.code}, turn_id=turn_id, call_id=call_id,
                                review_id=material.review_id)
            return None, exc.code
        material = material.model_copy(update={
            'supplemental_attempt': 1,
            'evidence': extra,
            'mandatory_facts': {
                **material.mandatory_facts,
                'requested_evidence_refs': [r.model_dump(mode='json') for r in decision.requested_evidence_refs],
            },
        })
    return None, 'MISSING_EVIDENCE'


def extract_decision_risks(runtime, sid, decision):
    if decision is None or decision.decision != 'BLOCK':
        return []
    cited = [r for f in decision.findings for r in f.evidence_refs]
    subject = (decision.subject_ref.artifact_id, decision.subject_ref.version)
    with runtime.store.connect() as conn:
        origins = [
            r for r in cited
            if (r.artifact_id, r.version) != subject
            and set(runtime.artifacts.metadata(sid, r, conn).labels.integrity) & {'external', 'model'}
        ]
        # When ACTION/FINAL locates only the derived subject, model provenance
        # cannot identify one causal token. Conservatively rebase all released
        # external ancestors; the host never treats this as an exact dependency.
        if not origins and decision.phase in ('ACTION', 'FINAL'):
            for ref in runtime.lineage.closure(sid, [decision.subject_ref], reverse=True, conn=conn):
                meta = runtime.artifacts.metadata(sid, ref, conn)
                if 'external' in meta.labels.integrity and runtime.artifacts.is_released(sid, ref, conn):
                    origins.append(ref)
        if not origins:
            origins = [decision.subject_ref]
        unique = {}
        for ref in origins:
            whole = runtime.artifacts.ref(runtime.artifacts.metadata(sid, ref, conn))
            unique[(whole.artifact_id, whole.version)] = whole
    return list(unique.values())
