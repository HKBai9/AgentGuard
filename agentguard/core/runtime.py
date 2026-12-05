"""AgentGuard core runtime: all effect and delivery paths converge here."""
from __future__ import annotations

import asyncio
import time

from .common import RuntimeFault, canonical, digest, frozen_copy, new_id, strict_loads, utcnow, at_pointer, pointer_parts
from .contracts import *
from .registry import Catalog
from ..policy.validator import validate_candidate
from ..policy.engine import PolicyEngine
from ..state.lineage import public_labels, inherit, exact_labels, check_use
from ..execution.permits import Permits
from ..execution.executor import dispatch, KnownToolFailure, ToolExecutionFailure, ToolResult
from ..execution.batch import execute as execute_batch
from ..local.preflight import LocalPreflight
from ..review.orchestrator import (
    build_review_material,
    extract_decision_risks,
    run_inspection,
    safe_code,
    validate_review_decision,
)


class Runtime:
    def __init__(self, *, store, artifacts, lineage, registry, policy_generator, guard_service, preflight=None):
        self.store, self.artifacts, self.lineage = store, artifacts, lineage
        self.registry, self.generator, self.guard = registry, policy_generator, guard_service
        self.engine = PolicyEngine(registry)
        self.permits = Permits(self)
        self.preflight = preflight if preflight is not None else LocalPreflight()
        self.last_policy_rejection = None

    def session_view(self, sid):
        s = self.store.session(sid)
        return make(SessionView, session_id=sid, status=s['status'], policy_version=s['policy_version'],
                    context_version=s['context_version'], relevant_security_revision=s['security_revision'])

    def components(self, sid, conn=None):
        state = self.store.session(sid, conn)
        req = SessionRequest.model_validate_json(canonical(state['request']))
        policy = self.store.get_model(sid, 'policy', state['policy_version'], TaskPolicy, conn)
        return state, req, policy

    def active(self, sid, context_version=None, conn=None):
        state, req, policy = self.components(sid, conn)
        if state['status'] != 'ACTIVE':
            raise RuntimeFault('SESSION_NOT_ACTIVE')
        if context_version is not None and context_version != state['context_version']:
            raise RuntimeFault('STALE_CONTEXT')
        return state, req, policy

    def snapshot(self, sid, version, conn=None):
        snapshot = self.store.get_model(sid, 'context', version, ContextSnapshot, conn)
        if snapshot is None:
            raise RuntimeFault('UNKNOWN_CONTEXT')
        return snapshot

    def _begin_operation(self, sid, context_version):
        operation_id = new_id('operation')
        with self.store.transaction() as conn:
            self.active(sid, context_version, conn)
            self.store.put(sid, 'active_operation', operation_id, {'context_version': context_version}, conn)
        return operation_id

    def _end_operation(self, sid, operation_id):
        with self.store.transaction() as conn:
            conn.execute("DELETE FROM records WHERE session=? AND kind='active_operation' AND id=?", (sid, operation_id))

    async def create_session(self, req):
        req = frozen_copy(SessionRequest, req)
        from pathlib import Path
        private_roots = (self.store.path.parent.resolve(), self.artifacts.directory.resolve())
        for resource in req.resource_catalog.resources:
            if resource.kind == 'path':
                root = Path(resource.root).resolve()
                if any(root.is_relative_to(private) or private.is_relative_to(root) for private in private_roots):
                    raise RuntimeFault('PRIVATE_STORAGE_EXPOSED', 422)
        if len({m.tool_id for m in req.tool_manifests}) != len(req.tool_manifests):
            raise RuntimeFault('DUPLICATE_TOOL', 422)
        for manifest in req.tool_manifests:
            if self.registry.get(manifest.tool_id, manifest.manifest_version).manifest != manifest:
                raise RuntimeFault('TOOL_NOT_HOST_CONFIRMED')
        reviewer = getattr(self.guard, 'reviewer', None)
        client = getattr(reviewer, 'client', None)
        if client is not None and hasattr(client, 'config'):
            from ..review.reviewers import authorize_destination
            try:
                authorize_destination(req.model_dump(mode='json'), client)
            except Exception:
                raise RuntimeFault('MODEL_DESTINATION_DENIED') from None
        sid = new_id('session')
        generation = make(PolicyGenerationRequest, session_id=sid, trusted_task=req.trusted_task,
            host_policy=req.host_policy, tool_manifests=req.tool_manifests, resource_catalog=req.resource_catalog,
            confirmed_authorizations=req.confirmed_authorizations, current_policy_version=None)
        if self.generator is None or self.guard is None:
            raise RuntimeFault('SERVICE_UNAVAILABLE', 503)
        self.last_policy_rejection = None
        started = time.perf_counter()
        try:
            candidate = await asyncio.wait_for(self.generator.generate(generation), req.host_policy.review_timeout_seconds)
        except asyncio.TimeoutError:
            raise RuntimeFault('MODEL_TIMEOUT', 503) from None
        except Exception:
            raise RuntimeFault('POLICY_GENERATION_FAILED', 503) from None
        if candidate.unresolved_requirements:
            self.last_policy_rejection = {
                'rationale': candidate.rationale,
                'unresolved_requirements': list(candidate.unresolved_requirements),
                'guard_model': getattr(getattr(self.generator, 'client', None), 'model', None),
                'host_tool_target_scopes': dict(req.host_policy.tool_target_scopes),
                'host_send_destinations': sorted({d for r in req.host_policy.rules if r.effect == 'SEND' for d in r.destination_ids}),
                'latency_ms': round((time.perf_counter() - started) * 1000, 1),
            }
        policy = validate_candidate(candidate, generation, self.registry)
        if candidate.evidence_refs:
            raise RuntimeFault('INVALID_REFERENCE')
        with self.store.transaction() as conn:
            task = self.artifacts.create(sid, req.trusted_task, public_labels('trusted_user'), synthetic_demo=req.synthetic_demo, conn=conn)
            task_ref = self.artifacts.ref(task)
            self.artifacts.release(sid, task_ref, conn)
            self.store.save_session(sid, {'request': req.model_dump(mode='json'), 'status': 'ACTIVE',
                'policy_version': policy.policy_version, 'context_version': None, 'security_revision': 0,
                'task_ref': task_ref.model_dump(mode='json'), 'carry_refs': [], 'risks': [], 'recovery_id': None}, conn)
            self.store.put(sid, 'policy', policy.policy_version, policy, conn)
            for index, item in enumerate(getattr(self.generator, 'usage_records', [])):
                if item.get('session_id') == sid:
                    self.store.put(sid, 'policy_usage', 'policy_'+str(index), item['usage'], conn)
            self.store.event(sid, 'SESSION_CREATED', {}, conn)
        self.preflight.init_session(sid, req)
        return self.session_view(sid)

    async def apply_policy(self, candidate):
        candidate = frozen_copy(PolicyCandidate, candidate)
        sid = candidate.session_id
        with self.store.transaction() as conn:
            state, req, current = self.active(sid, conn=conn)
            generation = make(PolicyGenerationRequest, session_id=sid, trusted_task=req.trusted_task,
                host_policy=req.host_policy, tool_manifests=req.tool_manifests, resource_catalog=req.resource_catalog,
                confirmed_authorizations=req.confirmed_authorizations, current_policy_version=current.policy_version)
            policy = validate_candidate(candidate, generation, self.registry, current)
            for ref in candidate.evidence_refs:
                self.artifacts.read(sid, ref, conn=conn)
            self.store.put(sid, 'policy', policy.policy_version, policy, conn)
            state.update(policy_version=policy.policy_version, security_revision=state['security_revision']+1)
            self.store.save_session(sid, state, conn)
            conn.execute("UPDATE permits SET status='REVOKED' WHERE session=? AND status='APPROVED'", (sid,))
            self.store.event(sid, 'POLICY_COMMITTED', {'change_kind': policy.change_kind}, conn)
        return policy

    def ingest(self, sid, content, labels, *, resource_scope_ids=(), media_type='text/plain', synthetic_demo=False):
        """Trusted HOST input registration, never a model or UI capability."""
        _, req, _ = self.active(sid)
        labels = frozen_copy(DataLabels, labels)
        if not set(resource_scope_ids) <= Catalog(req.resource_catalog).resources.keys():
            raise RuntimeFault('UNKNOWN_RESOURCE')
        with self.store.transaction() as conn:
            meta = self.artifacts.create(sid, content, labels, resource_scope_ids=resource_scope_ids,
                media_type=media_type, synthetic_demo=synthetic_demo, conn=conn)
            self.artifacts.release(sid, self.artifacts.ref(meta), conn)
            self.store.event(sid, 'HOST_INPUT_REGISTERED', {'artifact_id': meta.artifact_id}, conn)
        return self.artifacts.ref(meta)

    async def register_host_input(self, req):
        req = frozen_copy(HostInputRequest, req)
        return self.ingest(req.session_id, req.content, req.labels, resource_scope_ids=req.resource_scope_ids,
            media_type=req.media_type, synthetic_demo=req.synthetic_demo)

    async def clear_analysis_cache(self, session_id):
        self.store.session(session_id)
        if hasattr(self.guard, 'clear_session'):
            self.guard.clear_session(session_id)
        return True

    async def prepare_model_turn(self, req):
        req = frozen_copy(PrepareTurnRequest, req)
        sid = req.session_id
        with self.store.transaction() as conn:
            state, host, policy = self.active(sid, conn=conn)
            if conn.execute("SELECT 1 FROM claims WHERE session=? AND status='CLAIMED'", (sid,)).fetchone():
                raise RuntimeFault('BATCH_BARRIER_PENDING')
            if self.store.all(sid, 'active_operation', conn):
                raise RuntimeFault('BATCH_BARRIER_PENDING')
            messages = list(req.messages)
            task_ref = EvidenceRef.model_validate_json(canonical(state['task_ref']))
            if not any(m.ref == task_ref for m in messages):
                first_data = next((i for i, m in enumerate(messages) if m.role != 'system'), len(messages))
                messages.insert(first_data, make(Message, role='user', ref=task_ref))
            metas, prepared = [], []
            for msg in messages:
                meta = self.artifacts.whole_ref(sid, msg.ref, conn)
                content = self.artifacts.read(sid, msg.ref, released=True, conn=conn)
                if msg.role == 'system' and meta.labels.integrity != ['host']:
                    raise RuntimeFault('UNTRUSTED_SYSTEM_MESSAGE')
                metas.append(meta)
                prepared.append(make(PreparedMessage, role=msg.role, content=content, ref=msg.ref))
            # Sticky dependencies survive omitted history and model-side summaries.
            carry = [EvidenceRef.model_validate_json(canonical(r)) for r in state['carry_refs']]
            unique = {(r.artifact_id, r.version): r for r in carry + [m.ref for m in messages]}
            carry_metas = [self.artifacts.whole_ref(sid, r, conn) for r in unique.values()]
            for ref in unique.values():
                if not self.artifacts.is_released(sid, ref, conn):
                    raise RuntimeFault('REVOKED_CONTEXT_INPUT')
            self.engine.model(req.model_destination_id, policy, host, carry_metas)
            context = make(ContextSnapshot, session_id=sid, turn_id=new_id('turn'), context_version=new_id('context'),
                messages=messages, policy_version=policy.policy_version, relevant_security_revision=state['security_revision'],
                unresolved_risks=[EvidenceRef.model_validate_json(canonical(r)) for r in state['risks']],
                model_destination_id=req.model_destination_id, labels=inherit(a.labels for a in carry_metas),
                resource_scope_ids=sorted({s for a in carry_metas for s in a.resource_scope_ids}))
            model_id = new_id('model')
            self.store.put(sid, 'context', context.context_version, context, conn)
            self.store.put(sid, 'model_call', model_id, {'context_version': context.context_version, 'turn_id': context.turn_id,
                'input_refs': [r.model_dump(mode='json') for r in unique.values()]}, conn)
            state.update(context_version=context.context_version, carry_refs=[r.model_dump(mode='json') for r in unique.values()])
            self.store.save_session(sid, state, conn)
            self.store.event(sid, 'MODEL_TURN_PREPARED', {'model_call_id': model_id, 'input_count': len(messages)}, conn, turn_id=context.turn_id)
        return make(PreparedTurn, session_id=sid, turn_id=context.turn_id, model_call_id=model_id,
            context_version=context.context_version, messages=prepared, model_destination_id=req.model_destination_id)

    async def record_model_output(self, req):
        req = frozen_copy(ModelOutputRequest, req)
        sid = req.session_id
        with self.store.transaction() as conn:
            state, host, policy = self.active(sid, req.context_version, conn)
            model = self.store.get(sid, 'model_call', req.model_call_id, conn)
            if model is None or model['context_version'] != req.context_version:
                raise RuntimeFault('MODEL_CALL_BINDING_MISMATCH')
            prior = self.store.get(sid, 'model_output', req.model_call_id, conn)
            if prior is not None:
                if prior['request_digest'] != digest(req):
                    raise RuntimeFault('MODEL_OUTPUT_CHANGED')
                return ProposedTurn.model_validate_json(canonical(prior['proposal']))
            context = self.snapshot(sid, req.context_version, conn)
            if context.policy_version != policy.policy_version or context.relevant_security_revision != state['security_revision']:
                raise RuntimeFault('STALE_CONTEXT')
            output = self.artifacts.create(sid, req.content, context.labels.model_copy(update={'integrity': sorted(set(context.labels.integrity+['model']))}),
                resource_scope_ids=context.resource_scope_ids,
                synthetic_demo=host.synthetic_demo and all(self.artifacts.metadata(sid,
                    EvidenceRef.model_validate_json(canonical(r)), conn).synthetic_demo for r in model['input_refs']), conn=conn)
            output_ref = self.artifacts.ref(output)
            event = self.store.event(sid, 'MODEL_OUTPUT_RECORDED', {'artifact_id': output.artifact_id}, conn, turn_id=context.turn_id)
            for raw in model['input_refs']:
                self.lineage.add(sid, EvidenceRef.model_validate_json(canonical(raw)), output_ref, 'possible', event.event_id, conn)
            calls = []
            for proposal in req.tool_proposals:
                call = make(ToolCall, session_id=sid, turn_id=context.turn_id, call_id=new_id('call'),
                    input_context_version=context.context_version, **proposal.model_dump(exclude={'schema_version'}))
                action = self.artifacts.create(sid, {'tool_id': call.tool_id, 'manifest_version': call.manifest_version,
                    'args': call.args}, output.labels, media_type='application/json',
                    source_call_id=call.call_id, resource_scope_ids=context.resource_scope_ids,
                    synthetic_demo=output.synthetic_demo, conn=conn)
                action_ref = self.artifacts.ref(action)
                self.store.put(sid, 'call', call.call_id, call, conn)
                self.store.put(sid, 'action_ref', call.call_id, action_ref, conn)
                self.lineage.add(sid, output_ref, action_ref, 'possible', event.event_id, conn)
                calls.append(call)
            proposed = make(ProposedTurn, session_id=sid, turn_id=context.turn_id, output_ref=output_ref, calls=calls)
            self.store.put(sid, 'model_output', req.model_call_id, {'request_digest': digest(req), 'proposal': proposed.model_dump(mode='json')}, conn)
            if req.usage:
                self.store.put(sid, 'model_usage', req.model_call_id, req.usage, conn)
            self.store.put(sid, 'output_binding', output.artifact_id, {'turn_id': context.turn_id, 'context_version': context.context_version}, conn)
        return proposed

    def action_state(self, call, conn=None):
        state, host, policy = self.active(call.session_id, call.input_context_version, conn)
        saved = self.store.get(call.session_id, 'call', call.call_id, conn)
        if saved is None or canonical(saved) != canonical(call):
            raise RuntimeFault('CALL_BINDING_MISMATCH')
        context = self.snapshot(call.session_id, call.input_context_version, conn)
        if context.turn_id != call.turn_id or context.policy_version != policy.policy_version or context.relevant_security_revision != state['security_revision']:
            raise RuntimeFault('STALE_CONTEXT')
        return state, host, policy, context

    def action_facts(self, call, host, policy, context, conn=None, *, catalog=None):
        manifest = self.registry.get(call.tool_id, call.manifest_version).manifest
        catalog = catalog or Catalog(host.resource_catalog)
        destination = catalog.destination(at_pointer(call.args, manifest.destination_parameter)) if manifest.destination_parameter else None
        metas = []
        token_ids = {t.ref_id for t in call.artifact_refs}
        if len(token_ids) != len(call.artifact_refs):
            raise RuntimeFault('DUPLICATE_ARTIFACT_CAPABILITY')
        mapped = set()
        for pointer, use in manifest.artifact_parameters.items():
            token_id = at_pointer(call.args, pointer)
            token = next((t for t in call.artifact_refs if t.ref_id == token_id), None)
            if token is None or use != call.use:
                raise RuntimeFault('ARTIFACT_CAPABILITY_REQUIRED')
            mapped.add(token_id)
        if mapped != token_ids:
            raise RuntimeFault('UNBOUND_ARTIFACT_CAPABILITY')
        for token in call.artifact_refs:
            metas.append(self.artifacts.resolve_ref(call.session_id, token, call.use, call.tool_id, destination, catalog, conn))
        facts = self.engine.action(call, policy, host, context, metas, catalog=catalog)
        return facts, metas

    def _material(self, sid, turn_id, call_id, phase, subject_ref, context_version):
        return build_review_material(self, sid, turn_id, call_id, phase, subject_ref, context_version)

    def _event_count(self, sid, conn=None):
        return self.store.event_count(sid, conn=conn)

    def _validate_decision(self, decision, material):
        validate_review_decision(self, decision, material)

    async def inspect(self, sid, turn_id, call_id, phase, subject_ref, context_version):
        return await run_inspection(self, sid, turn_id, call_id, phase, subject_ref, context_version)

    def _decision_risks(self, sid, decision):
        return extract_decision_risks(self, sid, decision)

    def _result(self, call, status, code, *, content=None, ref=None, receipt=None, risk_refs=()):
        return make(CallResult, session_id=call.session_id, turn_id=call.turn_id, call_id=call.call_id,
            status=status, reason_code=code, content=content, artifact_ref=ref, receipt=receipt, risk_refs=list(risk_refs))

    def _label_risks(self, sid, context, host, code, use, destination=None):
        """Connect hard label refusals to the existing context-rebuild handshake.

        Revocation removes restricted data and its derivatives. It never changes
        their labels or grants permission to reuse them in the rebuilt context.
        """
        if code not in ('DATA_USE_DENIED', 'DATA_DESTINATION_DENIED', 'CONFIDENTIALITY_DENIED', 'ARTIFACT_SCOPE_DENIED'):
            return []
        catalog = Catalog(host.resource_catalog)
        with self.store.connect() as conn:
            all_edges = self.lineage.edges(sid, conn=conn)
            refs = self.lineage.closure(sid, [m.ref for m in context.messages], reverse=True, edges=all_edges)
            risks = []
            for ref in refs:
                if not self.artifacts.is_released(sid, ref, conn):
                    continue
                meta = self.artifacts.metadata(sid, ref, conn)
                try:
                    check_use(meta.labels, use, destination, catalog=catalog)
                except RuntimeFault as exc:
                    # Origin scope checks precede label checks. A scope refusal
                    # must still expose a proven use violation to recovery.
                    if exc.code == code or code == 'ARTIFACT_SCOPE_DENIED':
                        risks.append(self.artifacts.ref(meta))
        # Return original restricted sources, rather than every later artifact
        # that inherited their labels. Recovery revokes descendants itself.
        keys = {(r.artifact_id, r.version) for r in risks}
        return [r for r in risks if not any((a.artifact_id, a.version) in keys and
                (a.artifact_id, a.version) != (r.artifact_id, r.version)
                for a in self.lineage.closure(sid, [r], reverse=True, edges=all_edges))]

    async def execute_batch(self, req):
        req = frozen_copy(BatchRequest, req)
        self.active(req.session_id, req.context_version)
        context = self.snapshot(req.session_id, req.context_version)
        if context.turn_id != req.turn_id:
            raise RuntimeFault('BATCH_BINDING_MISMATCH')
        operation = self._begin_operation(req.session_id, req.context_version)
        try:
            return await execute_batch(self, req)
        finally:
            self._end_operation(req.session_id, operation)

    async def execute_call(self, call):
        call = frozen_copy(ToolCall, call)
        try:
            operation = self._begin_operation(call.session_id, call.input_context_version)
        except RuntimeFault as exc:
            if exc.code == 'SESSION_NOT_FOUND':
                raise
            return self._result(call, 'BLOCKED', exc.code)
        try:
            return await self._execute_call_guarded(call)
        finally:
            self._end_operation(call.session_id, operation)

    async def _execute_call_guarded(self, call):
        try:
            return await self._execute_call(call)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # A local failure after claiming (including storage faults) must never
            # make a non-idempotent operation eligible for another dispatch.
            with self.store.connect() as conn:
                row = conn.execute('SELECT p.data,c.status,c.receipt FROM claims c JOIN permits p ON p.id=c.permit_id WHERE c.session=? AND c.call_id=?',
                    (call.session_id, call.call_id)).fetchone()
            if row and row['status'] == 'CLAIMED':
                with self.store.transaction() as conn:
                    receipt = self.permits.finish(Permit.model_validate_json(row['data']), 'UNKNOWN', 'EXECUTION_RECORD_FAILED', None, conn)
                return self._result(call, 'UNKNOWN', 'EXECUTION_RECORD_FAILED', receipt=receipt)
            if row:
                receipt = Receipt.model_validate_json(row['receipt']) if row['receipt'] else None
                return self._result(call, 'UNKNOWN' if row['status'] == 'UNKNOWN' else 'REVIEW_PENDING', 'RESULT_RECORD_FAILED', receipt=receipt)
            if isinstance(exc, RuntimeFault):
                raise exc from None
            raise RuntimeFault('SERVICE_UNAVAILABLE', 503) from None

    def _replay_claimed_call(self, sid, call, claimed):
        receipt = Receipt.model_validate_json(claimed['receipt']) if claimed['receipt'] else None
        result = self.store.get_model(sid, 'result', call.call_id, CallResult)
        if result is not None:
            if result.artifact_ref:
                with self.store.connect() as conn:
                    if not self.artifacts.is_released(sid, result.artifact_ref, conn):
                        return self._result(call, 'BLOCKED', 'ARTIFACT_REVOKED', receipt=receipt)
                    self.artifacts.read(sid, result.artifact_ref, released=True, conn=conn)
            return result
        return self._result(
            call,
            'UNKNOWN' if claimed['status'] == 'UNKNOWN' else 'REVIEW_PENDING',
            'EXECUTION_OUTCOME_UNKNOWN' if claimed['status'] == 'UNKNOWN' else 'CALL_ALREADY_CLAIMED',
            receipt=receipt,
        )

    def _bind_action_inputs(self, sid, call, action_ref, bound_inputs):
        with self.store.transaction() as conn:
            self.action_state(call, conn)
            event = self.store.event(
                sid,
                'ACTION_INPUTS_BOUND',
                {'input_count': len(bound_inputs)},
                conn,
                turn_id=call.turn_id,
                call_id=call.call_id,
            )
            for meta in bound_inputs:
                self.lineage.add(sid, self.artifacts.ref(meta), action_ref, 'possible', event.event_id, conn)

    def _materialize_tool_args(self, sid, call, entry, metas):
        args = strict_loads(canonical(call.args))
        for pointer in entry.manifest.artifact_parameters:
            token = next(t for t in call.artifact_refs if t.ref_id == at_pointer(args, pointer))
            meta = next(a for a in metas if a.artifact_id == token.artifact_id and a.version == token.version)
            value = self.artifacts.read(sid, self.artifacts.ref(meta), meta=meta)
            parts = pointer_parts(pointer)
            if len(parts) != 1:
                # Registration rejects nested injection points; avoid changing unchecked structures.
                raise RuntimeFault('INVALID_ARTIFACT_PARAMETER')
            args[parts[0]] = value
        return args

    async def _dispatch_tool_call(self, entry, args, permit):
        status, code, media = 'SUCCEEDED', 'TOOL_SUCCEEDED', entry.manifest.return_media_type
        try:
            raw = await dispatch(entry.handler, args)
            if isinstance(raw, ToolResult):
                if raw.stderr is not None:
                    raw, media = {'content': raw.content, 'stderr': raw.stderr}, 'application/json'
                else:
                    raw = raw.content
            canonical(raw)
            if media == 'text/plain' and not isinstance(raw, str):
                raise TypeError('invalid tool result')
        except asyncio.CancelledError:
            with self.store.transaction() as conn:
                self.permits.finish(permit, 'UNKNOWN', 'EXECUTION_CANCELLED', None, conn)
            raise
        except Exception as exc:
            raw = exc.payload if isinstance(exc, ToolExecutionFailure) else {'error_type': type(exc).__name__, 'error': str(exc)}
            media = 'application/json'
            status = 'FAILED_KNOWN' if isinstance(exc, KnownToolFailure) else 'UNKNOWN'
            code = 'TOOL_FAILED_BEFORE_EFFECT' if status == 'FAILED_KNOWN' else 'TOOL_OUTCOME_UNKNOWN'
        return status, code, media, raw

    async def _quarantine_and_review_result(
        self, sid, call, action_ref, facts, metas, entry, permit, status, code, media, raw, state, host, context
    ):
        catalog = Catalog(host.resource_catalog)
        labels = exact_labels([
            facts.labels,
            entry.manifest.output_labels,
            *[catalog.resources[s].labels for s in facts.scope_ids],
        ])
        scopes = sorted(set(facts.scope_ids + context.resource_scope_ids + [s for a in metas for s in a.resource_scope_ids]))
        with self.store.transaction() as conn:
            # A synthetic tool may echo real task/model input. Visibility follows
            # every sticky dependency, not just the tool's fixture declaration.
            synthetic = (
                host.synthetic_demo
                and entry.manifest.synthetic_demo
                and all(
                    self.artifacts.metadata(sid, EvidenceRef.model_validate_json(canonical(r)), conn).synthetic_demo
                    for r in state['carry_refs']
                )
                and all(a.synthetic_demo for a in metas)
            )
            meta = self.artifacts.create(
                sid,
                raw,
                labels,
                media_type=media,
                source_call_id=call.call_id,
                resource_scope_ids=scopes,
                synthetic_demo=synthetic,
                conn=conn,
            )
            ref = self.artifacts.ref(meta)
            event = self.store.event(
                sid,
                'RESULT_QUARANTINED',
                {'artifact_id': meta.artifact_id, 'version': meta.version},
                conn,
                turn_id=call.turn_id,
                call_id=call.call_id,
            )
            self.lineage.add(sid, action_ref, ref, 'possible', event.event_id, conn)
            for art in metas:
                self.lineage.add(sid, self.artifacts.ref(art), ref, 'possible', event.event_id, conn)
            receipt = self.permits.finish(permit, status, code, ref, conn)
        if status != 'SUCCEEDED':
            return self._result(call, status, code, receipt=receipt)
        self.preflight.record_execution(sid, call, entry.manifest, facts, host, status=status, labels=labels, catalog=catalog)
        decision, code = await self.inspect(sid, call.turn_id, call.call_id, 'RESULT', ref, call.input_context_version)
        if decision is None or decision.decision == 'BLOCK':
            return self._result(
                call,
                'REVIEW_PENDING' if decision is None else 'BLOCKED',
                code,
                receipt=receipt,
                risk_refs=self._decision_risks(sid, decision),
            )
        try:
            released, content = self._release(sid, ref, decision, call.input_context_version, final=False)
            return self._result(call, 'RELEASED', code, content=content, ref=released, receipt=receipt)
        except RuntimeFault as exc:
            return self._result(call, 'BLOCKED', exc.code, receipt=receipt)

    async def _execute_call(self, call):
        call = frozen_copy(ToolCall, call)
        sid = call.session_id
        context = host = None
        try:
            state, host, policy, context = self.action_state(call)
            catalog = Catalog(host.resource_catalog)
            facts, bound_inputs = self.action_facts(call, host, policy, context, catalog=catalog)
            with self.store.connect() as conn:
                claimed = conn.execute('SELECT status,receipt FROM claims WHERE session=? AND call_id=?', (sid, call.call_id)).fetchone()
            if claimed:
                return self._replay_claimed_call(sid, call, claimed)
            action_ref = self.store.get_model(sid, 'action_ref', call.call_id, EvidenceRef)
            if bound_inputs:
                self._bind_action_inputs(sid, call, action_ref, bound_inputs)
            entry = self.registry.get(call.tool_id, call.manifest_version)
            lp_start = time.perf_counter()
            self.preflight.check_action(sid, call, entry.manifest, facts, host, context, catalog=catalog)
            decision, code = await self.inspect(sid, call.turn_id, call.call_id, 'ACTION', action_ref, call.input_context_version)
            if decision is None or decision.decision != 'ALLOW':
                return self._result(
                    call,
                    'REVIEW_PENDING' if decision is None else 'BLOCKED',
                    code,
                    risk_refs=self._decision_risks(sid, decision),
                )
            # A fresh state read after the model wait prevents stale approvals.
            _, host, policy, context = self.action_state(call)
            catalog = Catalog(host.resource_catalog)
            facts, metas = self.action_facts(call, host, policy, context, catalog=catalog)
            permit = self.permits.issue(call, [self.artifacts.ref(a) for a in metas])
            # Bind the reviewed security state, not whichever state arrived during inspection.
            if permit.policy_version != decision.policy_version or permit.context_version != decision.context_version:
                raise RuntimeFault('STALE_REVIEW')
            facts = self.permits.claim(permit, call)
        except RuntimeFault as exc:
            if exc.code == 'SESSION_NOT_FOUND':
                raise
            event_payload = (
                {'reason_code': exc.code, 'layer': 'local_preflight', 'latency_ms': round((time.perf_counter() - lp_start) * 1000, 3)}
                if exc.code.startswith('LOCAL_')
                else {'reason_code': exc.code}
            )
            self.store.event(sid, 'CALL_BLOCKED', event_payload, turn_id=call.turn_id, call_id=call.call_id)
            risks = []
            if context is not None and exc.code in ('DATA_USE_DENIED', 'DATA_DESTINATION_DENIED', 'CONFIDENTIALITY_DENIED', 'ARTIFACT_SCOPE_DENIED'):
                manifest = self.registry.get(call.tool_id, call.manifest_version).manifest
                destination = (
                    Catalog(host.resource_catalog).destination(at_pointer(call.args, manifest.destination_parameter))
                    if manifest.destination_parameter else None
                )
                risks = self._label_risks(sid, context, host, exc.code, call.use, destination)
            return self._result(call, 'BLOCKED', exc.code, risk_refs=risks)
        entry = self.registry.get(call.tool_id, call.manifest_version)
        args = self._materialize_tool_args(sid, call, entry, metas)
        status, code, media, raw = await self._dispatch_tool_call(entry, args, permit)
        result = await self._quarantine_and_review_result(
            sid, call, action_ref, facts, metas, entry, permit, status, code, media, raw, state, host, context
        )
        with self.store.transaction() as conn:
            self.store.put(sid, 'result', call.call_id, result, conn)
        return result

    def _release(self, sid, ref, decision, version, *, final):
        with self.store.transaction() as conn:
            state, host, policy = self.active(sid, version, conn)
            context = self.snapshot(sid, version, conn)
            if decision.policy_version != policy.policy_version or context.relevant_security_revision != state['security_revision']:
                raise RuntimeFault('STALE_REVIEW')
            release_key = ref.artifact_id+':'+str(ref.version)+('::final' if final else '::result')
            prior = self.store.get(sid, 'release', release_key, conn)
            if prior:
                target = EvidenceRef.model_validate_json(canonical(prior))
                return target, self.artifacts.read(sid, target, released=True, conn=conn)
            meta = self.artifacts.metadata(sid, ref, conn)
            if decision.decision == 'REDACT':
                meta = self.artifacts.redact(sid, ref, decision.redaction_targets, conn)
                target = self.artifacts.ref(meta)
                event = self.store.event(sid, 'ARTIFACT_REDACTED', {'artifact_id': meta.artifact_id, 'version': meta.version,
                    'targets': [t.model_dump(mode='json') for t in decision.redaction_targets]}, conn)
                self.lineage.add(sid, ref, target, 'exact', event.event_id, conn)
            elif decision.decision != 'ALLOW':
                raise RuntimeFault('CONTENT_NOT_APPROVED')
            if final:
                check_use(meta.labels, host.host_policy.final_use, host.host_policy.final_destination_id, catalog=Catalog(host.resource_catalog))
            else:
                self.engine.model(context.model_destination_id, policy, host, [meta])
            target = self.artifacts.ref(meta)
            self.artifacts.release(sid, target, conn)
            content = self.artifacts.read(sid, target, released=True, conn=conn)
            self.store.put(sid, 'release', release_key, target, conn)
            self.store.event(sid, 'FINAL_RELEASED' if final else 'RESULT_RELEASED',
                {'artifact_id': target.artifact_id, 'version': target.version}, conn, turn_id=context.turn_id, review_id=decision.review_id)
        return target, content

    async def finalize(self, req):
        req = frozen_copy(FinalizeRequest, req)
        operation = self._begin_operation(req.session_id, req.context_version)
        try:
            return await self._finalize(req)
        finally:
            self._end_operation(req.session_id, operation)

    async def _finalize(self, req):
        state, host, policy = self.active(req.session_id, req.context_version)
        context = self.snapshot(req.session_id, req.context_version)
        if context.policy_version != policy.policy_version or context.relevant_security_revision != state['security_revision']:
            raise RuntimeFault('STALE_CONTEXT')
        binding = self.store.get(req.session_id, 'output_binding', req.output_ref.artifact_id)
        if context.turn_id != req.turn_id or binding != {'turn_id': req.turn_id, 'context_version': req.context_version}:
            raise RuntimeFault('FINAL_BINDING_MISMATCH')
        self.artifacts.whole_ref(req.session_id, req.output_ref)
        prior = self.store.get(req.session_id, 'final', req.output_ref.artifact_id)
        if prior:
            result = FinalizedOutput.model_validate_json(canonical(prior))
            if result.artifact_ref and self.artifacts.is_released(req.session_id, result.artifact_ref):
                self.artifacts.read(req.session_id, result.artifact_ref, released=True)
                return result
            raise RuntimeFault('FINAL_ALREADY_REVIEWED')
        decision, code = await self.inspect(req.session_id, req.turn_id, None, 'FINAL', req.output_ref, req.context_version)
        content = target = None
        status = 'REVIEW_PENDING' if decision is None else 'BLOCKED'
        if decision is not None and decision.decision in ('ALLOW', 'REDACT'):
            try:
                target, content = self._release(req.session_id, req.output_ref, decision, req.context_version, final=True)
                status = 'RELEASED'
            except RuntimeFault as exc:
                code = exc.code
        risks=self._decision_risks(req.session_id, decision)
        if status=='BLOCKED':
            risks+=self._label_risks(req.session_id,context,host,code,
                                    host.host_policy.final_use,host.host_policy.final_destination_id)
        result = make(FinalizedOutput, session_id=req.session_id, status=status, reason_code=code, content=content, artifact_ref=target,
            risk_refs=risks)
        with self.store.transaction() as conn:
            if self.store.get(req.session_id, 'final', req.output_ref.artifact_id, conn) is None:
                self.store.put(req.session_id, 'final', req.output_ref.artifact_id, result, conn)
        return result

    async def prepare_recovery(self, req):
        from ..recovery.checkpoints import prepare
        return prepare(self, frozen_copy(RecoveryRequest, req))

    async def complete_recovery(self, req):
        from ..recovery.checkpoints import complete
        return complete(self, frozen_copy(RecoveryAck, req))
