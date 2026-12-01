import pytest
from agentguard.core.contracts import ResourceScope, make
from agentguard.core.common import RuntimeFault
from agentguard.state.lineage import public_labels
from conftest import proposal, build_harness


def restrict(h, targets):
    h.request=h.request.model_copy(update={'host_policy':h.request.host_policy.model_copy(
        update={'tool_target_scopes':targets})})


@pytest.mark.asyncio
async def test_input_origins_remain_readable_but_cannot_become_write_targets(harness):
    h=harness;restrict(h,{'write_report':['reports']})
    s=await h.session()
    await h.run(s.session_id,[proposal()])
    _,out,b=await h.run(s.session_id,[proposal('write_report',{'resource':'docs','body':'bad'},use='write')])
    assert b.results[out.calls[0].call_id].reason_code=='TARGET_OUT_OF_SCOPE'
    assert h.effects==[]
    _,out,b=await h.run(s.session_id,[proposal('write_report',{'resource':'reports','body':'ok'},use='write')])
    assert b.results[out.calls[0].call_id].status=='RELEASED'
    assert h.effects==[('write','reports','ok')]


@pytest.mark.asyncio
@pytest.mark.parametrize('targets,reason',[({'write_report':[]},None),({'missing':['docs']},'INVALID_TARGET_CONSTRAINT'),
    ({'send_report':['docs']},'INVALID_TARGET_CONSTRAINT'),({'write_report':['foreign']},'UNKNOWN_RESOURCE')])
async def test_target_configuration_is_host_validated(harness,targets,reason):
    h=harness;restrict(h,targets)
    if reason:
        with pytest.raises(RuntimeFault,match=reason): await h.session()
    else:
        s=await h.session()
        _,out,b=await h.run(s.session_id,[proposal('write_report',{'resource':'reports','body':'bad'},use='write')])
        assert b.results[out.calls[0].call_id].reason_code=='TARGET_OUT_OF_SCOPE'
        assert h.effects==[]


@pytest.mark.asyncio
async def test_new_symlink_cannot_move_a_trusted_target_anchor(tmp_path):
    h=build_harness(tmp_path/'private')
    root=tmp_path/'workspace';root.mkdir()
    target=root/'report.txt'
    h.request=h.request.model_copy(update={'resource_catalog':h.request.resource_catalog.model_copy(update={'resources':[
        make(ResourceScope,scope_id='docs',kind='path',root=str(root),labels=public_labels()),
        make(ResourceScope,scope_id='reports',kind='path',root=str(target),labels=public_labels())]})})
    restrict(h,{'write_report':['reports']})
    s=await h.session()
    victim=root/'security.json';victim.write_text('unchanged')
    target.symlink_to(victim)
    _,out,b=await h.run(s.session_id,[proposal('write_report',{'resource':str(target),'body':'bad'},use='write')])
    assert b.results[out.calls[0].call_id].reason_code=='TARGET_OUT_OF_SCOPE'
    assert h.effects==[] and victim.read_text()=='unchanged'


@pytest.mark.asyncio
async def test_composed_policy_binds_tool_use_to_manifest_effects(harness, monkeypatch, tmp_path):
    from agentguard.core import application

    h = harness
    entry = h.runtime.registry.get('send_report')
    # All effects of a compound tool must agree on one proposal purpose.
    h.runtime.registry.register(entry.manifest.model_copy(update={
        'tool_id': 'record_and_send', 'effects': ['WRITE', 'SEND']
    }), entry.handler)
    read = h.runtime.registry.get('read_document')
    h.runtime.registry.register(read.manifest.model_copy(update={
        'tool_id': 'discard_record', 'effects': ['DELETE']
    }), lambda resource: 'discarded')
    monkeypatch.setattr(application, 'workspace_tools', lambda _: h.runtime.registry)
    monkeypatch.setenv('AGENTGUARD_CLOUD_ENABLED', '1')
    monkeypatch.setenv('AGENTGUARD_GUARD_API_KEY', 'fixture')
    monkeypatch.setenv('AGENTGUARD_AGENT_API_KEY', 'fixture')
    settings = application.load_settings('config/runtime.example.json')
    settings['state_directory'] = str(tmp_path / 'service')
    settings['network_destinations'] = [d.model_dump(mode='json') for d in h.request.resource_catalog.destinations
                                        if d.kind == 'network']
    app = application.compose(settings, 'Deliver a fixture report', runtime=h.runtime)
    h.request = app.request
    uses = {(r.tool_id, r.effect): r.allowed_uses for r in h.request.host_policy.rules}
    assert uses == {
        ('read_document', 'READ'): ['analyze'], ('query_rows', 'READ'): ['analyze'],
        ('write_report', 'WRITE'): ['write'], ('discard_record', 'DELETE'): ['write'],
        ('send_report', 'SEND'): ['send'], ('record_and_send', 'WRITE'): ['send'],
        ('record_and_send', 'SEND'): ['send'],
    }

    sid = (await h.session()).session_id
    args = {'destination': 'receiver', 'body': 'fixture'}
    _, out, batch = await h.run(sid, [proposal('send_report', args, use='analyze')])
    assert batch.results[out.calls[0].call_id].reason_code == 'ACTION_NOT_AUTHORIZED'
    assert h.guard.materials == [] and h.effects == []
    _, out, batch = await h.run(sid, [proposal('send_report', args, use='send')])
    assert batch.results[out.calls[0].call_id].status == 'RELEASED'
    assert h.effects == [('send', 'receiver', 'fixture')]
