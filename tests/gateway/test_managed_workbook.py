"""A real staged pytest process with a synthetic workbook, isolated database and an inert device."""
import base64
from hashlib import sha256
import io
import json
from pathlib import Path
import time

from openpyxl import Workbook
from openpyxl.workbook.defined_name import DefinedName
import pytest

from conftest import FAKE_TEST_XLSX
from gateway import framework, gates
from gateway.tools import Caller
from gateway.vendor.cex_core.ist_emit.excel_contract import EXECUTION_HEADERS, EXECUTION_SHEET_MARKER

runtime = pytest.importorskip("cell_runtime")
adapter = pytest.importorskip("cell_gateway")
protocol = pytest.importorskip("workbook_protocol")

OWNER = Caller("example",frozenset({"jumphost:run"}))
CASE = '99000000000010101'
OBJECT = 'fixture'
ORIGINAL = 'left:123\r\nright:456\r\n'
METHOD = 'cmd_enable'
FIRST = '20260101-1'
OBSERVATION = {'id':'size@1','minimum':FIRST,'equals':{'bytes':22}}
ROUTE = {'object':OBJECT,'method':METHOD,'id':'read','identity':'reader','segment':None,'channel':'console'}

FIXTURES = """
import pytest
from types import SimpleNamespace

@pytest.fixture
def apv_xlsx():
    return lambda:SimpleNamespace()

@pytest.fixture
def logger():
    return SimpleNamespace()

configer = check_point = db = logger

@pytest.fixture
def fixture():
    return SimpleNamespace()
"""

# This fixture reports the actual worksheet cursor and received call, not an expected command/position.
DRIVER = """
from hashlib import sha256
from types import SimpleNamespace
from workbook_protocol import arguments

EXCEL_FUNCTION_CONTRACT_VERSION = 'ist.excel.runtime'
cursor = {}
def _contract_shape_valid(doc):
    return doc['runtime']['minimum_version'] == 'ist.excel.runtime' and doc['complete']

def managed_environment(request):
    from gateway.agent.managed_provider import Account
    who = {'identity':'reader','segment':None}
    sent = {}
    def send(command, **kwargs):
        if Path('timeout').exists():
            raise TimeoutError('no confirmed send')
        with open("sent.txt","a") as stream:
            stream.write(command + "@" + str(kwargs.get("timeout")) + chr(10))
        sent.update(method='cmd_enable',channel='console',identity=who,timeout=kwargs.get('timeout'),
                    sha256=sha256(command.encode()).hexdigest(),observations=[
                        {'id':'size@1','complete':True,'facts':{'bytes':22}}])
        return 'left:123' + chr(13)+chr(10)+'right:456'+chr(13)+chr(10)
    def restore():
        if Path('stop-after-send').exists():
            raise RuntimeError("synthetic interruption")
    channel = SimpleNamespace(observe=lambda:dict(who),close=lambda:None,cmd_enable=send,last_execution=lambda:sent)
    handle = SimpleNamespace(observe_admin=lambda:dict(identity='operator',segment=None),
        login=lambda ref:channel,release=lambda:None,restore_admin=restore)
    baseline = {'state':'original'}
    def initialize(index,obj,method,args,keywords):
        baseline['state'] = args[0]
        with open('initialization.txt','a') as stream:
            stream.write(baseline['state']+chr(10))
        if Path('fail-initialization').exists():
            raise RuntimeError('interrupted after modifying one scope')
    def restore_state(device,scope,original):
        baseline['state']=original
        Path('restoration.txt').write_text(original)
    recovery=SimpleNamespace(initialization_scopes=lambda index:[('seat','setting')],
        fixture_scopes=lambda name:[],factory_scopes=lambda *a:[],
        permits_recovery=lambda device,scope:scope=='setting',
        read_state=lambda device,scope:baseline['state'],
        restore_state=restore_state,record_change=lambda *_:None,record_restoration=lambda *_:None)
    return SimpleNamespace(recovery=recovery,initialize=initialize,
        permits_initialization=lambda i,obj,method,args,kw: obj=='fixture' and method=='prepare' and args==['setup'],
        initialization_observed=lambda index:baseline['state']=='setup',
        accounts={('fixture','read'):Account(None,'reader','sample',frozenset(['cmd_enable']),'operator','console')},
        devices=SimpleNamespace(exclusive=lambda d:handle),position=lambda device:dict(cursor),
        permits=lambda item,row,obj,method,scope,line:line in ('show values','consume 456'),
        stop_device=lambda name: Path('stopped').touch(), configuration_restored=lambda:baseline['state']=='original')

def test_xlsx(request, factory, logger, configer, check_point, db, workbook):
    wb = load_workbook(workbook)
    entries = {(c['e'], c['f']):c for c in _load_excel_contract()['entries']}
    registers = {}
    for physical,row in enumerate(wb.worksheets[0].values,1):
        if physical <= 3 or not row[4]:
            continue
        if row[0]:
            registers.clear()
            cursor['item'] = row[0]
        cursor.update(row=physical, object=row[4])
        obj,method,value,saved,register = row[4:9]
        _,kw,args = arguments(value,entries[obj,method])
        if register:
            args[0] = args[0].format(registers[register])
        output = getattr(request.getfixturevalue(obj),method)(*args,**kw)
        if saved:
            registers[saved] = output
    # Re-use the gateway's synthetic result database and staged log producer.
    report(request, workbook)
"""

def install(root, preparation=None, *, api=False, segment=None):
    report=FAKE_TEST_XLSX.replace('def test_case(request):','def report(request,workbook):').replace(
        'here = Path(__file__).parent','here = Path(workbook).parent')
    implementation=report+DRIVER
    if api:
        implementation+=API_ENVIRONMENT.replace('SCOPE_VALUE',repr(segment))
    (root/'lib/test_xlsx.py').write_text(implementation)
    (root/'smoke_test/conftest.py').write_text(FIXTURES)
    files = ['lib/test_xlsx.py','smoke_test/conftest.py']
    sources={f:runtime.file_digest(root/f) for f in files}
    entry={'e':OBJECT,'f':METHOD,'source':{'path':files[0]},'status':'enabled',
           'parameter_roles':{'command':'device_cli','context':'execution_context','timeout':'runner_option'},
           'signature':{'parameters':[
               {'name':'command','kind':'positional_only','required':True},
               {'name':'context','kind':'keyword_only','required':True},
               {'name':'timeout','kind':'keyword_only','required':False}]}}
    if api:
        entry['f']='batch_cli'
    base=dict(schema='ist.excel.function-contract',complete=True,entries=[entry],source_hashes=sources,
              runtime=dict(minimum_version='ist.excel.runtime',runner_source=files[0],runner_sha256=sources[files[0]]),
              objects=[{'e':OBJECT,'status':'enabled'}],atlas_snapshot={})
    base['contract_sha256']=runtime.contract_digest(base)
    origin=root/'lib/excel_contract.json'
    origin.write_bytes(runtime.canonical(base))
    doc=runtime.export_contract(root,origin,[OBJECT],gateway_root=Path(framework.__file__).resolve().parents[1])
    if preparation:
        doc['entries'].append(dict(e=OBJECT,f='prepare',status='enabled',source={'path':files[0]},
            signature={'parameters':[{'name':'line','kind':'positional_only','required':True}]}))
    pin=runtime.interface_digest(doc)
    runner=protocol.runner_identity(doc,pin)
    methods=[dict(object=OBJECT,method=e['f'],minimum=FIRST,
                  parameters={p['name']:FIRST for p in e['signature']['parameters']},
                  contexts={'read':FIRST} if e['f']==METHOD else {},
                  observations=[OBSERVATION] if e['f']==METHOD else []) for e in doc['entries']]
    route=ROUTE
    if api:
        route={**ROUTE,'method':'batch_cli','channel':'api','segment':segment}
        methods[0].update(contexts={'read':FIRST},observations=[API_RULE])
    doc['certification']={'execution_contexts':[route],'execution':dict(
        protocol=protocol.PROTOCOL,minimum=FIRST,recovery=FIRST,registers=FIRST,interface_sha256=pin,
        runners={runner['version']:runner['source_sha256']},methods=methods)}
    if preparation:
        doc['certification']['execution'].update(initialization=FIRST,
             initialization_sha256=protocol.initialization_digest(preparation))
    doc['contract_sha256']=runtime.contract_digest(doc)
    path=root/'cell.json'
    path.write_bytes(runtime.canonical(doc))
    return path,pin

def book(pin, *, key='right', context='read',preparation=None):
    data=Workbook()
    sheet=data.active
    sheet.title='Cases'
    sheet.append(['IST_EXCEL_CONTRACT',protocol.PROTOCOL,pin,None,None,'compiler@1','a'*64,FIRST])
    sheet.row_dimensions[1].hidden=True
    sheet.append(list(EXECUTION_HEADERS))
    data.defined_names.add(DefinedName(EXECUTION_SHEET_MARKER,attr_text="'Cases'!$A$2:$I$2"))
    sheet.append([None,None,0,'synthetic'])
    sheet.append([CASE,'P1',2,'read',OBJECT,METHOD,'show values,context=read','raw'])
    sheet.append([None,None,3,'pick',OBJECT,'table_cell',
                  '{},where 1='+key+',column=2,columns=2,format=key_value,header=0,row=0,separator=:','value','raw'])
    sheet.append([None,None,4,'use',OBJECT,METHOD,'consume {},context='+context+',timeout=120',None,'value'])
    details=data.create_sheet('执行要求')
    details.append(protocol.HEADER)
    for call in preparation or []:
        details.append(['工作簿初始化','0',call[0],call[1],None,'0',None,
                        protocol.initialization_digest([call]),json.dumps(call[2:])])
    details.append([CASE,'4',OBJECT,METHOD,'read','0'])
    details.append([CASE,'5',OBJECT,'table_cell',None,'0'])
    details.append([CASE,'6',OBJECT,METHOD,context,'0','ref','b'*64,json.dumps(OBSERVATION)])
    out=io.BytesIO()
    data.save(out)
    return out.getvalue()

def submit(fake_env, data, number=1):
    original=fake_env['gateway']
    private=adapter.private_gateway(original,framework,gates,fake_env['apv']/'cell.json')
    gw=adapter.Gateway(original,private)
    lease=gw.call(OWNER,'lease_acquire',{})
    args=dict(xlsx_b64=base64.b64encode(data).decode(), lease_id=lease['lease_id'], token=lease['token'],
              request_id='sample'+str(number),dispatch_sequence=number,sequence_scope='checks')
    return gw,gw.call(OWNER,adapter.SUBMIT_TOOL,args),args

def finish(gw,reply):
    assert reply['ok'],reply
    query={'task_id':reply['task_id']}
    deadline=time.monotonic()+90
    while time.monotonic()<deadline:
        status=gw.call(OWNER,'case_status',query)
        if status.get('state') in ('done','lost'):
            return gw.call(OWNER,'case_results',query),status
        time.sleep(0.1)
    pytest.fail('worker did not finish')

def test_staged_execution_recomputes_source_and_reattaches_after_restart(fake_env):
    root=fake_env['apv']
    path,pin=install(root)
    data=book(pin)
    gw,reply,args=submit(fake_env,data)
    result,status=finish(gw,reply)
    assert status['rc']==0,status
    assert result['complete'],result
    row=result['cases'][0]
    receipt=row['execution_receipt']
    assert row['sessions']['4']==ORIGINAL
    assert receipt['sha256']==sha256(data).hexdigest()
    assert receipt['runner']['task_id']==reply['task_id']
    assert receipt['request_id']==args['request_id']
    assert [step['row'] for step in receipt['rows']]==[4,6]
    current=receipt['rows'][1]
    assert current['timeout']==120 and current['executed_sha256']==sha256(b'consume 456').hexdigest()
    assert current['input']['source_sha256']==sha256(ORIGINAL.encode()).hexdigest()
    assert current['observations'][0]['facts']=={'bytes':22}
    from gateway.tools import load_gateway
    fresh=load_gateway(fake_env['config'])
    restarted=adapter.Gateway(fresh,adapter.private_gateway(fresh,framework,gates,path))
    assert restarted.call(OWNER,'case_results',dict(task_id=reply['task_id']))==result
    assert not restarted.call(OWNER,adapter.SUBMIT_TOOL,args)['ok']
    assert (root/'sent.txt').read_text().splitlines()==['show values@None','consume 456@120']

def test_staged_interruption_keeps_partial_facts_but_no_receipt(fake_env):
    root=fake_env['apv']
    _,pin=install(root)
    (root/'stop-after-send').touch()
    gw,reply,args=submit(fake_env,book(pin))
    result,status=finish(gw,reply)
    assert status['rc']!=0
    assert (root/'stopped').is_file()
    progress=result['execution_progress']
    assert progress['task_id']==reply['task_id'] and progress['request_id']==args['request_id']
    step,=progress['rows']
    assert step['row']==4 and step['item']==CASE and 'restored_sha256' not in step
    assert step['sent_sha256'] and step['executed_sha256']==sha256(b'show values').hexdigest()
    assert not result['complete']
    assert all('execution_receipt' not in c for c in result.get('cases',[]))
    other=Caller('other',OWNER.scopes)
    assert 'execution_progress' not in gw.call(other,'case_results',dict(task_id=reply['task_id']))

def test_other_route_is_rejected_before_a_worker_starts(fake_env):
    root=fake_env['apv']
    _,pin=install(root)
    _,reply,_=submit(fake_env,book(pin,context='wrong'))
    assert not reply['ok'] and 'task_id' not in reply and not (root/'sent.txt').exists()


@pytest.mark.parametrize("interrupted",[False,True])
def test_authorized_initialization_runs_once_and_restores_even_before_the_first_case(fake_env,interrupted):
    root=fake_env['apv']
    preparation=[[OBJECT,'prepare',['setup'],{}]]
    _,pin=install(root,preparation)
    if interrupted:
        (root/'fail-initialization').touch()
    gw,reply,args=submit(fake_env,book(pin,preparation=preparation))
    result,status=finish(gw,reply)
    assert (root/'initialization.txt').read_text().splitlines()==['setup']
    assert (root/'restoration.txt').read_text()=='original'
    assert not gw.call(OWNER,adapter.SUBMIT_TOOL,args)['ok']
    if interrupted:
        assert status['rc']!=0 and not (root/'sent.txt').exists()
        assert not result['complete']
        assert gw.original.state.managed_execution(reply['task_id'])['receipt'] is None
    else:
        assert status['rc']==0,status
        receipt=result['cases'][0]['execution_receipt']
        assert receipt['runner']['initialization_sha256']==protocol.initialization_digest(preparation)


def test_unregistered_initialization_and_destructive_initializer_are_blocked_before_staging(fake_env):
    root=fake_env['apv']
    preparation=[[OBJECT,'prepare',['clear config all'],{}]]
    _,pin=install(root,preparation)
    for n,calls in enumerate((None,[[OBJECT,'prepare',['other'],{}]],preparation),1):
        _,reply,_=submit(fake_env,book(pin,preparation=calls),n)
        assert not reply['ok'] and 'task_id' not in reply
    assert not (root/'sent.txt').exists() and not (root/'initialization.txt').exists()


def test_unobserved_send_still_records_recovery_without_counting_execution(fake_env):
    root=fake_env['apv']
    _,pin=install(root)
    (root/'timeout').touch()
    gw,reply,_=submit(fake_env,book(pin))
    result,status=finish(gw,reply)
    assert status['rc']!=0 and not result['complete']
    row,=result['execution_progress']['rows']
    assert row['started_sha256'] and row['restored_sha256']
    assert 'sent_sha256' not in row and 'executed_sha256' not in row
    assert not (root/'sent.txt').exists()


def test_entire_managed_source_set_is_required_and_rechecked_before_launch(fake_env):
    root=fake_env['apv']
    path,pin=install(root)
    doc=json.loads(path.read_bytes())
    key=runtime.GATEWAY_PREFIX + 'gateway/agent/managed_job.py'
    assert doc['source_hashes'][key] == runtime.file_digest(
        Path(framework.__file__).resolve().parent/'agent/managed_job.py')
    original=fake_env['gateway']
    gw=adapter.Gateway(original,adapter.private_gateway(original,framework,gates,path))
    assert adapter.route_identity(gw.private,adapter.SUBMIT_TOOL)['bindings']
    del doc['source_hashes'][key]
    doc['contract_sha256']=runtime.contract_digest(doc)
    path.write_bytes(runtime.canonical(doc))
    assert adapter.route_identity(gw.private,adapter.SUBMIT_TOOL) is None
    lease=gw.call(OWNER,'lease_acquire',{})
    response=gw.call(OWNER,adapter.SUBMIT_TOOL,dict(xlsx_b64=base64.b64encode(book(pin)).decode(),
        lease_id=lease['lease_id'],token=lease['token'],request_id='changed',sequence_scope='sample',dispatch_sequence=1))
    assert not response['ok'] and 'task_id' not in response
    assert not (root/'sent.txt').exists()


def test_lease_replacement_or_duplicate_claim_cannot_start_a_task(fake_env):
    from gateway.state import JournalError
    state=fake_env['gateway'].state
    lease=state.acquire(OWNER.subject)
    for index in (1,2):
        name='e'+str(index)
        request='request'+str(index)
        state.reserve_request(request,OWNER.subject,'a'*64,None,module='cases',dispatch_sequence=index,sequence_scope='one')
        state.record_task(task_id=name,request_id=request,module='cases',holder=OWNER.subject,
            lease_id=lease['lease_id'],token=lease['token'],autoid=CASE,case_ids=[CASE],
            xlsx_sha256='a'*64,build='test',staging_dir=str(fake_env['apv']),deliver_epoch=1,created_at=1,
            managed_execution={'contract':'b'*64,'requirements':{CASE:[{'row':1}]}})
    state.begin_managed('e1','b'*64,'a'*64,fake_env['apv'])
    with pytest.raises(JournalError):
        state.begin_managed('e1','b'*64,'a'*64,fake_env['apv'])
    assert not state.finish_managed('e1','e'*64)
    state.expire_now_for_tests()
    state.acquire(OWNER.subject)
    assert not state.managed_active('e1')
    with pytest.raises(JournalError):
        state.begin_managed('e2','b'*64,'a'*64,fake_env['apv'])


API_RULE = dict(id='transport@1', minimum=FIRST,
                equals=dict(api_ok=True,command_ok=True,business_ok=True))

API_ENVIRONMENT = """
def managed_environment(request):
    from gateway.agent.managed_provider import Account
    from gateway.agent.verified_api import ApiReply
    scope = SCOPE_VALUE
    def post_once(path, *, body, correlation):
        with open('rest.txt','a') as stream:
            stream.write(path+chr(10))
        return ApiReply(correlation,'reader',scope,sha256(body['command'].encode()).hexdigest(),
                        200,True,False,'fixture response')
    channel=SimpleNamespace(observe=lambda:dict(segment=scope,identity='reader'),close=lambda:None,
                            authorize_batch=lambda b:b['segment']==scope,post_once=post_once)
    handle=SimpleNamespace(observe_admin=lambda:dict(segment=None,identity='operator'),
        login=lambda ref:channel,release=lambda:None,restore_admin=lambda:None)
    return SimpleNamespace(accounts={('fixture','read'):Account(scope,'reader','example',
                           frozenset(['batch_cli']),'operator','api')},
        devices=SimpleNamespace(exclusive=lambda device:handle),position=lambda device:dict(cursor),
        permits=lambda item,row,obj,method,context,command:method=='batch_cli' and command=='show values',
        record_api=lambda outcome:outcome['command_ok'] and outcome['business_ok'] is False,
        rest_codec=SimpleNamespace(encode=lambda line:{'command':line},observe=lambda response,**_:response),
        stop_device=lambda *_:None,configuration_restored=lambda:True)
"""


@pytest.mark.parametrize("segment",[None,'partition'])
def test_staged_api_uses_the_host_transport_and_distinguishes_a_business_failure(fake_env,segment):
    from openpyxl import load_workbook
    root=fake_env['apv']
    _,pin=install(root,api=True,segment=segment)
    wb=load_workbook(io.BytesIO(book(pin)))
    ws,requirements=wb.worksheets
    ws.delete_rows(5,2)
    ws['F4']='batch_cli'
    ws['H4']=None
    requirements.delete_rows(3,2)
    requirements['D2']='batch_cli'
    requirements['G2']='ref'
    requirements['H2']='b'*64
    requirements['I2']=json.dumps(API_RULE)
    out=io.BytesIO()
    wb.save(out)
    gw,reply,_=submit(fake_env,out.getvalue())
    result,status=finish(gw,reply)
    assert status['rc']==0,status
    assert result['complete']
    row,=result['cases'][0]['execution_receipt']['rows']
    assert row['executing']=={'identity':'reader','segment':segment}
    assert row['channel']=='api'
    observation,=row['observations']
    assert observation['facts']=={'api_ok':True,'command_ok':True,'business_ok':False}
    assert (root/'rest.txt').read_text().splitlines()==['/rest/apv/batch_cli']
    assert not (root/'sent.txt').exists()
