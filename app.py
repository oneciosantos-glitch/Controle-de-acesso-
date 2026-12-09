import os, time, csv, io, tempfile, json
from pathlib import Path
from datetime import date, timedelta
import streamlit as st
from core import Store, KINDS, ROLES

st.set_page_config(page_title='Controle de Ausências',page_icon='📋',layout='wide')
BASE=Path(__file__).resolve().parent
DATA=Path(os.environ.get('AUSENCIAS_DATA_DIR',str(BASE/'dados')))
DATA.mkdir(parents=True,exist_ok=True)
db=Store(DATA/'ausencias.sqlite3')
initial=BASE/'funcionarios_iniciais.json'
if initial.exists():
    db.seed_employees(json.loads(initial.read_text(encoding='utf-8')))
st.title('📋 Controle de Ausências')

def fail(e): st.error(str(e))
def csv_bytes(rows):
    out=io.StringIO(newline='')
    if rows:
        w=csv.DictWriter(out,fieldnames=list(rows[0]),delimiter=';'); w.writeheader()
        for r in rows:
            clean={k: ('\''+str(v) if str(v or '').lstrip().startswith(('=','+','-','@')) else (v if v is not None else '')) for k,v in r.items()}
            w.writerow(clean)
    return out.getvalue().encode('utf-8-sig')

# A link session is handled before setup/login; it never enters the admin app.
link_token=st.query_params.get('loja','')
if link_token:
    try:
        ctx=db.link_context(link_token)
        employees=db.link_employees(link_token)
    except ValueError as e:
        fail(e); st.stop()
    st.subheader('Lançamento de ausência — '+ctx['sector'])
    st.caption('Acesso exclusivo para lançar ocorrências desta loja. Sem acesso a registros anteriores, documentos ou administração.')
    st.warning('Este link é uma chave de acesso. Não encaminhe a pessoas não autorizadas. Seu nome será registrado, mas não equivale a login autenticado.')
    if not employees:
        st.info('Nenhum funcionário ativo nesta loja. Procure o administrador.'); st.stop()
    labels={e['id']:f"{e['code']} — {e['name']}" for e in employees}
    with st.form('store_link_absence',clear_on_submit=True):
        reporter=st.text_input('Seu nome (responsável pelo lançamento)',max_chars=120)
        eid=st.selectbox('Funcionário',list(labels),format_func=labels.get)
        a,b=st.columns(2)
        start=a.date_input('Primeiro dia da ausência',date.today())
        end=b.date_input('Último dia da ausência',date.today())
        kind=st.selectbox('Tipo de ausência',KINDS)
        note=st.text_area('Observação administrativa — não informe CID ou diagnóstico',max_chars=1700)
        f=st.file_uploader('Atestado/comprovante opcional (até 10 MB)',type=['pdf','jpg','jpeg','png'])
        if st.form_submit_button('Enviar ausência',type='primary'):
            try:
                aid=db.add_via_link(link_token,eid,start,end,kind,reporter,note,f.name if f else None,f.getvalue() if f else None)
                st.success(f'Ausência nº {aid} registrada. Aguardando conferência do RH.')
            except ValueError as e: fail(e)
    st.stop()

if not db.has_users():
    setup=os.environ.get('AUSENCIAS_SETUP_KEY','')
    st.info('Os funcionários da lista enviada já foram carregados. Crie seu administrador para acessar. Faça esta configuração no próprio computador antes de liberar o acesso à equipe.')
    with st.form('setup'):
        name=st.text_input('Seu nome'); login=st.text_input('Login do administrador')
        password=st.text_input('Senha (mínimo 12 caracteres)',type='password')
        confirm=st.text_input('Confirme a senha',type='password')
        key=st.text_input('Chave de instalação, se configurada',type='password') if setup else ''
        if st.form_submit_button('Criar administrador'):
            try:
                if setup and key!=setup: raise ValueError('Chave de instalação incorreta.')
                if password!=confirm: raise ValueError('As senhas não coincidem.')
                db.create_user(None,name,login,password,'Administrador'); st.success('Administrador criado. Entre com seu login.'); st.rerun()
            except ValueError as e: fail(e)
    st.stop()

if 'uid' not in st.session_state:
    with st.form('login'):
        login=st.text_input('Login'); password=st.text_input('Senha',type='password')
        if st.form_submit_button('Entrar'):
            if time.time()<st.session_state.get('retry_at',0): st.warning('Aguarde alguns segundos antes de tentar novamente.')
            else:
                uid=db.authenticate(login,password)
                if uid: st.session_state.uid=uid; st.session_state.auth_revision=db.user(uid)['revision']; st.session_state.auth_epoch=db.session_epoch(); st.session_state.last_seen=time.time(); st.rerun()
                else: st.session_state.retry_at=time.time()+5; st.error('Login ou senha inválidos.')
    st.caption('Dados de saúde são sensíveis. Use apenas seu próprio acesso.')
    st.stop()

if time.time()-st.session_state.get('last_seen',0)>1800:
    st.session_state.clear(); st.warning('Sessão expirada por inatividade.'); st.rerun()
st.session_state.last_seen=time.time()
try: user=db.user(st.session_state.uid)
except ValueError:
    st.session_state.clear(); st.rerun()
if st.session_state.get('auth_revision')!=user['revision'] or st.session_state.get('auth_epoch')!=db.session_epoch():
    st.session_state.clear(); st.warning('Seu cadastro, senha ou banco de dados mudou. Entre novamente.'); st.stop()
uid=user['id']
st.sidebar.write(user['name']); st.sidebar.caption(user['role']+(' • '+user['sector'] if user['sector'] else ''))
if st.sidebar.button('Sair'):
    st.session_state.clear(); st.rerun()
manager=user['role'] in ['Administrador','RH']
menus=['Painel','Lançar ausência','Registros e relatórios']
if manager: menus+=['Funcionários','Conferência RH','Editar / excluir lançamentos']
if user['role']=='Administrador': menus+=['Usuários','Links das lojas','Auditoria e backup']
menus+=['Minha senha']
page=st.sidebar.radio('Menu',menus)
st.sidebar.caption('Atestados: consulta dos anexos restrita ao RH e administrador.')
records=db.absences(uid)

if page=='Painel':
    today=date.today().isoformat()
    pending=[r for r in records if r['situacao']=='Pendente']
    ongoing=[r for r in records if r['inicio']<=today<=r['fim'] and r['situacao']!='Cancelada']
    a,b,c=st.columns(3)
    a.metric('Registros visíveis',len(records)); b.metric('Aguardando conferência',len(pending)); c.metric('Ausências registradas para hoje',len(ongoing))
    st.subheader('Ausências de hoje'); st.dataframe(ongoing,width='stretch',hide_index=True)
    st.caption('O painel mostra somente ocorrências lançadas, não detecta faltas automaticamente. Datas inicial e final contam como dias corridos, inclusive fins de semana.')

elif page=='Lançar ausência':
    employees=db.employees(uid)
    if not employees: st.info('Nenhum funcionário ativo disponível. Peça ao RH para cadastrar os funcionários e conferir o setor do seu acesso.'); st.stop()
    labels={e['id']:f"{e['code']} — {e['name']} ({e['sector']})" for e in employees}
    st.info('Registre quando identificar a ausência. A classificação será conferida pelo RH. Não informe diagnóstico ou CID nas observações.')
    with st.form('absence',clear_on_submit=True):
        eid=st.selectbox('Funcionário',list(labels),format_func=labels.get)
        a,b=st.columns(2); start=a.date_input('Primeiro dia',date.today()); end=b.date_input('Último dia',date.today())
        kind=st.selectbox('Tipo de ausência',KINDS)
        note=st.text_area('Observações administrativas',max_chars=2000)
        f=st.file_uploader('Atestado ou comprovante (opcional, até 10 MB)',type=['pdf','png','jpg','jpeg'])
        if st.form_submit_button('Registrar ausência',type='primary'):
            try:
                aid=db.add_absence(uid,eid,start,end,kind,note,f.name if f else None,f.getvalue() if f else None)
                st.success(f'Registro nº {aid} salvo. Situação: Pendente. Veja em Registros e relatórios.')
            except ValueError as e: fail(e)

elif page=='Registros e relatórios':
    a,b=st.columns(2)
    start=a.date_input('Período inicial',date.today().replace(day=1)); end=b.date_input('Período final',date.today())
    kinds=st.multiselect('Tipos',KINDS)
    statuses=st.multiselect('Situação',['Pendente','Justificada','Não justificada','Cancelada'])
    sectors=st.multiselect('Setores',sorted(set(r['setor'] for r in records)))
    search=st.text_input('Buscar nome ou matrícula').strip().casefold()
    if end<start: st.error('Período inválido.'); st.stop()
    filtered=[r for r in records if r['inicio']<=str(end) and r['fim']>=str(start) and (not kinds or r['tipo'] in kinds) and (not statuses or r['situacao'] in statuses) and (not sectors or r['setor'] in sectors) and (not search or search in (r['funcionario']+' '+r['matricula']).casefold())]
    export=[]
    for r in filtered:
        x=dict(r); x['dias_corridos_no_periodo']=(min(date.fromisoformat(r['fim']),end)-max(date.fromisoformat(r['inicio']),start)).days+1; export.append(x)
    st.dataframe(export,width='stretch',hide_index=True)
    st.caption('O filtro inclui ocorrências que cruzam o período. Dias corridos não equivalem a dias de trabalho ou desconto salarial; registros cancelados não devem compor totais de ausência.')
    st.download_button('Baixar relatório CSV (abre no Excel)',csv_bytes(export),'relatorio_ausencias.csv','text/csv',disabled=not export)

elif page=='Editar / excluir lançamentos':
    st.subheader('Editar / excluir lançamentos')
    flash=st.session_state.pop('management_success',None)
    if flash: st.success(flash)
    search=st.text_input('Buscar funcionário, matrícula, loja ou número do registro').strip().casefold()
    found=[r for r in records if not search or search in f"{r['id']} {r['funcionario']} {r['matricula']} {r['setor']}".casefold()]
    st.dataframe(found,width='stretch',hide_index=True)
    if not found:
        st.info('Nenhum lançamento encontrado.'); st.stop()
    labels={r['id']:f"#{r['id']} — {r['funcionario']} — {r['setor']} — {r['inicio']} ({r['situacao']})" for r in found}
    aid=st.selectbox('Selecione o lançamento',list(labels),format_func=labels.get)
    try: old=db.absence_for_edit(uid,aid)
    except ValueError as e: fail(e); st.stop()
    # Keep the version that was loaded with the form, not the latest database version.
    if st.session_state.get('edit_selected_id')!=aid or st.session_state.get('reload_edit',False):
        st.session_state.edit_selected_id=aid
        st.session_state.edit_loaded=dict(old)
        st.session_state.reload_edit=False
        st.session_state.edit_generation=st.session_state.get('edit_generation',0)+1
    loaded=st.session_state.edit_loaded
    if st.button('Atualizar dados do lançamento'):
        st.session_state.reload_edit=True; st.rerun()
    st.caption('Edição disponível para administrador e RH. Excluir definitivamente: somente administrador. Quem usa o link de loja continua sem acesso a esta tela.')
    if loaded['status']!='Cancelada':
        employees=db.employees(uid,False)
        names={e['id']:f"{e['code']} — {e['name']} ({e['sector']})" for e in employees}
        st.warning('Ao salvar uma edição, o registro volta para Pendente e precisa de nova conferência do RH. O autor e a data do lançamento original são preservados.')
        with st.form(f"edit_absence_{aid}_{st.session_state.edit_generation}"):
            eid=st.selectbox('Funcionário',list(names),index=list(names).index(loaded['employee']),format_func=names.get)
            a,b=st.columns(2)
            start=a.date_input('Primeiro dia',date.fromisoformat(loaded['start']))
            end=b.date_input('Último dia',date.fromisoformat(loaded['end']))
            kind=st.selectbox('Tipo de ausência',KINDS,index=KINDS.index(loaded['kind']))
            note=st.text_area('Observações administrativas',value=loaded['note'],max_chars=2000)
            st.caption('Anexo atual: '+(loaded['attachment_name'] or 'Nenhum'))
            action=st.selectbox('O que fazer com o anexo?',['Manter','Remover','Substituir'])
            f=st.file_uploader('Novo comprovante (usado somente ao escolher Substituir)',type=['pdf','jpg','jpeg','png'])
            reason=st.text_area('Motivo da edição (obrigatório)',max_chars=500)
            if st.form_submit_button('Salvar edição',type='primary'):
                try:
                    db.edit_absence(uid,aid,loaded['revision'],eid,start,end,kind,note,reason,action,f.name if f else None,f.getvalue() if f else None)
                    st.session_state.management_success=f'Lançamento #{aid} atualizado e enviado para nova conferência.'
                    st.session_state.reload_edit=True; st.rerun()
                except ValueError as e: fail(e)
    else:
        st.info('Registro cancelado: edição bloqueada. O administrador pode excluir; para lançar novamente, use Lançar ausência.')
    if user['role']=='Administrador':
        st.divider()
        st.subheader('Excluir definitivamente')
        st.warning('A exclusão remove o lançamento e o anexo do banco atual. Não pode ser desfeita pela tela. A auditoria mantém o número do registro, responsável e motivo; backups e arquivos já baixados não são apagados. Para apenas invalidar, use Cancelada na conferência RH.')
        with st.form(f'delete_absence_{aid}'):
            reason=st.text_area('Motivo da exclusão (obrigatório)',max_chars=500)
            confirm=st.text_input(f'Digite {aid} para confirmar a exclusão deste registro')
            check=st.checkbox('Confirmo a exclusão definitiva do lançamento selecionado')
            if st.form_submit_button('Excluir lançamento'):
                try:
                    if not check or confirm.strip()!=str(aid): raise ValueError('Marque a confirmação e digite o número correto do registro.')
                    db.delete_absence(uid,aid,loaded['revision'],reason)
                    st.session_state.pop('edit_selected_id',None)
                    st.session_state.management_success=f'Lançamento #{aid} excluído.'
                    st.rerun()
                except ValueError as e: fail(e)

elif page=='Funcionários':
    with st.form('employee',clear_on_submit=True):
        code=st.text_input('Matrícula'); name=st.text_input('Nome completo'); sector=st.text_input('Setor (use o mesmo nome do setor do encarregado)')
        if st.form_submit_button('Cadastrar funcionário'):
            try: db.add_employee(uid,code,name,sector); st.success('Funcionário cadastrado.')
            except ValueError as e: fail(e)
    st.subheader('Editar funcionários cadastrados')
    flash=st.session_state.pop('employee_edit_success',None)
    if flash: st.success(flash)
    employees=db.employees(uid,False)
    st.caption(f"{len(employees)} funcionários cadastrados • {len({e['sector'] for e in employees})} lojas/setores.")
    search=st.text_input('Buscar funcionário por nome, matrícula ou loja').strip().casefold()
    found=[e for e in employees if not search or search in f"{e['code']} {e['name']} {e['sector']}".casefold()]
    display=[{'id':e['id'],'matricula':e['code'],'nome':e['name'],'loja':e['sector'],'ativo':bool(e['active'])} for e in found]
    st.dataframe(display,width='stretch',hide_index=True)
    if found:
        labels={e['id']:f"{e['code']} — {e['name']} ({e['sector']})" for e in found}
        eid=st.selectbox('Funcionário para editar',list(labels),format_func=labels.get)
        current=db.employee_for_edit(uid,eid)
        if st.session_state.get('employee_edit_id')!=eid or st.session_state.get('employee_edit_reload',False):
            st.session_state.employee_edit_id=eid
            st.session_state.employee_edit_loaded=dict(current)
            st.session_state.employee_edit_reload=False
            st.session_state.employee_edit_generation=st.session_state.get('employee_edit_generation',0)+1
        loaded=st.session_state.employee_edit_loaded
        if st.button('Atualizar dados do funcionário'):
            st.session_state.employee_edit_reload=True; st.rerun()
        st.info('Ao mudar a loja, o funcionário passa a aparecer na lista do encarregado da nova loja. As ausências anteriores continuam associadas à loja em que foram registradas. Nome e matrícula exibidos nos relatórios acompanham o cadastro atual.')
        st.caption('Inativar mantém o cadastro e o histórico, mas impede novos lançamentos. Não é necessário excluir e cadastrar novamente.')
        with st.form(f"edit_employee_{eid}_{st.session_state.employee_edit_generation}"):
            code=st.text_input('Matrícula do funcionário',value=loaded['code'],max_chars=120)
            name=st.text_input('Nome do funcionário',value=loaded['name'],max_chars=160)
            stores=sorted({e['sector'] for e in employees}|{loaded['sector']})
            choice=st.selectbox('Loja / setor do funcionário',stores+['Cadastrar nova loja/setor'],index=stores.index(loaded['sector']))
            other=st.text_input('Nome da nova loja/setor (somente se escolher cadastrar nova)',max_chars=160)
            active=st.checkbox('Funcionário ativo',value=bool(loaded['active']))
            reason=st.text_area('Motivo da edição do funcionário',max_chars=500)
            if st.form_submit_button('Salvar alterações do funcionário',type='primary'):
                try:
                    sector=other if choice=='Cadastrar nova loja/setor' else choice
                    db.update_employee(uid,eid,loaded['revision'],code,name,sector,active,reason)
                    st.session_state.employee_edit_success='Funcionário atualizado. Histórico de ausências preservado.'
                    st.session_state.employee_edit_reload=True
                    st.rerun()
                except ValueError as e: fail(e)
    else:
        st.info('Nenhum funcionário encontrado para o filtro informado.')

elif page=='Conferência RH':
    options=[r for r in records if r['situacao']!='Cancelada']
    only=st.checkbox('Mostrar somente pendentes',True)
    if only: options=[r for r in options if r['situacao']=='Pendente']
    if not options: st.info('Nenhum registro para conferir.'); st.stop()
    labels={r['id']:f"#{r['id']} — {r['funcionario']} — {r['inicio']} — {r['tipo']} ({r['situacao']})" for r in options}
    aid=st.selectbox('Registro',list(labels),format_func=labels.get)
    r=next(r for r in options if r['id']==aid)
    st.write(r)
    if r['anexo']:
        if st.checkbox('Preparar comprovante para download',key=f'anexo_{aid}'):
            try:
                name,data=db.attachment(uid,aid)
                mime='application/pdf' if name.lower().endswith('.pdf') else ('image/png' if name.lower().endswith('.png') else 'image/jpeg')
                st.download_button('Baixar comprovante',data,name,mime)
            except ValueError as e: fail(e)
    with st.form('review'):
        status=st.selectbox('Resultado',['Justificada','Não justificada','Cancelada'])
        note=st.text_area('Parecer / motivo (obrigatório)',max_chars=2000)
        st.caption('Cancelamento mantém o histórico. Para corrigir dados, use Editar / excluir lançamentos. O envio de atestado não justifica automaticamente a ausência.')
        if st.form_submit_button('Salvar conferência'):
            try: db.review(uid,aid,status,note); st.rerun()
            except ValueError as e: fail(e)

elif page=='Usuários':
    with st.form('new_user',clear_on_submit=True):
        name=st.text_input('Nome'); login=st.text_input('Login'); password=st.text_input('Senha inicial (12 caracteres ou mais)',type='password')
        role=st.selectbox('Perfil',ROLES)
        stores=sorted({e['sector'] for e in db.employees(uid,False)})
        sector=st.selectbox('Loja / setor do encarregado',stores) if stores else st.text_input('Loja / setor do encarregado')
        if st.form_submit_button('Criar usuário'):
            try: db.create_user(uid,name,login,password,role,sector); st.success('Usuário criado. Oriente a trocar a senha no primeiro acesso.')
            except ValueError as e: fail(e)
    st.subheader('Editar usuários')
    flash=st.session_state.pop('user_edit_success',None)
    if flash: st.success(flash)
    users=db.users_for_edit(uid)
    display=[{'id':u['id'],'nome':u['name'],'login':u['login'],'perfil':u['role'],'loja':u['sector'],'ativo':bool(u['active'])} for u in users]
    st.dataframe(display,width='stretch',hide_index=True)
    if users:
        labels={u['id']:u['name']+' — '+u['login'] for u in users}
        target=st.selectbox('Usuário para editar',list(labels),format_func=labels.get)
        current=next(u for u in users if u['id']==target)
        if st.session_state.get('user_edit_target')!=target or st.session_state.get('user_edit_reload',False):
            st.session_state.user_edit_target=target
            st.session_state.user_edit_loaded=dict(current)
            st.session_state.user_edit_reload=False
            st.session_state.user_edit_generation=st.session_state.get('user_edit_generation',0)+1
        loaded=st.session_state.user_edit_loaded
        if st.button('Atualizar dados do usuário'):
            st.session_state.user_edit_reload=True; st.rerun()
        st.info('Alterações no cadastro ou na senha exigem novo login do usuário. Alterar loja/perfil ou desativar o acesso também desativa os links associados; gere novos links se necessário.')
        st.caption('Lançamentos anteriores permanecem. O nome mostrado como autor acompanha o cadastro atual. A edição é registrada na auditoria. Você não pode retirar seu próprio acesso de administrador.')
        with st.form(f"edit_user_{target}_{st.session_state.user_edit_generation}"):
            edit_name=st.text_input('Nome do usuário',value=loaded['name'],max_chars=120)
            edit_login=st.text_input('Login do usuário',value=loaded['login'],max_chars=120)
            edit_role=st.selectbox('Perfil do usuário',ROLES,index=ROLES.index(loaded['role']))
            stores=sorted({e['sector'] for e in db.employees(uid,False)}|({loaded['sector']} if loaded['sector'] else set()))
            choices=['']+stores
            edit_sector=st.selectbox('Loja do usuário (obrigatória para Encarregado)',choices,index=choices.index(loaded['sector']),format_func=lambda v:v or 'Sem loja — Administrador / RH')
            edit_active=st.checkbox('Usuário ativo',value=bool(loaded['active']))
            new_password=st.text_input('Nova senha (deixe vazia para manter a atual)',type='password')
            confirm_password=st.text_input('Confirme a nova senha',type='password')
            reason=st.text_area('Motivo da alteração do usuário',max_chars=500)
            if st.form_submit_button('Salvar alterações do usuário',type='primary'):
                try:
                    if new_password!=confirm_password: raise ValueError('As senhas não coincidem.')
                    revoked=db.update_user(uid,target,loaded['revision'],edit_name,edit_login,edit_role,edit_sector,edit_active,new_password,reason)
                    st.session_state.user_edit_success=f'Usuário atualizado. Links desativados: {revoked}.'
                    st.session_state.user_edit_reload=True
                    if target==uid:
                        st.session_state.clear()
                        st.success('Seu cadastro foi atualizado. Entre novamente com o login e senha atuais.')
                        st.stop()
                    st.rerun()
                except ValueError as e: fail(e)

elif page=='Links das lojas':
    from urllib.parse import urlsplit, urlunsplit, urlencode
    st.subheader('Links exclusivos de lançamento')
    st.info('O link abre somente a tela de lançamento da loja escolhida. Não dá acesso ao menu, relatórios, cadastros ou consulta dos anexos.')
    st.warning('Quem possuir o link poderá lançar ocorrências e ver nomes/matrículas da loja. Compartilhe apenas com o encarregado autorizado. Não use como comprovação de identidade pessoal.')
    st.caption('Para abrir no celular, o sistema precisa estar publicado com HTTPS e banco persistente. O endereço local do seu computador não funciona no celular do encarregado.')
    supervisors=db.rows("SELECT id,name,sector FROM users WHERE active=1 AND role='Encarregado' ORDER BY sector,name")
    if supervisors:
        labels={u['id']:u['sector']+' — '+u['name'] for u in supervisors}
        with st.form('create_store_link'):
            public_base=st.text_input('Endereço HTTPS onde seu sistema foi publicado',value=os.environ.get('AUSENCIAS_PUBLIC_URL',''),placeholder='Informe o endereço real da publicação')
            supervisor=st.selectbox('Loja / encarregado responsável',list(labels),format_func=labels.get)
            label=st.text_input('Identificação do link',placeholder='Ex.: Encarregado da loja — dezembro')
            expires=st.date_input('Válido até (inclusive)',date.today()+timedelta(days=30),min_value=date.today(),max_value=date.today()+timedelta(days=364))
            if st.form_submit_button('Gerar link exclusivo',type='primary'):
                try:
                    parsed=urlsplit(public_base.strip())
                    if parsed.scheme!='https' or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
                        raise ValueError('Informe um endereço HTTPS válido, sem usuário, senha, parâmetros ou fragmento.')
                    if parsed.hostname and parsed.hostname.lower() in ['github.com','www.github.com','gitlab.com','bitbucket.org']:
                        raise ValueError('Esse endereço é um repositório. Informe o endereço do aplicativo publicado, não o GitHub.')
                    if parsed.hostname in ['localhost','127.0.0.1','::1']:
                        raise ValueError('Use o endereço publicado, não localhost.')
                    from datetime import datetime, timezone
                    expiry=datetime.combine(expires+timedelta(days=1),datetime.min.time(),tzinfo=timezone.utc).isoformat()
                    token=db.create_link(uid,supervisor,label,expiry)
                    st.session_state.new_store_link=urlunsplit((parsed.scheme,parsed.netloc,parsed.path,urlencode({'loja':token}),''))
                    st.success('Link gerado. Copie abaixo e envie somente ao encarregado desta loja.')
                except ValueError as e: fail(e)
        if 'new_store_link' in st.session_state:
            st.code(st.session_state.new_store_link,language=None)
            st.caption('O token não é salvo em texto no banco. Copie agora; se perder, desative e gere outro. A validade usa UTC.')
            if st.button('Ocultar link da tela'):
                del st.session_state.new_store_link; st.rerun()
    else:
        st.info('Cadastre primeiro um usuário Encarregado e selecione sua loja em Usuários.')
    links=db.list_links(uid)
    st.dataframe(links,width='stretch',hide_index=True)
    active=[l for l in links if l['ativo']]
    if active:
        labels={l['id']:f"#{l['id']} — {l['loja']} — {l['identificacao']}" for l in active}
        lid=st.selectbox('Link para desativar',list(labels),format_func=labels.get)
        if st.button('Desativar link selecionado'):
            db.revoke_link(uid,lid)
            st.session_state.pop('new_store_link',None)
            st.rerun()

elif page=='Auditoria e backup':
    st.subheader('Últimas 2.000 ações'); st.dataframe(db.audit_rows(uid),width='stretch',hide_index=True)
    st.warning('Backup contém dados pessoais e documentos de saúde. Guarde protegido e compartilhe somente com pessoas autorizadas.')
    st.subheader('Criar e baixar backup')
    st.caption('Preparar cria a cópia, mas você precisa clicar em Baixar backup para salvar no seu computador.')
    if st.button('Preparar backup completo'):
        fd,path=tempfile.mkstemp(suffix='.sqlite3',dir=DATA); os.close(fd)
        try:
            db.backup(uid,path)
            st.session_state.backup=Path(path).read_bytes()
        finally: Path(path).unlink(missing_ok=True)
    if 'backup' in st.session_state:
        st.download_button('Baixar backup',st.session_state.backup,f'backup_ausencias_{date.today()}.sqlite3','application/octet-stream')
    st.divider()
    st.subheader('Buscar e restaurar backup')
    st.warning('Restaurar SUBSTITUI todos os dados atuais pelos do arquivo: funcionários, usuários, senhas, ausências, anexos e auditoria. Registros posteriores ao backup deixam de estar no banco restaurado. Não é uma importação ou mesclagem.')
    st.caption('Antes de restaurar, suspenda os lançamentos da equipe. Será criada uma cópia de segurança dos dados atuais no servidor. Todas as sessões de login precisarão entrar novamente; por segurança, os links de loja serão desativados e precisarão ser gerados de novo.')
    uploaded=st.file_uploader('Buscar arquivo de backup no computador',type=['sqlite3','db','sqlite'],key='restore_upload')
    if uploaded:
        data=uploaded.getvalue()
        import hashlib
        fingerprint=hashlib.sha256(data).hexdigest()
        if st.button('Validar backup selecionado'):
            try:
                summary=db.inspect_backup(uid,data)
                st.session_state.restore_validated={'hash':fingerprint,'summary':summary}
                st.success('Arquivo validado. Confira os totais antes de restaurar.')
            except ValueError as e:
                st.session_state.pop('restore_validated',None); fail(e)
        validated=st.session_state.get('restore_validated',{})
        if validated.get('hash')==fingerprint:
            st.write('Conteúdo do backup:',validated['summary'])
            st.info('Após a restauração, use o login e a senha que existiam NA DATA DO BACKUP. Tenha essas credenciais antes de continuar.')
            with st.form('restore_database'):
                password=st.text_input('Sua senha atual de administrador',type='password')
                reason=st.text_area('Motivo da restauração',max_chars=500)
                typed=st.text_input('Digite RESTAURAR para confirmar')
                consent=st.checkbox('Confirmo a substituição dos dados atuais e tenho o acesso de administrador do backup')
                if st.form_submit_button('Restaurar backup e substituir os dados'):
                    try:
                        if typed.strip()!='RESTAURAR' or not consent: raise ValueError('Digite RESTAURAR e marque a confirmação.')
                        result=db.restore_backup(uid,data,password,reason,confirmed=True)
                        st.session_state.clear()
                        st.success('Backup restaurado. Entre novamente com o login e senha do backup. Os links das lojas foram desativados por segurança.')
                        st.write('Cópia dos dados anteriores salva na pasta de dados:',result['copia_anterior'])
                        st.stop()
                    except ValueError as e: fail(e)
    st.subheader('Cópias de segurança anteriores à restauração')
    snapshots=sorted(DATA.glob('antes_da_restauracao_*.sqlite3'),reverse=True)
    if snapshots:
        choice=st.selectbox('Cópia automática para baixar',[p.name for p in snapshots])
        if st.button('Preparar cópia anterior para download'):
            st.session_state.snapshot_download={'name':choice,'data':(DATA/choice).read_bytes()}
        cached=st.session_state.get('snapshot_download',{})
        if cached.get('name')==choice:
            st.download_button('Baixar cópia anterior',cached['data'],choice,'application/octet-stream')
    else:
        st.caption('Nenhuma restauração com cópia automática realizada nesta instalação.')

elif page=='Minha senha':
    with st.form('password'):
        old=st.text_input('Senha atual',type='password'); new=st.text_input('Nova senha',type='password'); confirm=st.text_input('Confirme a nova senha',type='password')
        if st.form_submit_button('Alterar senha'):
            try:
                if new!=confirm: raise ValueError('As senhas não coincidem.')
                db.change_password(uid,old,new); st.success('Senha alterada.')
            except ValueError as e: fail(e)
