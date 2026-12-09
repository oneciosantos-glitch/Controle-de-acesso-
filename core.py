import sqlite3, hashlib, secrets, hmac, json, os, tempfile
from datetime import date, datetime, timezone
from pathlib import Path
from contextlib import contextmanager, closing

KINDS = ['Falta', 'Atestado médico', 'Acompanhamento familiar', 'Licença', 'Ausência autorizada', 'Outro']
ROLES = ['Administrador', 'RH', 'Encarregado']
STATUSES = ['Pendente', 'Justificada', 'Não justificada', 'Cancelada']

class Store:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.conn() as c:
            c.executescript('''
            CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, login TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL, sector TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS employees(id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL, sector TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS absences(id INTEGER PRIMARY KEY, employee INTEGER NOT NULL REFERENCES employees(id), start TEXT NOT NULL, end TEXT NOT NULL, kind TEXT NOT NULL, note TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Pendente', created_by INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL, reviewed_by INTEGER REFERENCES users(id), reviewed_at TEXT, review_note TEXT, attachment_name TEXT, attachment BLOB);
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor INTEGER, action TEXT NOT NULL, target TEXT NOT NULL, time TEXT NOT NULL, detail TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS absence_dates ON absences(employee,start,end);
            CREATE TABLE IF NOT EXISTS system_state(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS access_links(id INTEGER PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id), sector TEXT NOT NULL, label TEXT NOT NULL, expires_at TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_by INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL);
            ''')
        with self.conn() as c:
            columns={r['name'] for r in c.execute('PRAGMA table_info(absences)')}
            if 'revision' not in columns:
                c.execute('ALTER TABLE absences ADD COLUMN revision INTEGER NOT NULL DEFAULT 0')
            c.execute("INSERT OR IGNORE INTO system_state(key,value) VALUES('epoch',?)",(secrets.token_hex(16),))
            user_columns={r['name'] for r in c.execute('PRAGMA table_info(users)')}
            if 'revision' not in user_columns:
                c.execute('ALTER TABLE users ADD COLUMN revision INTEGER NOT NULL DEFAULT 0')
            employee_columns={r['name'] for r in c.execute('PRAGMA table_info(employees)')}
            if 'revision' not in employee_columns:
                c.execute('ALTER TABLE employees ADD COLUMN revision INTEGER NOT NULL DEFAULT 0')
            if 'sector_at_record' not in columns:
                c.execute('ALTER TABLE absences ADD COLUMN sector_at_record TEXT')
            c.execute('UPDATE absences SET sector_at_record=(SELECT sector FROM employees WHERE employees.id=absences.employee) WHERE sector_at_record IS NULL')
    def seed_employees(self, records):
        """Load bundled employees once; never overwrite existing registrations."""
        codes=[r['code'] for r in records]
        if len(codes)!=len(set(codes)) or not all(all(str(r.get(k,'')).strip() for k in ['code','name','sector']) for r in records):
            raise ValueError('Lista inicial com matrícula duplicada ou campo obrigatório vazio.')
        with self.conn() as c:
            c.execute('BEGIN IMMEDIATE')
            c.execute('CREATE TABLE IF NOT EXISTS imports(key TEXT PRIMARY KEY, imported_at TEXT NOT NULL)')
            key='employees_csv_2026_12_07_v1'
            if c.execute('SELECT key FROM imports WHERE key=?',(key,)).fetchone(): return 0
            added=0
            for r in records:
                cur=c.execute('INSERT OR IGNORE INTO employees(code,name,sector) VALUES(?,?,?)',(r['code'],r['name'],r['sector']))
                added+=cur.rowcount
            c.execute('INSERT INTO imports(key,imported_at) VALUES(?,?)',(key,self.stamp()))
            self.audit(c,None,'Importar funcionários iniciais',key,json.dumps({'adicionados':added,'total_no_arquivo':len(records)},ensure_ascii=False))
            return added
    @contextmanager
    def conn(self):
        c = sqlite3.connect(self.path, timeout=20)
        c.row_factory = sqlite3.Row
        c.execute('PRAGMA foreign_keys=ON')
        c.execute('PRAGMA secure_delete=ON')
        try:
            with c:
                yield c
        finally:
            c.close()
    def rows(self, sql, params=()):
        with self.conn() as c:
            return [dict(r) for r in c.execute(sql, params)]
    @staticmethod
    def stamp():
        return datetime.now(timezone.utc).isoformat(timespec='seconds')
    def audit(self, c, actor, action, target, detail=''):
        c.execute('INSERT INTO audit(actor,action,target,time,detail) VALUES(?,?,?,?,?)', (actor,action,str(target),self.stamp(),detail))
    @staticmethod
    def hash_password(password, salt):
        return hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),600000).hex()
    def user(self, uid):
        found = self.rows('SELECT id,name,login,role,sector,active,revision FROM users WHERE id=? AND active=1',(uid,))
        if not found: raise ValueError('Sessão inválida. Entre novamente.')
        return found[0]
    def require(self, uid, roles):
        u = self.user(uid)
        if u['role'] not in roles: raise ValueError('Você não tem permissão para esta ação.')
        return u
    def has_users(self):
        return bool(self.rows('SELECT id FROM users LIMIT 1'))
    def create_user(self, actor, name, login, password, role, sector=''):
        name, login, sector = name.strip(), login.strip().lower(), sector.strip()
        if not name or not login or len(password)<12: raise ValueError('Informe nome, login e senha com pelo menos 12 caracteres.')
        if role not in ROLES: raise ValueError('Perfil inválido.')
        if role=='Encarregado' and not sector: raise ValueError('Informe o setor do encarregado.')
        salt=secrets.token_hex(16)
        hashed=self.hash_password(password,salt)
        with self.conn() as c:
            c.execute('BEGIN IMMEDIATE')
            if actor is None:
                if c.execute('SELECT id FROM users LIMIT 1').fetchone(): raise ValueError('O administrador inicial já foi cadastrado.')
                if role!='Administrador': raise ValueError('O primeiro usuário deve ser administrador.')
            else: self.require(actor,['Administrador'])
            try:
                cur=c.execute('INSERT INTO users(name,login,salt,password,role,sector) VALUES(?,?,?,?,?,?)',(name,login,salt,hashed,role,sector))
            except sqlite3.IntegrityError: raise ValueError('Este login já existe.')
            self.audit(c,actor or cur.lastrowid,'Criar usuário',cur.lastrowid,role)
    def authenticate(self,login,password):
        r=self.rows('SELECT * FROM users WHERE login=? AND active=1',(login.strip().lower(),))
        if not r:
            self.hash_password(password,'0'*32)
            return None
        u=r[0]
        return u['id'] if hmac.compare_digest(self.hash_password(password,u['salt']),u['password']) else None
    def change_password(self,uid,old,new):
        u=self.user(uid)
        if not self.authenticate(u['login'],old): raise ValueError('Senha atual incorreta.')
        if len(new)<12: raise ValueError('Use pelo menos 12 caracteres.')
        salt=secrets.token_hex(16)
        with self.conn() as c:
            c.execute('UPDATE users SET salt=?,password=?,revision=revision+1 WHERE id=?',(salt,self.hash_password(new,salt),uid))
            self.audit(c,uid,'Alterar senha',uid)
    def set_user_active(self,actor,target,active):
        self.require(actor,['Administrador'])
        if actor==target: raise ValueError('Você não pode desativar sua própria conta.')
        with self.conn() as c:
            c.execute('UPDATE users SET active=?,revision=revision+1 WHERE id=?',(int(active),target))
            self.audit(c,actor,'Ativar usuário' if active else 'Desativar usuário',target)
    def add_employee(self,uid,code,name,sector):
        self.require(uid,['Administrador','RH'])
        code,name,sector=code.strip(),name.strip(),sector.strip()
        if not all([code,name,sector]): raise ValueError('Preencha matrícula, nome e setor.')
        with self.conn() as c:
            try: cur=c.execute('INSERT INTO employees(code,name,sector) VALUES(?,?,?)',(code,name,sector))
            except sqlite3.IntegrityError: raise ValueError('Matrícula já cadastrada.')
            self.audit(c,uid,'Criar funcionário',cur.lastrowid)
    def set_employee_active(self,uid,eid,active):
        self.require(uid,['Administrador','RH'])
        with self.conn() as c:
            c.execute('UPDATE employees SET active=?,revision=revision+1 WHERE id=?',(int(active),eid))
            self.audit(c,uid,'Ativar funcionário' if active else 'Desativar funcionário',eid)
    def employees(self,uid,active_only=True):
        u=self.user(uid)
        sql='SELECT * FROM employees WHERE 1=1'; p=[]
        if active_only: sql+=' AND active=1'
        if u['role']=='Encarregado': sql+=' AND sector=?'; p.append(u['sector'])
        return self.rows(sql+' ORDER BY name',p)
    def allowed_employee(self,uid,eid):
        u=self.user(uid)
        e=self.rows('SELECT * FROM employees WHERE id=?',(eid,))
        if not e or (u['role']=='Encarregado' and e[0]['sector']!=u['sector']): raise ValueError('Funcionário fora do seu acesso.')
        return e[0]
    def add_absence(self,uid,eid,start,end,kind,note='',filename=None,data=None,link_token=None):
        e=self.allowed_employee(uid,eid)
        if not e['active']: raise ValueError('Funcionário inativo.')
        start,end=date.fromisoformat(str(start)),date.fromisoformat(str(end))
        if end<start: raise ValueError('A data final não pode ser anterior à inicial.')
        if kind not in KINDS: raise ValueError('Tipo inválido.')
        if len(note)>2000: raise ValueError('Observação limitada a 2.000 caracteres.')
        if data is not None:
            if not data or len(data)>10*1024*1024: raise ValueError('Anexo vazio ou maior que 10 MB.')
            filename=Path(filename or '').name
            ext=Path(filename).suffix.lower()
            valid=(ext=='.pdf' and data.startswith(b'%PDF-')) or (ext in ['.jpg','.jpeg'] and data.startswith(b'\xff\xd8\xff')) or (ext=='.png' and data.startswith(b'\x89PNG\r\n\x1a\n'))
            if not valid: raise ValueError('Anexe somente PDF, JPEG ou PNG válido.')
        with self.conn() as c:
            c.execute('BEGIN IMMEDIATE')
            e=self.allowed_employee(uid,eid)
            if not e['active']: raise ValueError('Funcionário inativo. Atualize a lista.')
            if link_token is not None:
                link=self._link_context(c,link_token)
                if link['user_id']!=uid or link['sector']!=e['sector']:
                    raise ValueError('Funcionário fora da loja permitida pelo link.')
            overlap=c.execute("SELECT id FROM absences WHERE employee=? AND status!='Cancelada' AND start<=? AND end>=?",(eid,str(end),str(start))).fetchone()
            if overlap: raise ValueError('Já existe um registro nesse período. Cancele o incorreto antes de lançar novamente.')
            cur=c.execute('INSERT INTO absences(employee,start,end,kind,note,created_by,created_at,attachment_name,attachment,sector_at_record) VALUES(?,?,?,?,?,?,?,?,?,?)',(eid,str(start),str(end),kind,note.strip(),uid,self.stamp(),filename,data,e['sector']))
            self.audit(c,uid,'Lançar ausência',cur.lastrowid)
            if link_token is not None:
                self.audit(c,uid,'Lançar por link de loja',cur.lastrowid,f"Link #{link['id']}; identidade declarada, não autenticada")
            return cur.lastrowid
    def absences(self,uid):
        u=self.user(uid)
        sql='''SELECT a.id,e.code AS matricula,e.name AS funcionario,a.sector_at_record AS setor,a.start AS inicio,a.end AS fim,a.kind AS tipo,a.status AS situacao,a.note AS observacao,u.name AS registrado_por,a.created_at AS registrado_em,a.review_note AS parecer,a.reviewed_at AS conferido_em,r.name AS conferido_por,a.attachment_name AS anexo FROM absences a JOIN employees e ON a.employee=e.id JOIN users u ON a.created_by=u.id LEFT JOIN users r ON a.reviewed_by=r.id'''
        p=[]
        if u['role']=='Encarregado': sql+=' WHERE a.sector_at_record=?'; p.append(u['sector'])
        return self.rows(sql+' ORDER BY a.start DESC,a.id DESC',p)
    def review(self,uid,aid,status,note):
        self.require(uid,['Administrador','RH'])
        if status not in STATUSES or status=='Pendente': raise ValueError('Escolha um resultado da conferência.')
        if not note.strip(): raise ValueError('Informe o motivo/parecer da conferência.')
        with self.conn() as c:
            old=c.execute('SELECT status FROM absences WHERE id=?',(aid,)).fetchone()
            if not old: raise ValueError('Registro inexistente.')
            if old['status']=='Cancelada': raise ValueError('Registro cancelado não pode ser reaberto. Faça um novo lançamento.')
            c.execute('UPDATE absences SET status=?,review_note=?,reviewed_by=?,reviewed_at=?,revision=revision+1 WHERE id=?',(status,note.strip(),uid,self.stamp(),aid))
            self.audit(c,uid,'Conferir ausência',aid,json.dumps({'de':old['status'],'para':status,'parecer':note.strip()},ensure_ascii=False))
    def attachment(self,uid,aid):
        self.require(uid,['Administrador','RH'])
        r=self.rows('SELECT attachment_name,attachment FROM absences WHERE id=?',(aid,))
        if not r or not r[0]['attachment']: raise ValueError('Registro sem anexo.')
        with self.conn() as c: self.audit(c,uid,'Consultar anexo',aid)
        return r[0]['attachment_name'],r[0]['attachment']
    def audit_rows(self,uid):
        self.require(uid,['Administrador'])
        return self.rows('SELECT a.id,u.name AS usuario,a.action AS acao,a.target AS registro,a.time AS horario_utc,a.detail AS detalhe FROM audit a LEFT JOIN users u ON a.actor=u.id ORDER BY a.id DESC LIMIT 2000')
    def backup(self,uid,path):
        self.require(uid,['Administrador'])
        with self.conn() as src, closing(sqlite3.connect(path)) as dst: src.backup(dst)
        with self.conn() as c: self.audit(c,uid,'Gerar backup','banco')

    def create_link(self,uid,supervisor,label,expires):
        self.require(uid,['Administrador'])
        u=self.require(supervisor,['Encarregado'])
        if not u['sector']: raise ValueError('Encarregado sem loja definida.')
        end=datetime.fromisoformat(expires)
        if end.tzinfo is None: raise ValueError('Informe validade com fuso horário.')
        now=datetime.now(timezone.utc)
        if end<=now or (end-now).days>365: raise ValueError('Validade deve estar no futuro e limitada a 365 dias.')
        if not label.strip(): raise ValueError('Informe uma identificação para o link.')
        token=secrets.token_urlsafe(32)
        digest=hashlib.sha256(token.encode()).hexdigest()
        with self.conn() as c:
            cur=c.execute('INSERT INTO access_links(token_hash,user_id,sector,label,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?,?)',(digest,supervisor,u['sector'],label.strip(),end.astimezone(timezone.utc).isoformat(timespec='seconds'),uid,self.stamp()))
            self.audit(c,uid,'Criar link de loja',cur.lastrowid,u['sector'])
        return token
    def _link_context(self,c,token):
        if not isinstance(token,str) or len(token)>128: raise ValueError('Link inválido ou expirado. Solicite outro ao administrador.')
        digest=hashlib.sha256(token.encode()).hexdigest()
        r=c.execute("SELECT l.id,l.user_id,l.sector,l.label FROM access_links l JOIN users u ON l.user_id=u.id WHERE l.token_hash=? AND l.active=1 AND l.expires_at>? AND u.active=1 AND u.role='Encarregado' AND u.sector=l.sector",(digest,self.stamp())).fetchone()
        if not r: raise ValueError('Link inválido, desativado ou expirado. Solicite outro ao administrador.')
        return dict(r)
    def link_context(self,token):
        with self.conn() as c: return self._link_context(c,token)
    def link_employees(self,token):
        with self.conn() as c:
            link=self._link_context(c,token)
            return [dict(r) for r in c.execute('SELECT id,code,name,sector FROM employees WHERE active=1 AND sector=? ORDER BY name',(link['sector'],))]
    def add_via_link(self,token,eid,start,end,kind,reported_name,note='',filename=None,data=None):
        link=self.link_context(token)
        if not reported_name.strip() or len(reported_name)>120: raise ValueError('Informe seu nome (até 120 caracteres).')
        self.allowed_employee(link['user_id'],eid)
        if len(note)>1700: raise ValueError('Observação limitada a 1.700 caracteres.')
        combined=f"[Link de loja #{link['id']} | Nome informado: {reported_name.strip()} | Identidade não autenticada]\n{note}"
        return self.add_absence(link['user_id'],eid,start,end,kind,combined,filename,data,link_token=token)
    def list_links(self,uid):
        self.require(uid,['Administrador'])
        return self.rows('SELECT l.id,l.label AS identificacao,l.sector AS loja,u.name AS encarregado,l.expires_at AS validade_utc,l.active AS ativo FROM access_links l JOIN users u ON l.user_id=u.id ORDER BY l.id DESC')
    def revoke_link(self,uid,lid):
        self.require(uid,['Administrador'])
        with self.conn() as c:
            c.execute('UPDATE access_links SET active=0 WHERE id=?',(lid,))
            self.audit(c,uid,'Desativar link de loja',lid)

    def absence_for_edit(self,uid,aid):
        self.require(uid,['Administrador','RH'])
        rows=self.rows('SELECT id,employee,start,end,kind,note,status,revision,attachment_name FROM absences WHERE id=?',(aid,))
        if not rows: raise ValueError('Registro não encontrado ou já excluído.')
        return rows[0]
    def edit_absence(self,uid,aid,revision,eid,start,end,kind,note,reason,attachment_action='Manter',filename=None,data=None):
        self.require(uid,['Administrador','RH'])
        self.allowed_employee(uid,eid)
        start,end=date.fromisoformat(str(start)),date.fromisoformat(str(end))
        if end<start: raise ValueError('A data final não pode ser anterior à inicial.')
        if kind not in KINDS: raise ValueError('Tipo de ausência inválido.')
        if not reason.strip() or len(reason)>500: raise ValueError('Informe o motivo da edição (até 500 caracteres).')
        if len(note)>2000: raise ValueError('Observação limitada a 2.000 caracteres.')
        if attachment_action not in ['Manter','Remover','Substituir']: raise ValueError('Ação de anexo inválida.')
        if attachment_action=='Substituir':
            if not data or len(data)>10*1024*1024: raise ValueError('Envie um anexo válido de até 10 MB.')
            filename=Path(filename or '').name
            ext=Path(filename).suffix.lower()
            valid=(ext=='.pdf' and data.startswith(b'%PDF-')) or (ext in ['.jpg','.jpeg'] and data.startswith(b'\xff\xd8\xff')) or (ext=='.png' and data.startswith(b'\x89PNG\r\n\x1a\n'))
            if not valid: raise ValueError('Anexe somente PDF, JPEG ou PNG válido.')
        with self.conn() as c:
            c.execute('BEGIN IMMEDIATE')
            old=c.execute('SELECT * FROM absences WHERE id=?',(aid,)).fetchone()
            if not old: raise ValueError('Registro não encontrado ou já excluído.')
            if old['revision']!=revision: raise ValueError('Este registro mudou. Atualize a página antes de editar.')
            if old['status']=='Cancelada': raise ValueError('Registro cancelado não pode ser editado; faça novo lançamento ou exclua como administrador.')
            if c.execute("SELECT id FROM absences WHERE id!=? AND employee=? AND status!='Cancelada' AND start<=? AND end>=?",(aid,eid,str(end),str(start))).fetchone():
                raise ValueError('Já existe outra ausência para esse funcionário nesse período.')
            if attachment_action=='Manter': filename,data=old['attachment_name'],old['attachment']
            if attachment_action=='Remover': filename,data=None,None
            sector_record=old['sector_at_record'] if old['employee']==eid else self.allowed_employee(uid,eid)['sector']
            c.execute("UPDATE absences SET employee=?,start=?,end=?,kind=?,note=?,status='Pendente',reviewed_by=NULL,reviewed_at=NULL,review_note=NULL,attachment_name=?,attachment=?,sector_at_record=?,revision=revision+1 WHERE id=?",(eid,str(start),str(end),kind,note.strip(),filename,data,sector_record,aid))
            fields={'employee':eid,'start':str(start),'end':str(end),'kind':kind,'note':note.strip()}
            changed=[k for k,v in fields.items() if old[k]!=v]
            self.audit(c,uid,'Editar ausência',aid,json.dumps({'motivo':reason.strip(),'campos_alterados':changed,'anexo':attachment_action,'situacao_anterior':old['status'],'situacao_nova':'Pendente'},ensure_ascii=False))
    def delete_absence(self,uid,aid,revision,reason):
        self.require(uid,['Administrador'])
        if not reason.strip() or len(reason)>500: raise ValueError('Informe o motivo da exclusão (até 500 caracteres).')
        with self.conn() as c:
            c.execute('BEGIN IMMEDIATE')
            old=c.execute('SELECT id,status,revision FROM absences WHERE id=?',(aid,)).fetchone()
            if not old: raise ValueError('Registro não encontrado ou já excluído.')
            if old['revision']!=revision: raise ValueError('Este registro mudou. Atualize a página antes de excluir.')
            self.audit(c,uid,'Excluir ausência',aid,json.dumps({'motivo':reason.strip(),'situacao_anterior':old['status']},ensure_ascii=False))
            c.execute('DELETE FROM absences WHERE id=?',(aid,))

    def users_for_edit(self,uid):
        self.require(uid,['Administrador'])
        return self.rows('SELECT id,name,login,role,sector,active,revision FROM users ORDER BY name')
    def update_user(self,actor,target,revision,name,login,role,sector,active,new_password='',reason=''):
        self.require(actor,['Administrador'])
        name,login,sector=name.strip(),login.strip().lower(),sector.strip()
        if not name or not login: raise ValueError('Preencha nome e login.')
        if len(name)>120 or len(login)>120: raise ValueError('Nome e login limitados a 120 caracteres.')
        if role not in ROLES: raise ValueError('Perfil inválido.')
        if role=='Encarregado' and not sector: raise ValueError('Escolha a loja do encarregado.')
        if role!='Encarregado': sector=''
        if new_password and len(new_password)<12: raise ValueError('A nova senha deve ter pelo menos 12 caracteres.')
        if not reason.strip() or len(reason)>500: raise ValueError('Informe o motivo da alteração (até 500 caracteres).')
        if actor==target and (not active or role!='Administrador'):
            raise ValueError('Você não pode desativar sua própria conta nem retirar seu perfil de administrador.')
        salt=secrets.token_hex(16) if new_password else None
        hashed=self.hash_password(new_password,salt) if new_password else None
        with self.conn() as c:
            c.execute('BEGIN IMMEDIATE')
            old=c.execute('SELECT id,name,login,role,sector,active,revision FROM users WHERE id=?',(target,)).fetchone()
            if not old: raise ValueError('Usuário não encontrado.')
            if old['revision']!=revision: raise ValueError('O usuário foi alterado. Atualize os dados antes de salvar.')
            if role=='Encarregado' and not c.execute('SELECT id FROM employees WHERE sector=? LIMIT 1',(sector,)).fetchone():
                raise ValueError('Loja não encontrada no cadastro de funcionários.')
            if old['role']=='Administrador' and old['active'] and (not active or role!='Administrador'):
                if c.execute("SELECT COUNT(*) FROM users WHERE active=1 AND role='Administrador'").fetchone()[0]<=1:
                    raise ValueError('Mantenha pelo menos um administrador ativo.')
            try:
                c.execute('UPDATE users SET name=?,login=?,role=?,sector=?,active=?,revision=revision+1 WHERE id=?',(name,login,role,sector,int(active),target))
                if new_password: c.execute('UPDATE users SET salt=?,password=? WHERE id=?',(salt,hashed,target))
            except sqlite3.IntegrityError: raise ValueError('Este login já pertence a outro usuário.')
            revoked=0
            if old['sector']!=sector or old['role']!=role or not active:
                cur=c.execute('UPDATE access_links SET active=0 WHERE user_id=? AND active=1',(target,))
                revoked=cur.rowcount
            changed=[k for k,v in {'name':name,'login':login,'role':role,'sector':sector,'active':int(active)}.items() if old[k]!=v]
            self.audit(c,actor,'Editar usuário',target,json.dumps({'motivo':reason.strip(),'campos_alterados':changed,'senha_redefinida':bool(new_password),'links_desativados':revoked},ensure_ascii=False))
            return revoked

    def session_epoch(self):
        return self.rows("SELECT value FROM system_state WHERE key='epoch'")[0]['value']
    @staticmethod
    def backup_summary(path):
        required={
            'users':{'id','name','login','salt','password','role','sector','active'},
            'employees':{'id','code','name','sector','active'},
            'absences':{'id','employee','start','end','kind','note','status','created_by','created_at','reviewed_by','reviewed_at','review_note','attachment_name','attachment'},
            'audit':{'id','actor','action','target','time','detail'},
        }
        allowed=set(required)|{'access_links','imports','system_state','sqlite_sequence'}
        c=sqlite3.connect(f"file:{Path(path).as_posix()}?mode=ro",uri=True,timeout=10)
        try:
            c.execute('PRAGMA trusted_schema=OFF')
            c.execute('PRAGMA query_only=ON')
            schema=c.execute("SELECT type,name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
            if any(t in ['trigger','view'] for t,n in schema): raise ValueError('Backup contém estruturas não permitidas (gatilhos ou views).')
            tables={n for t,n in schema if t=='table'}
            if not set(required)<=tables or not tables<=allowed: raise ValueError('Arquivo não é um backup compatível deste sistema.')
            for table,cols in required.items():
                got={r[1] for r in c.execute(f'PRAGMA table_info({table})')}
                if not cols<=got: raise ValueError(f'Backup incompatível: estrutura de {table}.')
            result=c.execute('PRAGMA quick_check').fetchall()
            if result!=[('ok',)]: raise ValueError('O arquivo de backup está corrompido.')
            if c.execute('PRAGMA foreign_key_check').fetchone(): raise ValueError('Backup contém referências inválidas.')
            if not c.execute("SELECT id FROM users WHERE active=1 AND role='Administrador' LIMIT 1").fetchone():
                raise ValueError('Backup não contém administrador ativo para entrar após restaurar.')
            if c.execute("SELECT id FROM users WHERE role NOT IN ('Administrador','RH','Encarregado') OR active NOT IN (0,1) OR length(salt)!=32 OR length(password)!=64 LIMIT 1").fetchone():
                raise ValueError('Backup contém contas incompatíveis.')
            for row in c.execute('SELECT start,end,kind,status FROM absences'):
                if date.fromisoformat(row[0])>date.fromisoformat(row[1]) or row[2] not in KINDS or row[3] not in STATUSES:
                    raise ValueError('Backup contém lançamento incompatível.')
            counts={table:c.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0] for table in ['users','employees','absences']}
            return {'usuarios':counts['users'],'funcionarios':counts['employees'],'lancamentos':counts['absences']}
        except (sqlite3.Error,TypeError,ValueError) as e:
            raise ValueError('Não foi possível validar o backup: '+str(e)) from e
        finally: c.close()
    def _stage_backup(self,data):
        if not data or len(data)>200*1024*1024 or not data.startswith(b'SQLite format 3\x00'):
            raise ValueError('Selecione um backup SQLite válido de até 200 MB.')
        fd,path=tempfile.mkstemp(prefix='validacao_',suffix='.sqlite3',dir=Path(self.path).parent)
        try:
            with os.fdopen(fd,'wb') as f: f.write(data)
            summary=self.backup_summary(path)
            return path,summary
        except Exception:
            Path(path).unlink(missing_ok=True); raise
    def inspect_backup(self,uid,data):
        self.require(uid,['Administrador'])
        path,summary=self._stage_backup(data)
        Path(path).unlink(missing_ok=True)
        return summary
    def restore_backup(self,uid,data,password,reason,confirmed=False):
        actor=self.require(uid,['Administrador'])
        if not confirmed: raise ValueError('Confirme a substituição dos dados atuais.')
        if self.authenticate(actor['login'],password)!=uid: raise ValueError('Senha atual do administrador incorreta.')
        if not reason.strip() or len(reason)>500: raise ValueError('Informe o motivo da restauração (até 500 caracteres).')
        path,summary=self._stage_backup(data)
        safe_name='antes_da_restauracao_'+datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')+'_'+secrets.token_hex(4)+'.sqlite3'
        safe_path=Path(self.path).parent/safe_name
        try:
            # Upgrade only the private staged copy of the validated backup.
            restored=Store(path)
            with restored.conn() as source, self.conn() as target:
                target.execute('BEGIN IMMEDIATE')
                target.execute('PRAGMA defer_foreign_keys=ON')
                self.require(uid,['Administrador'])
                # Safety snapshot is taken while the live write lock is held.
                snap=sqlite3.connect(self.path,timeout=20)
                try:
                    with closing(sqlite3.connect(safe_path)) as dest: snap.backup(dest)
                finally: snap.close()
                tables=['users','employees','absences','access_links','audit','imports','system_state']
                # Older installations may have no import marker table yet.
                target.execute('CREATE TABLE IF NOT EXISTS imports(key TEXT PRIMARY KEY, imported_at TEXT NOT NULL)')
                source.execute('CREATE TABLE IF NOT EXISTS imports(key TEXT PRIMARY KEY, imported_at TEXT NOT NULL)')
                for table in ['absences','access_links','employees','users','audit','imports','system_state']:
                    target.execute(f'DELETE FROM {table}')
                for table in tables:
                    cols=[r['name'] for r in target.execute(f'PRAGMA table_info({table})')]
                    source_cols={r['name'] for r in source.execute(f'PRAGMA table_info({table})')}
                    if not set(cols)<=source_cols: raise ValueError('Backup de versão diferente não suportada. Nada foi substituído.')
                    names=','.join('"'+col.replace('"','""')+'"' for col in cols)
                    rows=source.execute(f'SELECT {names} FROM {table}')
                    target.executemany(f'INSERT INTO {table}({names}) VALUES('+','.join('?' for _ in cols)+')',rows)
                target.execute("UPDATE system_state SET value=? WHERE key='epoch'",(secrets.token_hex(16),))
                target.execute('UPDATE access_links SET active=0')
                target.execute("INSERT OR IGNORE INTO imports(key,imported_at) VALUES('employees_csv_2026_12_07_v1',?)",(self.stamp(),))
                if target.execute('PRAGMA foreign_key_check').fetchone(): raise ValueError('Restauração inválida; dados atuais preservados.')
                self.audit(target,None,'Restaurar backup','banco',json.dumps({'solicitado_por':actor['name'],'login_solicitante':actor['login'],'motivo':reason.strip(),'copia_anterior':safe_name,'resumo':summary},ensure_ascii=False))
            return {'resumo':summary,'copia_anterior':safe_name}
        except sqlite3.Error as e:
            raise ValueError('Não foi possível restaurar. Dados atuais foram preservados: '+str(e)) from e
        finally:
            Path(path).unlink(missing_ok=True)

    def employee_for_edit(self,uid,eid):
        self.require(uid,['Administrador','RH'])
        rows=self.rows('SELECT id,code,name,sector,active,revision FROM employees WHERE id=?',(eid,))
        if not rows: raise ValueError('Funcionário não encontrado.')
        return rows[0]
    def update_employee(self,uid,eid,revision,code,name,sector,active,reason):
        self.require(uid,['Administrador','RH'])
        code,name,sector=code.strip(),name.strip(),sector.strip()
        if not code or not name or not sector: raise ValueError('Preencha matrícula, nome e loja/setor.')
        if len(code)>120 or len(name)>160 or len(sector)>160: raise ValueError('Matrícula limitada a 120 caracteres; nome e loja a 160.')
        if not reason.strip() or len(reason)>500: raise ValueError('Informe o motivo da edição (até 500 caracteres).')
        with self.conn() as c:
            c.execute('BEGIN IMMEDIATE')
            old=c.execute('SELECT * FROM employees WHERE id=?',(eid,)).fetchone()
            if not old: raise ValueError('Funcionário não encontrado.')
            if old['revision']!=revision: raise ValueError('Este funcionário mudou. Atualize os dados antes de salvar.')
            try:
                c.execute('UPDATE employees SET code=?,name=?,sector=?,active=?,revision=revision+1 WHERE id=?',(code,name,sector,int(active),eid))
            except sqlite3.IntegrityError: raise ValueError('Essa matrícula já pertence a outro funcionário.')
            # Snapshot was initialized at schema migration; do not move historical records.
            changed=[k for k,v in {'code':code,'name':name,'sector':sector,'active':int(active)}.items() if old[k]!=v]
            self.audit(c,uid,'Editar funcionário',eid,json.dumps({'motivo':reason.strip(),'campos_alterados':changed,'loja_anterior':old['sector'],'loja_nova':sector},ensure_ascii=False))
