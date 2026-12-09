import sqlite3, hashlib, secrets, hmac, json, os
from datetime import date, datetime, timezone
from pathlib import Path
from contextlib import contextmanager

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
            CREATE TABLE IF NOT EXISTS access_links(id INTEGER PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id), sector TEXT NOT NULL, label TEXT NOT NULL, expires_at TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_by INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL);
            ''')
        with self.conn() as c:
            columns={r['name'] for r in c.execute('PRAGMA table_info(absences)')}
            if 'revision' not in columns:
                c.execute('ALTER TABLE absences ADD COLUMN revision INTEGER NOT NULL DEFAULT 0')
            user_columns={r['name'] for r in c.execute('PRAGMA table_info(users)')}
            if 'revision' not in user_columns:
                c.execute('ALTER TABLE users ADD COLUMN revision INTEGER NOT NULL DEFAULT 0')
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
            c.execute('UPDATE employees SET active=? WHERE id=?',(int(active),eid))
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
            if link_token is not None:
                link=self._link_context(c,link_token)
                if link['user_id']!=uid or link['sector']!=e['sector']:
                    raise ValueError('Funcionário fora da loja permitida pelo link.')
            overlap=c.execute("SELECT id FROM absences WHERE employee=? AND status!='Cancelada' AND start<=? AND end>=?",(eid,str(end),str(start))).fetchone()
            if overlap: raise ValueError('Já existe um registro nesse período. Cancele o incorreto antes de lançar novamente.')
            cur=c.execute('INSERT INTO absences(employee,start,end,kind,note,created_by,created_at,attachment_name,attachment) VALUES(?,?,?,?,?,?,?,?,?)',(eid,str(start),str(end),kind,note.strip(),uid,self.stamp(),filename,data))
            self.audit(c,uid,'Lançar ausência',cur.lastrowid)
            if link_token is not None:
                self.audit(c,uid,'Lançar por link de loja',cur.lastrowid,f"Link #{link['id']}; identidade declarada, não autenticada")
            return cur.lastrowid
    def absences(self,uid):
        u=self.user(uid)
        sql='''SELECT a.id,e.code AS matricula,e.name AS funcionario,e.sector AS setor,a.start AS inicio,a.end AS fim,a.kind AS tipo,a.status AS situacao,a.note AS observacao,u.name AS registrado_por,a.created_at AS registrado_em,a.review_note AS parecer,a.reviewed_at AS conferido_em,r.name AS conferido_por,a.attachment_name AS anexo FROM absences a JOIN employees e ON a.employee=e.id JOIN users u ON a.created_by=u.id LEFT JOIN users r ON a.reviewed_by=r.id'''
        p=[]
        if u['role']=='Encarregado': sql+=' WHERE e.sector=?'; p.append(u['sector'])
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
        with self.conn() as src, sqlite3.connect(path) as dst: src.backup(dst)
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
            c.execute("UPDATE absences SET employee=?,start=?,end=?,kind=?,note=?,status='Pendente',reviewed_by=NULL,reviewed_at=NULL,review_note=NULL,attachment_name=?,attachment=?,revision=revision+1 WHERE id=?",(eid,str(start),str(end),kind,note.strip(),filename,data,aid))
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
