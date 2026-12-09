import unittest, tempfile
from pathlib import Path
from datetime import datetime,timedelta,timezone
from core import Store

class LinkTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.db=Store(Path(self.tmp.name)/'db.sqlite3')
        self.db.create_user(None,'Admin','admin','SenhaTeste123!','Administrador')
        self.db.create_user(1,'Chefe A','chefe','SenhaTeste123!','Encarregado','Loja A')
        self.db.add_employee(1,'001','Maria','Loja A'); self.db.add_employee(1,'002','João','Loja B')
        self.token=self.db.create_link(1,2,'Link A',(datetime.now(timezone.utc)+timedelta(days=30)).isoformat())
    def tearDown(self): self.tmp.cleanup()
    def test_scoped_write(self):
        self.assertEqual(len(self.db.link_employees(self.token)),1)
        aid=self.db.add_via_link(self.token,1,'2026-12-08','2026-12-08','Falta','Ana')
        self.assertIn('Identidade não autenticada',self.db.absences(1)[0]['observacao'])
        with self.assertRaises(ValueError): self.db.add_via_link(self.token,2,'2026-12-08','2026-12-08','Falta','Ana')
        with self.assertRaises(ValueError): self.db.create_link(2,2,'Outro',(datetime.now(timezone.utc)+timedelta(days=1)).isoformat())
        self.assertEqual(aid,1)
    def test_revoke_and_invalid(self):
        with self.assertRaises(ValueError): self.db.link_employees('bad-token')
        self.assertNotIn(self.token,str(self.db.rows('SELECT * FROM access_links')))
        self.db.revoke_link(1,1)
        with self.assertRaises(ValueError): self.db.add_via_link(self.token,1,'2026-12-08','2026-12-08','Falta','Ana')
    def test_expired_and_inactive(self):
        with self.db.conn() as c: c.execute("UPDATE access_links SET expires_at='2000-01-01T00:00:00+00:00'")
        with self.assertRaises(ValueError): self.db.link_context(self.token)
        fresh=self.db.create_link(1,2,'Novo',(datetime.now(timezone.utc)+timedelta(days=30)).isoformat())
        self.db.set_user_active(1,2,False)
        with self.assertRaises(ValueError): self.db.link_employees(fresh)

if __name__=='__main__': unittest.main(verbosity=2)
