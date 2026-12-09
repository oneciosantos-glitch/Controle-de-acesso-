import unittest, tempfile
from pathlib import Path
from core import Store

class SistemaTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.db=Store(Path(self.tmp.name)/'db.sqlite3')
        self.db.create_user(None,'Admin','admin','SenhaTeste123!','Administrador')
        self.a=1
        self.db.create_user(1,'Chefe A','chefe','SenhaTeste123!','Encarregado','Caixa')
        self.db.create_user(1,'RH','rh','SenhaTeste123!','RH')
        self.db.add_employee(1,'001','Maria','Caixa'); self.db.add_employee(1,'002','João','Depósito')
    def tearDown(self): self.tmp.cleanup()
    def test_login(self):
        self.assertEqual(self.db.authenticate('ADMIN','SenhaTeste123!'),1)
        self.assertIsNone(self.db.authenticate('admin','errada'))
        self.db.change_password(1,'SenhaTeste123!','NovaSenha12345!')
        self.assertIsNone(self.db.authenticate('admin','SenhaTeste123!'))
        self.assertEqual(self.db.authenticate('admin','NovaSenha12345!'),1)
    def test_sector_and_permissions(self):
        self.assertEqual(len(self.db.employees(2)),1)
        with self.assertRaises(ValueError): self.db.add_absence(2,2,'2026-12-01','2026-12-01','Falta')
        with self.assertRaises(ValueError): self.db.add_employee(2,'003','Teste','Caixa')
        aid=self.db.add_absence(2,1,'2026-12-01','2026-12-01','Falta')
        with self.assertRaises(ValueError): self.db.review(2,aid,'Justificada','ok')
    def test_overlap_review_cancel(self):
        aid=self.db.add_absence(2,1,'2026-12-01','2026-12-03','Falta')
        with self.assertRaises(ValueError): self.db.add_absence(2,1,'2026-12-03','2026-12-04','Falta')
        self.db.review(3,aid,'Cancelada','Lançado incorretamente')
        with self.assertRaises(ValueError): self.db.review(3,aid,'Justificada','Reabrir')
        self.db.add_absence(2,1,'2026-12-01','2026-12-03','Atestado médico')
        self.assertEqual(len(self.db.absences(2)),2)
    def test_attachment_and_validation(self):
        with self.assertRaises(ValueError): self.db.add_absence(2,1,'2026-12-05','2026-12-04','Falta')
        with self.assertRaises(ValueError): self.db.add_absence(2,1,'2026-12-04','2026-12-04','Falta','', 'bad.pdf',b'executable')
        aid=self.db.add_absence(2,1,'2026-12-04','2026-12-04','Atestado médico','', 'comprovante.pdf',b'%PDF-1.4\nTeste')
        with self.assertRaises(ValueError): self.db.attachment(2,aid)
        self.assertEqual(self.db.attachment(3,aid)[1],b'%PDF-1.4\nTeste')
    def test_backup_and_disable(self):
        p=Path(self.tmp.name)/'backup.sqlite3'; self.db.backup(1,p)
        self.assertEqual(len(Store(p).employees(1)),2)
        self.db.set_user_active(1,2,False)
        self.assertIsNone(self.db.authenticate('chefe','SenhaTeste123!'))
        with self.assertRaises(ValueError): self.db.employees(2)
        with self.assertRaises(ValueError): self.db.create_user(None,'X','x','SenhaTeste123!','Administrador')
        self.assertGreater(len(self.db.audit_rows(1)),0)

if __name__=='__main__': unittest.main(verbosity=2)
