import json,unittest
from datetime import datetime,timezone
from albumgate import AuditError,ImmichClient,audit
from albumgate.cli import DEMO,main
NOW=datetime(2026,1,1,tzinfo=timezone.utc)
def link(**kw):
    base={"id":"1","key":"CANARY-KEY","password":"CANARY-PASSWORD","expiresAt":"2027-01-01T00:00:00Z","allowDownload":False,"allowUpload":False,"showMetadata":False,"createdAt":"2025-12-01T00:00:00Z"}
    base.update(kw); return base
class Tests(unittest.TestCase):
    def codes(self,data): data.setdefault("albums",[]); data.setdefault("partners",[]); data.setdefault("sharedLinks",[]); return {f.code for f in audit(data,as_of=NOW).findings}
    def test_clean_link(self): self.assertEqual(self.codes({"sharedLinks":[link()]}),set())
    def test_public_upload_critical(self):
        r=audit({"sharedLinks":[link(password=None,expiresAt=None,allowUpload=True)],"albums":[],"partners":[]},as_of=NOW)
        self.assertEqual(r.findings[0].severity,"critical")
    def test_no_expiry_no_password(self): self.assertIn("NO_EXPIRY_NO_PASSWORD",self.codes({"sharedLinks":[link(password=None,expiresAt=None)]}))
    def test_download_metadata(self): self.assertIn("DOWNLOAD_METADATA",self.codes({"sharedLinks":[link(allowDownload=True,showMetadata=True)]}))
    def test_guessable_slug(self): self.assertIn("GUESSABLE_SLUG",self.codes({"sharedLinks":[link(password=None,slug="wedding")]}))
    def test_expired_info_only(self):
        r=audit({"sharedLinks":[link(expiresAt="2020-01-01T00:00:00Z",allowUpload=True)],"albums":[],"partners":[]},as_of=NOW)
        self.assertEqual([f.code for f in r.findings],["EXPIRED_LINK"])
    def test_missing_field_unknown_not_safe(self):
        bad=link(); del bad["allowDownload"]
        self.assertIn("UNKNOWN_FIELD",self.codes({"sharedLinks":[bad]}))
    def test_secrets_never_in_report(self):
        r=audit(DEMO,as_of=NOW); text=r.render_text()+json.dumps(r.to_dict())
        self.assertNotIn("CANARY",text)
    def test_partner_incoming_ignored_outgoing_flagged(self):
        self.assertNotIn("PARTNER_LIBRARY",self.codes({"partners":[{"id":"p","direction":"incoming"}]}))
        self.assertIn("PARTNER_LIBRARY",self.codes({"partners":[{"id":"p","direction":"outgoing"}]}))
    def test_album_editor(self): self.assertIn("ALBUM_EDITOR",self.codes({"albums":[{"id":"a","albumUsers":[{"role":"editor"}]}]}))
    def test_malformed_export_fails_closed(self):
        with self.assertRaises(AuditError): audit({"sharedLinks":{},"albums":[],"partners":[]})
        with self.assertRaises(AuditError): audit({})
        r=audit({"sharedLinks":[],"albums":["bad"],"partners":[42]},as_of=NOW)
        self.assertIn("UNKNOWN_ALBUM_SHAPE",{f.code for f in r.findings})
    def test_client_rejects_http_and_credentials(self):
        with self.assertRaises(AuditError): ImmichClient("http://example.com",api_key="x")
        with self.assertRaises(AuditError): ImmichClient("https://user:pass@example.com",api_key="x")
    def test_client_allowlist(self):
        c=ImmichClient("https://photos.example.com",api_key="x")
        with self.assertRaises(AuditError): c.get("/api/admin/users")
    def test_demo_exit_1(self): self.assertEqual(main(["demo"]),1)
if __name__=="__main__": unittest.main()
