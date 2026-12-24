import hashlib
import stat
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse

from journal.models import Evidence, Finding, Target

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


class EvidenceTests(TestCase):
    def setUp(self):
        # Never write test files into the real data folder.
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.enterContext(self.settings(MEDIA_ROOT=self.folder))

        self.client.force_login(User.objects.create_user("tester"))
        target = Target.objects.create(name="Acme")
        self.finding = Finding.objects.create(target=target, title="IDOR", vuln_class="access")

    def attach(self, name, content):
        return self.client.post(
            self.finding.get_absolute_url(), {"file": SimpleUploadedFile(name, content), "note": ""}
        )

    def download(self):
        response = self.client.get(reverse("evidence_file", args=[Evidence.objects.get().pk]))
        body = b"".join(response.streaming_content)
        return response, body

    def test_stored_under_a_random_name_with_its_hash(self):
        self.assertRedirects(self.attach("proof.png", PNG), self.finding.get_absolute_url())
        item = Evidence.objects.get()
        self.assertEqual(item.name, "proof.png")
        self.assertNotIn("proof", item.file.name)
        self.assertEqual(item.sha256, hashlib.sha256(PNG).hexdigest())
        saved = self.folder / item.file.name
        self.assertEqual(saved.read_bytes(), PNG)
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)

    def test_images_open_in_the_browser(self):
        self.attach("proof.png", PNG)
        response, body = self.download()
        self.assertEqual(response["Content-Type"], "image/png")
        self.assertTrue(response["Content-Disposition"].startswith("inline"))
        self.assertEqual(body, PNG)

    def test_html_dressed_up_as_an_image_only_downloads(self):
        self.attach("poc.png", b"<script>alert(document.domain)</script>")
        response, _ = self.download()
        self.assertEqual(response["Content-Type"], "application/octet-stream")
        self.assertTrue(response["Content-Disposition"].startswith("attachment"))
        self.assertEqual(response["X-Content-Type-Options"], "nosniff")

    def test_download_needs_login(self):
        self.attach("proof.png", PNG)
        self.client.logout()
        response = self.client.get(reverse("evidence_file", args=[Evidence.objects.get().pk]))
        self.assertEqual(response.status_code, 302)

    def test_deleting_the_finding_removes_the_file(self):
        self.attach("proof.png", PNG)
        saved = self.folder / Evidence.objects.get().file.name
        with self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("finding_delete", args=[self.finding.pk]))
        self.assertFalse(Evidence.objects.exists())
        self.assertFalse(saved.exists())

    def test_oversized_file_is_refused(self):
        with patch("journal.forms.MAX_BYTES", 10):
            response = self.attach("big.bin", b"x" * 11)
        self.assertContains(response, "Keep files under")
        self.assertFalse(Evidence.objects.exists())
