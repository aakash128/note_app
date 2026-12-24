from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from journal.models import Check, Finding, Note, Tag, Target


class SearchAndDashboardTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_user("tester"))
        target = Target.objects.create(name="Acme", in_scope="api.acme.test")
        Check.objects.create(target=target, vuln_class="ssrf", endpoint="/fetch?url=", tried="metadata IP")
        Finding.objects.create(target=target, title="IDOR on invoices", vuln_class="access")
        note = Note.objects.create(title="Cookie flags", body="SameSite stops some CSRF.")
        note.tags.add(Tag.objects.create(name="web"), Tag.objects.create(name="webauthn"))

    def search(self, query):
        return self.client.get(reverse("search"), {"q": query}).context

    def test_finds_each_kind_of_record(self):
        self.assertEqual(len(self.search("acme")["targets"]), 1)
        self.assertEqual(len(self.search("invoices")["findings"]), 1)
        self.assertEqual(len(self.search("METADATA")["checks"]), 1)
        self.assertEqual(len(self.search("samesite")["notes"]), 1)

    def test_class_code_and_tags_match(self):
        self.assertEqual(len(self.search("ssrf")["checks"]), 1)
        # Two tags match, but the note is listed once.
        self.assertEqual(len(self.search("web")["notes"]), 1)

    def test_query_is_escaped_on_the_page(self):
        page = self.client.get(reverse("search"), {"q": '"><script>alert(1)</script>'})
        self.assertNotContains(page, "<script>alert(1)</script>")

    def test_dashboard_lists_drafts_and_retests(self):
        page = self.client.get(reverse("dashboard"))
        self.assertContains(page, "IDOR on invoices")
        self.assertContains(page, "/fetch?url=")
        self.assertContains(page, "Cookie flags")
