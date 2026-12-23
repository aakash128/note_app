from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from journal.models import Check, Target


class CheckTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_user("tester"))
        self.target = Target.objects.create(name="Acme")

    def add(self, **extra):
        data = {"endpoint": "/search?q=", "vuln_class": "xss", "result": "safe", "tried": "test", **extra}
        return self.client.post(self.target.get_absolute_url(), data)

    def test_add_from_target_page(self):
        self.assertRedirects(self.add(), self.target.get_absolute_url())
        self.assertEqual(self.target.checks.get().vuln_class, "xss")

    def test_saved_payload_is_shown_as_text(self):
        self.add(tried="<script>alert(1)</script>")
        page = self.client.get(self.target.get_absolute_url())
        self.assertContains(page, "&lt;script&gt;alert(1)&lt;/script&gt;")
        self.assertNotContains(page, "<script>alert(1)</script>")

    def test_filter_by_result(self):
        self.add(endpoint="/one", result="safe")
        self.add(endpoint="/two", result="retest")
        page = self.client.get(reverse("check_list"), {"result": "retest"})
        self.assertContains(page, "/two")
        self.assertNotContains(page, "/one")

    def test_junk_filter_values_do_not_crash(self):
        page = self.client.get(reverse("check_list"), {"target": "1' OR '1'='1", "result": "x"})
        self.assertEqual(page.status_code, 200)

    def test_target_with_entries_is_not_deleted(self):
        self.add()
        self.client.post(reverse("target_delete", args=[self.target.pk]))
        self.assertTrue(Target.objects.exists())
        self.assertTrue(Check.objects.exists())
