from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from journal.forms import TargetForm
from journal.models import Target


class TargetTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_user("tester"))

    def test_create_and_view(self):
        response = self.client.post(
            reverse("target_new"),
            {"name": "Acme", "platform": "hackerone", "in_scope": "*.acme.test"},
        )
        target = Target.objects.get()
        self.assertRedirects(response, target.get_absolute_url())
        self.assertContains(self.client.get(target.get_absolute_url()), "*.acme.test")

    def test_delete_asks_first(self):
        target = Target.objects.create(name="Acme")
        url = reverse("target_delete", args=[target.pk])
        self.assertContains(self.client.get(url), 'Delete "Acme"?')
        self.assertTrue(Target.objects.exists())
        self.client.post(url)
        self.assertFalse(Target.objects.exists())

    def test_program_url_cannot_be_javascript(self):
        form = TargetForm({"name": "x", "platform": "other", "program_url": "javascript:alert(1)"})
        self.assertIn("program_url", form.errors)
