from decimal import Decimal

from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from journal.models import Check, Finding, Target

IDOR = {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"}


class FindingTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_user("tester"))
        self.target = Target.objects.create(name="Acme")

    def form_data(self, **extra):
        data = {"target": self.target.pk, "title": "IDOR on orders", "vuln_class": "access", "status": "draft"}
        data.update({f"cvss_{key}": code for key, code in IDOR.items()})
        data.update(extra)
        return data

    def test_score_comes_from_the_dropdowns(self):
        response = self.client.post(reverse("finding_new"), self.form_data())
        finding = Finding.objects.get()
        self.assertRedirects(response, finding.get_absolute_url())
        self.assertEqual(finding.cvss_score, Decimal("6.5"))
        self.assertEqual(finding.severity, "medium")

    def test_edit_keeps_the_picks_and_rescores(self):
        self.client.post(reverse("finding_new"), self.form_data())
        finding = Finding.objects.get()
        url = reverse("finding_edit", args=[finding.pk])
        self.assertEqual(self.client.get(url).context["form"]["cvss_C"].value(), "H")
        self.client.post(url, self.form_data(cvss_C="L"))
        finding.refresh_from_db()
        self.assertEqual(finding.cvss_score, Decimal("4.3"))

    def test_half_filled_cvss_is_an_error(self):
        response = self.client.post(reverse("finding_new"), self.form_data(cvss_A=""))
        self.assertContains(response, "Set all eight CVSS metrics")
        self.assertFalse(Finding.objects.exists())

    def test_cvss_is_optional(self):
        blank = {f"cvss_{key}": "" for key in IDOR}
        self.client.post(reverse("finding_new"), self.form_data(**blank))
        finding = Finding.objects.get()
        self.assertIsNone(finding.cvss_score)
        self.assertContains(self.client.get(finding.get_absolute_url()), "Not scored")

    def test_prefill_from_a_test_log_entry(self):
        check = Check.objects.create(
            target=self.target, vuln_class="xss", endpoint="/q", tried="<svg onload=alert(1)>", result="vulnerable"
        )
        form = self.client.get(reverse("finding_new"), {"check": check.pk}).context["form"]
        self.assertEqual(form.initial["steps"], "<svg onload=alert(1)>")
        self.assertEqual(form.initial["target"], self.target.pk)

    def test_bad_prefill_ids_are_ignored(self):
        for value in ["abc", "1 OR 1=1", "9" * 30]:
            with self.subTest(value):
                response = self.client.get(reverse("finding_new"), {"check": value, "target": value})
                self.assertEqual(response.status_code, 200)

    def test_highest_score_first_and_unscored_last(self):
        for title, vector in [("none", ""), ("low", "C:L"), ("high", "C:H")]:
            metrics = f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/{vector}/I:N/A:N" if vector else ""
            Finding.objects.create(target=self.target, title=title, vuln_class="other", cvss_vector=metrics)
        self.assertEqual([f.title for f in Finding.objects.all()], ["high", "low", "none"])

    def test_target_with_findings_is_not_deleted(self):
        Finding.objects.create(target=self.target, title="x", vuln_class="other")
        self.client.post(reverse("target_delete", args=[self.target.pk]))
        self.assertTrue(Target.objects.exists())
