import time

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from journal.models import Finding, Target
from journal.redact import redact

SECRET = "s3cr3tValue9"


class RedactTests(SimpleTestCase):
    def test_secrets_in_requests_are_masked(self):
        cases = [
            f"Cookie: session={SECRET}; theme=dark",
            f"> Authorization: Bearer {SECRET}",
            f"curl -H 'Cookie: sid={SECRET}' https://acme.test",
            f'curl -H "X-API-Key: {SECRET}" https://acme.test',
            f"curl -b 'session={SECRET}' https://acme.test",
            f"curl -u admin:{SECRET} https://acme.test",
            f"https://admin:{SECRET}@acme.test/",
            f"Set-Cookie: sessionid={SECRET}; Path=/",
            f"GET /callback?access_token={SECRET}&state=1",
            f"username=bob&password={SECRET}",
            f"PHPSESSID={SECRET}",
            f'{{"email": "bob@acme.test", "password": "{SECRET}"}}',
            f'{{"refresh_token":"{SECRET}"}}',
            f"replayed with Bearer {SECRET} an hour later",
            f"headers = {{'Authorization': 'Token {SECRET}'}}",
            f"cookies={{'session': '{SECRET}'}}",
            f"Request had `Cookie: sid={SECRET}` attached",
            f"user=admin&pass={SECRET}",
            f"AWS_SECRET_ACCESS_KEY={SECRET}",
            f"SECRET_KEY = 'abc({SECRET})#x'",
            f'const config = {{ apiKey: "{SECRET}" }};',
            f"curl -sk --user=admin:{SECRET} https://acme.test",
            f"/reset;jsessionid={SECRET}?a=1",
        ]
        for text in cases:
            with self.subTest(text):
                out = redact(text)
                self.assertNotIn(SECRET, out)
                self.assertIn("[REDACTED]", out)

    def test_key_formats_are_masked(self):
        # Built from pieces so secret scanners don't flag this file.
        secrets = [
            "eyJhbGciOiJIUzI1NiJ9." + "eyJ1c2VyIjoiYm9iIn0." + "c2lnbmF0dXJl",
            "AKIA" + "IOSFODNN7EXAMPLE",
            "ghp_" + "a1" * 18,
            "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIabc\n-----END " + "RSA PRIVATE KEY-----",
        ]
        for secret in secrets:
            with self.subTest(secret):
                self.assertNotIn(secret, redact(f"found {secret} in main.js"))

    def test_payloads_and_prose_are_left_alone(self):
        for text in [
            "GET /search?q=<script>alert(1)</script> HTTP/1.1",
            "password=' OR 1=1--",
            "The API uses Bearer authentication.",
            "Token: the value is reflected without encoding.",
            'sqlmap -u "http://acme.test/item?id=1" --batch',
            "- Cookie is missing the Secure flag",
            "GET /api/orders/1002",
            "GET /search?token='+alert(document.domain)+'",
            "GET /report?sid=1002&bypass=true",
            '<input type="password" name="q" value="x">',
            "Send `Authorization: Bearer <token>` with each request.",
        ]:
            with self.subTest(text):
                self.assertEqual(redact(text), text)

    def test_set_cookie_keeps_the_name_and_flags(self):
        self.assertEqual(
            redact("Set-Cookie: sid=abc123; Path=/; Secure"),
            "Set-Cookie: sid=[REDACTED]; Path=/; Secure",
        )

    def test_large_pasted_blobs_finish_quickly(self):
        start = time.monotonic()
        for blob in ["a-" * 50_000, "a." * 50_000, "eyJ-" * 25_000, "token" * 20_000]:
            redact(blob)
        self.assertLess(time.monotonic() - start, 5)


class ReportExportTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_user("tester"))
        self.finding = Finding.objects.create(
            target=Target.objects.create(name="Acme"),
            title="IDOR on orders",
            vuln_class="access",
            endpoint="GET /api/orders/<id>",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            steps=f"GET /api/orders/1002 HTTP/1.1\r\nCookie: session={SECRET}",
        )
        self.url = reverse("finding_report", args=[self.finding.pk])

    def test_download_is_masked_by_default(self):
        response = self.client.get(self.url)
        self.assertEqual(
            response["Content-Disposition"], f'attachment; filename="idor-on-orders-{self.finding.pk}.md"'
        )
        body = response.content.decode()
        self.assertIn("# IDOR on orders", body)
        self.assertIn("Medium (6.5)", body)
        self.assertIn("`GET /api/orders/<id>`", body)
        self.assertIn("Cookie: [REDACTED]", body)
        self.assertNotIn(SECRET, body)
        self.assertNotIn("## Impact", body)  # empty sections are skipped

    def test_unmasked_export_is_opt_in(self):
        self.assertIn(SECRET, self.client.get(self.url, {"raw": "1"}).content.decode())

    def test_export_needs_login(self):
        self.client.logout()
        self.assertEqual(self.client.get(self.url).status_code, 302)
