from django.test import TestCase
from django.urls import reverse


class AccessTests(TestCase):
    def test_dashboard_needs_login(self):
        response = self.client.get(reverse("dashboard"))
        self.assertRedirects(response, "/login/?next=/")

    def test_unknown_host_is_rejected(self):
        with self.assertLogs("django.security.DisallowedHost", "ERROR"):
            response = self.client.get("/login/", headers={"host": "evil.example"})
        self.assertEqual(response.status_code, 400)

    def test_notes_localhost_is_allowed(self):
        response = self.client.get("/login/", headers={"host": "notes.localhost:8000"})
        self.assertEqual(response.status_code, 200)

    def test_security_headers_are_set(self):
        response = self.client.get("/login/")
        self.assertIn("default-src 'self'", response["Content-Security-Policy"])
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertEqual(response["X-Content-Type-Options"], "nosniff")
