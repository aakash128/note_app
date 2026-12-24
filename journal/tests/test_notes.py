from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from journal.models import Note
from journal.templatetags.markdown_tags import markdown


class MarkdownTests(SimpleTestCase):
    def test_raw_html_is_shown_as_text(self):
        for payload in ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg onload=alert(1)>"]:
            with self.subTest(payload):
                html = markdown(payload)
                self.assertIn("&lt;", html)
                self.assertNotIn("<script", html)
                self.assertNotIn("<img", html)
                self.assertNotIn("<svg", html)

    def test_script_links_are_not_made_clickable(self):
        for text in ["[x](javascript:alert(1))", "[x](JaVaScRiPt:alert(1))", "[x](data:text/html,hi)"]:
            with self.subTest(text):
                self.assertNotIn("href=", markdown(text))

    def test_normal_markdown_works(self):
        self.assertIn("<pre><code", markdown("```\nnmap -sV 10.0.0.1\n```"))
        self.assertIn("<table>", markdown("|a|b|\n|-|-|\n|1|2|"))
        self.assertIn("<br", markdown("line one\nline two"))


class NoteTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_user("tester"))

    def add(self, title, tags, body="text"):
        return self.client.post(reverse("note_new"), {"title": title, "body": body, "tag_list": tags})

    def test_tags_are_lowercased_and_deduplicated(self):
        response = self.add("JWT tricks", "JWT, jwt , auth,,")
        note = Note.objects.get()
        self.assertRedirects(response, note.get_absolute_url())
        self.assertEqual([tag.name for tag in note.tags.all()], ["auth", "jwt"])

    def test_editing_shows_and_replaces_tags(self):
        self.add("JWT tricks", "jwt, auth")
        note = Note.objects.get()
        url = reverse("note_edit", args=[note.pk])
        self.assertContains(self.client.get(url), 'value="auth, jwt"')
        self.client.post(url, {"title": "JWT tricks", "body": "text", "tag_list": "web"})
        self.assertEqual([tag.name for tag in note.tags.all()], ["web"])

    def test_filter_by_tag(self):
        self.add("About tokens", "jwt")
        self.add("About shells", "linux")
        page = self.client.get(reverse("note_list"), {"tag": "linux"})
        self.assertContains(page, "About shells")
        self.assertNotContains(page, "About tokens")
