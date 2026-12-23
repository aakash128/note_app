from django.db import models
from django.urls import reverse


class Target(models.Model):
    """A program, client or lab box, with its scope."""

    class Platform(models.TextChoices):
        HACKERONE = "hackerone", "HackerOne"
        BUGCROWD = "bugcrowd", "Bugcrowd"
        INTIGRITI = "intigriti", "Intigriti"
        YESWEHACK = "yeswehack", "YesWeHack"
        CLIENT = "client", "Client pentest"
        LAB = "lab", "Lab / CTF"
        OTHER = "other", "Other"

    name = models.CharField(max_length=100)
    platform = models.CharField(max_length=20, choices=Platform, default=Platform.OTHER)
    program_url = models.URLField("program URL", blank=True)
    in_scope = models.TextField(blank=True, help_text="One asset per line.")
    out_of_scope = models.TextField(blank=True)
    rules = models.TextField(
        blank=True,
        help_text="Rate limits, banned tests, required headers, test accounts.",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("target_detail", args=[self.pk])


class VulnClass(models.TextChoices):
    ACCESS = "access", "Broken access control / IDOR"
    XSS = "xss", "Cross-site scripting"
    INJECTION = "injection", "SQL / NoSQL injection"
    SSRF = "ssrf", "SSRF"
    AUTH = "auth", "Authentication / session"
    CSRF = "csrf", "CSRF"
    RCE = "rce", "Command injection / RCE"
    FILE = "file", "File upload / path traversal"
    REDIRECT = "redirect", "Open redirect"
    LOGIC = "logic", "Business logic"
    INFO = "info", "Information disclosure"
    CONFIG = "config", "Security misconfiguration"
    RECON = "recon", "Recon"
    OTHER = "other", "Other"


class Check(models.Model):
    """One thing you tried on a target, and what happened."""

    class Result(models.TextChoices):
        VULNERABLE = "vulnerable", "Vulnerable"
        SAFE = "safe", "Not vulnerable"
        RETEST = "retest", "Needs another look"
        BLOCKED = "blocked", "Blocked (WAF or rate limit)"

    target = models.ForeignKey(Target, on_delete=models.PROTECT, related_name="checks")
    endpoint = models.CharField(max_length=500, blank=True, help_text="URL, parameter or feature.")
    vuln_class = models.CharField("class", max_length=20, choices=VulnClass)
    tried = models.TextField("what you tried", help_text="Payload or technique.")
    result = models.CharField(max_length=12, choices=Result, default=Result.RETEST)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.get_vuln_class_display()} on {self.endpoint or self.target}"

    def get_absolute_url(self):
        return self.target.get_absolute_url()
