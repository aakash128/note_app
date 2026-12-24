from decimal import Decimal

from django.db import models, transaction
from django.db.models.signals import post_delete
from django.dispatch import receiver
from django.urls import reverse

from . import cvss
from .files import evidence_path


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


class Finding(models.Model):
    """A confirmed bug, written up so it can become a report."""

    class Status(models.TextChoices):
        DRAFT = "draft", "Draft"
        REPORTED = "reported", "Reported"
        TRIAGED = "triaged", "Triaged"
        RESOLVED = "resolved", "Resolved"
        DUPLICATE = "duplicate", "Duplicate"
        INFORMATIVE = "informative", "Informative"
        NOT_APPLICABLE = "na", "Not applicable"

    target = models.ForeignKey(Target, on_delete=models.PROTECT, related_name="findings")
    title = models.CharField(
        max_length=200,
        help_text="Say what and where: IDOR in /api/orders exposes other users' invoices",
    )
    vuln_class = models.CharField("class", max_length=20, choices=VulnClass)
    status = models.CharField(max_length=12, choices=Status, default=Status.DRAFT)
    endpoint = models.CharField(max_length=500, blank=True)
    cvss_vector = models.CharField(max_length=60, blank=True, editable=False)
    cvss_score = models.DecimalField(
        max_digits=3, decimal_places=1, null=True, blank=True, editable=False
    )
    summary = models.TextField(blank=True)
    steps = models.TextField("steps to reproduce", blank=True)
    impact = models.TextField(blank=True)
    remediation = models.TextField("suggested fix", blank=True)
    report_url = models.URLField("report link", blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = [models.F("cvss_score").desc(nulls_last=True), "-updated_at"]

    def __str__(self):
        return self.title

    def get_absolute_url(self):
        return reverse("finding_detail", args=[self.pk])

    def save(self, *args, **kwargs):
        # The score is always derived from the vector, never typed in.
        self.cvss_score = (
            Decimal(str(cvss.base_score(self.cvss_vector))) if self.cvss_vector else None
        )
        super().save(*args, **kwargs)

    @property
    def severity(self):
        return cvss.severity(self.cvss_score)


class Evidence(models.Model):
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="evidence")
    file = models.FileField(upload_to=evidence_path)
    name = models.CharField(max_length=200)
    note = models.CharField(max_length=200, blank=True)
    sha256 = models.CharField("SHA-256", max_length=64)
    # Set only for images that are safe to display. Empty means download only.
    content_type = models.CharField(max_length=20, blank=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["uploaded_at", "pk"]
        verbose_name_plural = "evidence"

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return self.finding.get_absolute_url()


@receiver(post_delete, sender=Evidence)
def remove_evidence_file(sender, instance, **kwargs):
    """Runs for single deletes and for cascades from a deleted finding."""
    transaction.on_commit(lambda: instance.file.delete(save=False))


class Tag(models.Model):
    name = models.CharField(max_length=40, unique=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class Note(models.Model):
    """Something you learnt and want to find again."""

    title = models.CharField(max_length=200)
    body = models.TextField("note", help_text="Markdown works here.")
    source = models.URLField(
        "where you learnt it", blank=True, help_text="Write-up, room, video or docs link."
    )
    tags = models.ManyToManyField(Tag, blank=True, related_name="notes")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]

    def __str__(self):
        return self.title

    def get_absolute_url(self):
        return reverse("note_detail", args=[self.pk])
