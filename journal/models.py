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
