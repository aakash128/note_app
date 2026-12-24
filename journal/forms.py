from django import forms
from django.core.exceptions import ValidationError

from . import cvss
from .files import MAX_BYTES
from .models import Check, Finding, Note, Tag, Target, VulnClass


class TargetForm(forms.ModelForm):
    class Meta:
        model = Target
        fields = ["name", "platform", "program_url", "in_scope", "out_of_scope", "rules"]
        widgets = {
            "in_scope": forms.Textarea(attrs={"rows": 5}),
            "out_of_scope": forms.Textarea(attrs={"rows": 3}),
            "rules": forms.Textarea(attrs={"rows": 4}),
        }


class CheckForm(forms.ModelForm):
    class Meta:
        model = Check
        fields = ["endpoint", "vuln_class", "result", "tried", "notes"]
        widgets = {
            "endpoint": forms.TextInput(attrs={"placeholder": "GET /api/orders/{id}"}),
            "tried": forms.Textarea(
                attrs={"rows": 3, "placeholder": "Swapped id 1001 for 1002 using a second test account"}
            ),
            "notes": forms.Textarea(attrs={"rows": 2}),
        }


class FindingForm(forms.ModelForm):
    """Finding fields plus one dropdown for each CVSS base metric."""

    class Meta:
        model = Finding
        fields = [
            "target", "title", "vuln_class", "status", "endpoint",
            "summary", "steps", "impact", "remediation", "report_url",
        ]
        widgets = {
            "summary": forms.Textarea(attrs={"rows": 3}),
            "steps": forms.Textarea(attrs={"rows": 10}),
            "impact": forms.Textarea(attrs={"rows": 3}),
            "remediation": forms.Textarea(attrs={"rows": 3}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        current = cvss.parse(self.instance.cvss_vector) if self.instance.cvss_vector else {}
        for key, (label, options) in cvss.METRICS.items():
            self.fields[f"cvss_{key}"] = forms.ChoiceField(
                label=label,
                required=False,
                choices=[("", "Not set"), *((code, name) for code, (name, _) in options.items())],
                initial=current.get(key, ""),
            )

    def clean(self):
        data = super().clean()
        picked = {key: data.get(f"cvss_{key}") for key in cvss.METRICS}
        if all(picked.values()):
            self.instance.cvss_vector = cvss.build(picked)
        elif any(picked.values()):
            raise ValidationError("Set all eight CVSS metrics, or leave them all on Not set.")
        else:
            self.instance.cvss_vector = ""
        return data

    # The template lays the form out in three blocks.
    def main_fields(self):
        return [self[name] for name in ("target", "title", "vuln_class", "status", "endpoint")]

    def metric_fields(self):
        return [self[f"cvss_{key}"] for key in cvss.METRICS]

    def writeup_fields(self):
        return [self[name] for name in ("summary", "steps", "impact", "remediation", "report_url")]


class NoteForm(forms.ModelForm):
    tag_list = forms.CharField(
        label="Tags", required=False, help_text="Comma separated, for example: jwt, linux, recon"
    )

    class Meta:
        model = Note
        fields = ["title", "body", "source"]
        widgets = {"body": forms.Textarea(attrs={"rows": 16})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk:
            self.initial["tag_list"] = ", ".join(tag.name for tag in self.instance.tags.all())

    def clean_tag_list(self):
        names = {part.strip().lower() for part in self.cleaned_data["tag_list"].split(",")}
        names.discard("")
        if any(len(name) > 40 for name in names):
            raise ValidationError("Keep each tag to 40 characters or fewer.")
        return sorted(names)

    def save(self):
        note = super().save()
        note.tags.set([Tag.objects.get_or_create(name=name)[0] for name in self.cleaned_data["tag_list"]])
        return note


class EvidenceForm(forms.Form):
    file = forms.FileField()
    note = forms.CharField(max_length=200, required=False, help_text="What this file proves.")

    def clean_file(self):
        upload = self.cleaned_data["file"]
        if upload.size > MAX_BYTES:
            raise ValidationError(f"Keep files under {MAX_BYTES // 1024 // 1024} MB.")
        return upload


class FilterForm(forms.Form):
    target = forms.ModelChoiceField(Target.objects.all(), required=False, empty_label="All targets")
    vuln_class = forms.ChoiceField(
        label="Class", required=False, choices=[("", "All classes"), *VulnClass.choices]
    )


class CheckFilterForm(FilterForm):
    result = forms.ChoiceField(required=False, choices=[("", "Any result"), *Check.Result.choices])


class FindingFilterForm(FilterForm):
    status = forms.ChoiceField(required=False, choices=[("", "Any status"), *Finding.Status.choices])
