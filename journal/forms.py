from django import forms

from .models import Target


class TargetForm(forms.ModelForm):
    class Meta:
        model = Target
        fields = ["name", "platform", "program_url", "in_scope", "out_of_scope", "rules"]
        widgets = {
            "in_scope": forms.Textarea(attrs={"rows": 5}),
            "out_of_scope": forms.Textarea(attrs={"rows": 3}),
            "rules": forms.Textarea(attrs={"rows": 4}),
        }
