from django import forms

from .models import Check, Target, VulnClass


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


class CheckFilterForm(forms.Form):
    target = forms.ModelChoiceField(Target.objects.all(), required=False, empty_label="All targets")
    vuln_class = forms.ChoiceField(
        label="Class", required=False, choices=[("", "All classes"), *VulnClass.choices]
    )
    result = forms.ChoiceField(required=False, choices=[("", "Any result"), *Check.Result.choices])
