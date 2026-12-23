from django.contrib import messages
from django.db.models import ProtectedError
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse_lazy
from django.views.generic import CreateView, DeleteView, ListView, UpdateView

from .forms import CheckFilterForm, CheckForm, TargetForm
from .models import Check, Target


def dashboard(request):
    return render(request, "journal/dashboard.html")


def filter_by(queryset, form):
    """Apply each filled-in field of a GET filter form. Bad values are ignored."""
    form.is_valid()
    for field, value in form.cleaned_data.items():
        if value not in (None, ""):
            queryset = queryset.filter(**{field: value})
    return queryset


# Targets


class TargetList(ListView):
    model = Target


class TargetCreate(CreateView):
    model = Target
    form_class = TargetForm
    template_name = "journal/form.html"
    extra_context = {"heading": "New target"}


class TargetUpdate(UpdateView):
    model = Target
    form_class = TargetForm
    template_name = "journal/form.html"
    extra_context = {"heading": "Edit target"}


class TargetDelete(DeleteView):
    model = Target
    template_name = "journal/confirm_delete.html"
    success_url = reverse_lazy("target_list")

    def form_valid(self, form):
        try:
            return super().form_valid(form)
        except ProtectedError:
            messages.error(self.request, "Delete this target's test entries first.")
            return redirect(self.object)


def target_detail(request, pk):
    """Target page. Posting to it adds an entry to the test log."""
    target = get_object_or_404(Target, pk=pk)
    check_form = CheckForm(request.POST or None)
    if check_form.is_valid():
        entry = check_form.save(commit=False)
        entry.target = target
        entry.save()
        messages.success(request, "Added to the test log.")
        return redirect(target)
    return render(request, "journal/target_detail.html", {"target": target, "check_form": check_form})


# Test log


def check_list(request):
    form = CheckFilterForm(request.GET)
    checks = filter_by(Check.objects.select_related("target"), form)
    return render(request, "journal/check_list.html", {"checks": checks, "filter_form": form})


class CheckUpdate(UpdateView):
    model = Check
    form_class = CheckForm
    template_name = "journal/form.html"
    extra_context = {"heading": "Edit test entry"}


class CheckDelete(DeleteView):
    model = Check
    template_name = "journal/confirm_delete.html"

    def get_success_url(self):
        return self.object.target.get_absolute_url()
