from django.shortcuts import get_object_or_404, render
from django.urls import reverse_lazy
from django.views.generic import CreateView, DeleteView, ListView, UpdateView

from .forms import TargetForm
from .models import Target


def dashboard(request):
    return render(request, "journal/dashboard.html")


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


def target_detail(request, pk):
    target = get_object_or_404(Target, pk=pk)
    return render(request, "journal/target_detail.html", {"target": target})
