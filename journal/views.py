from django.contrib import messages
from django.db.models import ProtectedError, Q
from django.http import FileResponse, Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse_lazy
from django.utils.text import slugify
from django.views.generic import CreateView, DeleteView, ListView, UpdateView

from .files import image_type, sha256_of
from .forms import (
    CheckFilterForm,
    CheckForm,
    EvidenceForm,
    FindingFilterForm,
    FindingForm,
    NoteForm,
    TargetForm,
)
from .models import Check, Evidence, Finding, Note, Tag, Target
from .report import build_report


def dashboard(request):
    context = {
        "stats": [
            ("Targets", Target.objects.count(), "target_list"),
            ("Log entries", Check.objects.count(), "check_list"),
            ("Findings", Finding.objects.count(), "finding_list"),
            ("Notes", Note.objects.count(), "note_list"),
        ],
        "drafts": Finding.objects.filter(status=Finding.Status.DRAFT).select_related("target")[:10],
        "retest": Check.objects.filter(result=Check.Result.RETEST).select_related("target")[:10],
        "notes": Note.objects.prefetch_related("tags")[:5],
    }
    return render(request, "journal/dashboard.html", context)


def matching(query, *fields):
    """A filter that matches the text in any of the given fields."""
    condition = Q()
    for field in fields:
        condition |= Q(**{f"{field}__icontains": query})
    return condition


def search(request):
    query = request.GET.get("q", "").strip()
    context = {"query": query}
    if query:
        same_class = Q(vuln_class__iexact=query)  # so "ssrf" or "xss" finds by class too
        context.update(
            targets=Target.objects.filter(matching(query, "name", "in_scope", "out_of_scope", "rules")),
            findings=Finding.objects.filter(
                matching(query, "title", "endpoint", "summary", "steps", "impact", "remediation")
                | same_class
            ).select_related("target"),
            checks=Check.objects.filter(
                matching(query, "endpoint", "tried", "notes") | same_class
            ).select_related("target"),
            notes=Note.objects.filter(matching(query, "title", "body", "tags__name"))
            .distinct()
            .prefetch_related("tags"),
        )
    return render(request, "journal/search.html", context)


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
            messages.error(self.request, "Delete this target's findings and test entries first.")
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


# Findings


def finding_list(request):
    form = FindingFilterForm(request.GET)
    findings = filter_by(Finding.objects.select_related("target"), form)
    return render(request, "journal/finding_list.html", {"findings": findings, "filter_form": form})


class FindingCreate(CreateView):
    model = Finding
    form_class = FindingForm
    template_name = "journal/finding_form.html"
    extra_context = {"heading": "New finding"}

    def get_initial(self):
        """Prefill from ?target=ID, or from a test log entry with ?check=ID."""
        initial = super().get_initial()
        target_id = self.request.GET.get("target", "")
        if target_id.isdecimal():
            initial["target"] = int(target_id)
        check_id = self.request.GET.get("check", "")
        if check_id.isdecimal():
            check = Check.objects.filter(pk=int(check_id)).first()
            if check:
                initial.update(
                    target=check.target_id,
                    vuln_class=check.vuln_class,
                    endpoint=check.endpoint,
                    steps=check.tried,
                )
        return initial


class FindingUpdate(UpdateView):
    model = Finding
    form_class = FindingForm
    template_name = "journal/finding_form.html"
    extra_context = {"heading": "Edit finding"}


class FindingDelete(DeleteView):
    model = Finding
    template_name = "journal/confirm_delete.html"
    success_url = reverse_lazy("finding_list")


def finding_detail(request, pk):
    """Finding page. Posting to it attaches an evidence file."""
    finding = get_object_or_404(Finding.objects.select_related("target"), pk=pk)
    evidence_form = EvidenceForm(request.POST or None, request.FILES or None)
    if evidence_form.is_valid():
        upload = evidence_form.cleaned_data["file"]
        head = upload.read(12)
        Evidence.objects.create(
            finding=finding,
            file=upload,
            name=upload.name[-200:],
            note=evidence_form.cleaned_data["note"],
            sha256=sha256_of(upload),
            content_type=image_type(head) or "",
        )
        messages.success(request, "Evidence attached.")
        return redirect(finding)
    context = {"finding": finding, "evidence_form": evidence_form}
    return render(request, "journal/finding_detail.html", context)


def finding_report(request, pk):
    """Download the finding as Markdown. Secrets are masked unless ?raw=1."""
    finding = get_object_or_404(Finding.objects.select_related("target"), pk=pk)
    text = build_report(finding, mask=request.GET.get("raw") != "1")
    filename = f"{slugify(finding.title)[:60] or 'finding'}-{finding.pk}.md"
    response = HttpResponse(text, content_type="text/markdown; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


# Evidence


def evidence_file(request, pk):
    """Images open in the browser. Everything else downloads, so an uploaded HTML
    or SVG proof of concept never runs as part of this app."""
    item = get_object_or_404(Evidence, pk=pk)
    try:
        handle = item.file.open("rb")
    except FileNotFoundError:
        raise Http404("The file is missing from the data folder.") from None
    return FileResponse(
        handle,
        as_attachment=not item.content_type,
        filename=item.name,
        content_type=item.content_type or "application/octet-stream",
    )


class EvidenceDelete(DeleteView):
    model = Evidence
    template_name = "journal/confirm_delete.html"

    def get_success_url(self):
        return self.object.finding.get_absolute_url()


# Learning notes


def note_list(request):
    tag = request.GET.get("tag", "")
    notes = Note.objects.prefetch_related("tags")
    if tag:
        notes = notes.filter(tags__name=tag)
    context = {
        "notes": notes,
        "active_tag": tag,
        "tags": Tag.objects.filter(notes__isnull=False).distinct(),
    }
    return render(request, "journal/note_list.html", context)


def note_detail(request, pk):
    note = get_object_or_404(Note, pk=pk)
    return render(request, "journal/note_detail.html", {"note": note})


class NoteCreate(CreateView):
    model = Note
    form_class = NoteForm
    template_name = "journal/form.html"
    extra_context = {"heading": "New note"}


class NoteUpdate(UpdateView):
    model = Note
    form_class = NoteForm
    template_name = "journal/form.html"
    extra_context = {"heading": "Edit note"}


class NoteDelete(DeleteView):
    model = Note
    template_name = "journal/confirm_delete.html"
    success_url = reverse_lazy("note_list")
