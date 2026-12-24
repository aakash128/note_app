from django.urls import path

from . import views

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("targets/", views.TargetList.as_view(), name="target_list"),
    path("targets/new/", views.TargetCreate.as_view(), name="target_new"),
    path("targets/<int:pk>/", views.target_detail, name="target_detail"),
    path("targets/<int:pk>/edit/", views.TargetUpdate.as_view(), name="target_edit"),
    path("targets/<int:pk>/delete/", views.TargetDelete.as_view(), name="target_delete"),
    path("log/", views.check_list, name="check_list"),
    path("log/<int:pk>/edit/", views.CheckUpdate.as_view(), name="check_edit"),
    path("log/<int:pk>/delete/", views.CheckDelete.as_view(), name="check_delete"),
    path("findings/", views.finding_list, name="finding_list"),
    path("findings/new/", views.FindingCreate.as_view(), name="finding_new"),
    path("findings/<int:pk>/", views.finding_detail, name="finding_detail"),
    path("findings/<int:pk>/report/", views.finding_report, name="finding_report"),
    path("findings/<int:pk>/edit/", views.FindingUpdate.as_view(), name="finding_edit"),
    path("findings/<int:pk>/delete/", views.FindingDelete.as_view(), name="finding_delete"),
    path("evidence/<int:pk>/", views.evidence_file, name="evidence_file"),
    path("evidence/<int:pk>/delete/", views.EvidenceDelete.as_view(), name="evidence_delete"),
]
