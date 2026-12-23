from django.urls import path

from . import views

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("targets/", views.TargetList.as_view(), name="target_list"),
    path("targets/new/", views.TargetCreate.as_view(), name="target_new"),
    path("targets/<int:pk>/", views.target_detail, name="target_detail"),
    path("targets/<int:pk>/edit/", views.TargetUpdate.as_view(), name="target_edit"),
    path("targets/<int:pk>/delete/", views.TargetDelete.as_view(), name="target_delete"),
]
