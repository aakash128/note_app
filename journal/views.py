from django.shortcuts import render


def dashboard(request):
    return render(request, "journal/dashboard.html")
