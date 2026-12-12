# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from django.contrib.auth.decorators import login_required, permission_required
from django.http import FileResponse, Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from .approvals import approve
from .exports import export_district
from .models import Application
from .reports import awards_by_district


@login_required
def detail(request, pk):
    application = get_object_or_404(Application, pk=pk)
    # applicants see their own application; officers review everyone's
    if application.applicant != request.user and not request.user.has_perm("awards.view_application"):
        raise Http404
    return render(request, "awards/detail.html", {"application": application})


@require_POST
@permission_required("awards.change_application")
def approve_application(request, pk):
    approve(pk, request.user)
    return redirect("application-detail", pk=pk)


@permission_required("awards.view_application")
def district_report(request):
    return JsonResponse({"awards": awards_by_district(request.GET.get("district", ""))})


@permission_required("awards.view_application")
def district_export(request):
    path = export_district(request.GET.get("district", ""), request.GET.get("format", "csv"))
    return FileResponse(open(path, "rb"))
