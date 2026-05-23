import csv
import io
import json
from collections import Counter
from datetime import datetime, timedelta

from django.contrib import messages
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required, user_passes_test
from django.db.models import Count, Q
from django.http import HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone

from .forms import RegistrationForm, SavedConfigurationForm, UserProfileForm, CustomPasswordChangeForm
from .models import Alert, CapturedTraffic, DetectionLog, SavedConfiguration, SystemStatistics, UserProfile
from .services import attacks, demo, ml, replay
from .services.capture import packet_capture
from .services.alert_engine import alert_engine


def role_required(roles):
    return user_passes_test(lambda user: getattr(user, "userprofile", None) and user.userprofile.role in roles)


def login_view(request):
    if request.user.is_authenticated:
        return redirect("dashboard")

    if request.method == "POST":
        username_or_email = request.POST.get("username", "").strip()
        password = request.POST.get("password", "").strip()
        
        # محاولة المصادقة باستخدام اسم المستخدم أولاً
        user = authenticate(request, username=username_or_email, password=password)
        
        # إذا فشل، حاول باستخدام البريد الإلكتروني
        if user is None:
            try:
                from django.contrib.auth import get_user_model
                User = get_user_model()
                user_obj = User.objects.get(email=username_or_email)
                user = authenticate(request, username=user_obj.username, password=password)
            except User.DoesNotExist:
                user = None
        
        if user is not None:
            login(request, user)
            return redirect("dashboard")
        else:
            # عرض الأخطاء في النموذج بدلاً من الرسائل العامة
            context = {
                "username_error": True if not user else False,
                "password_error": True if username_or_email and not user else False,
                "username": username_or_email,
            }
            return render(request, "ids/login.html", context)

    return render(request, "ids/login.html")


def register(request):
    if request.user.is_authenticated:
        return redirect("dashboard")

    if request.method == "POST":
        form = RegistrationForm(request.POST)
        if form.is_valid():
            # التحقق من عدم وجود بريد إلكتروني مكرر
            from django.contrib.auth import get_user_model
            User = get_user_model()
            email = form.cleaned_data.get('email')
            if User.objects.filter(email=email).exists():
                form.add_error('email', "This email address is already registered. Please use a different email or login.")
                return render(request, "ids/register.html", {"form": form})
            
            user = form.save()
            login(request, user)
            return redirect("dashboard")
    else:
        form = RegistrationForm()

    return render(request, "ids/register.html", {"form": form})


@login_required
def logout_view(request):
    logout(request)
    return redirect("login")


@login_required
def profile(request):
    profile_obj, _ = UserProfile.objects.get_or_create(user=request.user)

    if request.method == "POST":
        form = UserProfileForm(request.POST, instance=profile_obj, user=request.user)
        if profile_obj.role != "admin":
            form.fields["role"].disabled = True
        if form.is_valid():
            updated = form.save(commit=False)
            if profile_obj.role != "admin":
                updated.role = profile_obj.role
            updated.save()
            messages.success(request, "Profile updated successfully!")
            return redirect("profile")
    else:
        form = UserProfileForm(instance=profile_obj, user=request.user)
        if profile_obj.role != "admin":
            form.fields["role"].disabled = True

    context = {
        "form": form,
        "user": request.user,
    }
    return render(request, "ids/profile.html", context)


@login_required
def change_password(request):
    if request.method == "POST":
        form = CustomPasswordChangeForm(request.user, request.POST)
        if form.is_valid():
            user = form.save()
            update_session_auth_hash(request, user)
            messages.success(request, "Your password has been changed successfully!")
            return redirect("profile")
        else:
            for field, errors in form.errors.items():
                for error in errors:
                    messages.error(request, error)
    else:
        form = CustomPasswordChangeForm(request.user)

    context = {
        "form": form,
        "user": request.user,
    }
    return render(request, "ids/change_password.html", context)


@login_required
@role_required(["admin", "analyst"])
def saved_configurations(request):
    configs = SavedConfiguration.objects.filter(user=request.user).order_by("-updated_at")

    if request.method == "POST":
        form = SavedConfigurationForm(request.POST)
        if form.is_valid():
            config = form.save(commit=False)
            config.user = request.user
            if config.is_active:
                SavedConfiguration.objects.filter(user=request.user, is_active=True).update(is_active=False)
            config.save()
            messages.success(request, "Configuration saved.")
            return redirect("configs")
    else:
        form = SavedConfigurationForm()

    return render(request, "ids/configs.html", {"configs": configs, "form": form})


@login_required
@role_required(["admin", "analyst"])
def activate_configuration(request, config_id):
    config = SavedConfiguration.objects.filter(user=request.user, id=config_id).first()
    if not config:
        messages.error(request, "Configuration not found.")
        return redirect("configs")

    SavedConfiguration.objects.filter(user=request.user, is_active=True).update(is_active=False)
    config.is_active = True
    config.save()
    messages.success(request, "Configuration activated.")
    return redirect("configs")


@login_required
def dashboard(request):
    """Main dashboard view"""
    return render(request, "ids/dashboard.html")


@login_required
def detection_logs(request):
    """Detection logs page - filtered by current user"""
    logs = CapturedTraffic.objects.filter(user=request.user).order_by("-timestamp")[:200]
    return render(request, "ids/logs.html", {"logs": logs})


@login_required
def analytics(request):
    """Analytics page - filtered by current user"""
    user_traffic = CapturedTraffic.objects.filter(user=request.user)
    total = user_traffic.count()
    attacks = user_traffic.filter(is_attack=True).count()
    attack_counts = (
        user_traffic.filter(is_attack=True)
        .values("label")
        .annotate(count=Count("label"))
    )
    severity_counts = (
        user_traffic.filter(is_attack=True)
        .values("severity")
        .annotate(count=Count("severity"))
    )

    # Calculate detection rate
    detection_rate = round((attacks / total * 100) if total > 0 else 0, 1)

    context = {
        "total": total,
        "normal": user_traffic.filter(is_attack=False).count(),
        "attacks": attacks,
        "detection_rate": detection_rate,
        "attack_counts": list(attack_counts),
        "severity_counts": list(severity_counts),
    }
    return render(request, "ids/analytics.html", context)


@login_required
def architecture(request):
    """System architecture page"""
    return render(request, "ids/architecture.html")


@login_required
def api_traffic(request):
    """API: Get recent traffic - filtered by current user"""
    rows = (
        CapturedTraffic.objects.filter(user=request.user)
        .order_by("-timestamp")
        .values(
            "id",
            "timestamp",
            "src_ip",
            "dst_ip",
            "protocol",
            "src_port",
            "dst_port",
            "length",
            "rate",
            "label",
            "confidence",
            "severity",
            "is_attack",
        )[:20]
    )
    return JsonResponse({"traffic": list(rows)})


@login_required
def api_alerts(request):
    """API: Get recent alerts - filtered by current user"""
    rows = (
        Alert.objects.filter(user=request.user)
        .order_by("-timestamp")
        .values(
            "id",
            "timestamp",
            "level",
            "message",
            "attack_type",
            "confidence",
            "is_active",
        )[:10]
    )
    return JsonResponse({"alerts": list(rows)})


@login_required
def api_stats(request):
    """API: Get system statistics - filtered by current user"""
    user_traffic = CapturedTraffic.objects.filter(user=request.user)
    total = user_traffic.count()
    attacks_count = user_traffic.filter(is_attack=True).count()
    normal_count = total - attacks_count

    if not demo.is_running() and not replay.is_running() and not packet_capture.is_capturing():
        packet_capture.start_capture()

    capture_status = packet_capture.get_status()

    stats = {
        "total": total,
        "normal": normal_count,
        "attacks": attacks_count,
        "demo_running": demo.is_running(),
        "replay_running": replay.is_running(),
        "alert_count": Alert.objects.filter(user=request.user, is_active=True).count(),
        "critical_count": Alert.objects.filter(user=request.user, level="RED", is_active=True).count(),
        "packets_analyzed": total,
        "capture_status": capture_status,
    }
    return JsonResponse(stats)


@login_required
def api_toggle_demo(request):
    """API: Toggle demo mode"""
    if demo.is_running():
        demo.stop_demo()
        return JsonResponse({"status": "stopped"})
    demo.start_demo()
    return JsonResponse({"status": "started"})


@login_required
def api_simulate_attack(request):
    """API: Simulate attack"""
    attack_type = request.GET.get("type", "ddos")

    if attack_type == "ddos":
        attacks.simulate_ddos()
    elif attack_type == "port_scan":
        attacks.simulate_port_scan()
    elif attack_type == "brute_force":
        attacks.simulate_brute_force()
    elif attack_type == "malware":
        attacks.simulate_malware()

    return JsonResponse({"status": "simulating", "type": attack_type})


@login_required
def api_export_csv(request):
    """API: Export detection logs to CSV"""
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="detection_logs.csv"'

    writer = csv.writer(response)
    writer.writerow(
        [
            "Timestamp",
            "Source IP",
            "Destination IP",
            "Protocol",
            "Source Port",
            "Destination Port",
            "Packet Length",
            "Rate",
            "Label",
            "Confidence",
            "Severity",
            "Is Attack",
        ]
    )

    for traffic in CapturedTraffic.objects.filter(user=request.user):
        writer.writerow(
            [
                traffic.timestamp,
                traffic.src_ip,
                traffic.dst_ip,
                traffic.protocol,
                traffic.src_port,
                traffic.dst_port,
                traffic.length,
                traffic.rate,
                traffic.label,
                f"{traffic.confidence:.4f}",
                traffic.severity,
                "Yes" if traffic.is_attack else "No",
            ]
        )

    return response


@login_required
def api_chart_data(request):
    """API: Get chart data - filtered by current user"""
    user_traffic = CapturedTraffic.objects.filter(user=request.user)
    
    # Attack distribution
    attack_dist = (
        user_traffic.filter(is_attack=True)
        .values("label")
        .annotate(count=Count("label"))
    )
    attack_labels = [x["label"] for x in attack_dist]
    attack_values = [x["count"] for x in attack_dist]

    # Time series (last 20 entries)
    traffic_time = user_traffic.order_by("-timestamp")[:20]
    time_labels = [t.timestamp.strftime("%H:%M:%S") for t in reversed(traffic_time)]
    time_attack = [1 if t.is_attack else 0 for t in reversed(traffic_time)]
    time_confidence = [round(t.confidence, 2) for t in reversed(traffic_time)]

    return JsonResponse(
        {
            "attack_labels": attack_labels,
            "attack_values": attack_values,
            "time_labels": time_labels,
            "time_attack": time_attack,
            "time_confidence": time_confidence,
        }
    )


@login_required
def api_threat_level(request):
    """API: Get current threat level"""
    summary = alert_engine.get_threat_summary()
    return JsonResponse(summary)


@login_required
def api_advanced_analytics(request):
    """API: Advanced analytics data"""
    # Attack distribution
    attack_types = (
        CapturedTraffic.objects.filter(is_attack=True)
        .values("label")
        .annotate(count=Count("label"))
        .order_by("-count")
    )

    # Top IPs
    top_src_ips = (
        user_traffic.filter(is_attack=True)
        .values("src_ip")
        .annotate(count=Count("src_ip"))
        .order_by("-count")[:5]
    )

    # Hourly statistics
    now = timezone.now()
    hourly_data = []
    for i in range(24):
        hour_start = now - timedelta(hours=i + 1)
        hour_end = now - timedelta(hours=i)
        count = user_traffic.filter(
            timestamp__gte=hour_start, timestamp__lt=hour_end
        ).count()
        hourly_data.append({
            "hour": hour_start.strftime("%H:00"),
            "count": count
        })

    hourly_data.reverse()

    # Daily statistics
    daily_data = []
    for i in range(7):
        day = now.date() - timedelta(days=i)
        count = user_traffic.filter(timestamp__date=day).count()
        daily_data.append({
            "date": day.strftime("%Y-%m-%d"),
            "count": count
        })

    daily_data.reverse()

    return JsonResponse({
        "attack_types": list(attack_types)[:10],
        "top_src_ips": list(top_src_ips),
        "hourly": hourly_data,
        "daily": daily_data,
    })


@login_required
def api_acknowledge_alert(request):
    """API: Acknowledge alert - filtered by current user"""
    alert_id = request.GET.get("id")
    try:
        alert = Alert.objects.get(id=alert_id, user=request.user)
        if alert_engine.acknowledge_alert(alert_id):
            return JsonResponse({"status": "acknowledged"})
    except Alert.DoesNotExist:
        return JsonResponse({"status": "error"}, status=403)
    return JsonResponse({"status": "error"}, status=400)


@login_required
def api_export_json(request):
    """API: Export to JSON - filtered by current user"""
    data = {
        "exported_at": timezone.now().isoformat(),
        "traffic": list(
            CapturedTraffic.objects.filter(user=request.user).values(
                "timestamp",
                "src_ip",
                "dst_ip",
                "protocol",
                "src_port",
                "dst_port",
                "length",
                "rate",
                "label",
                "confidence",
                "severity",
                "is_attack",
            )
        ),
        "alerts": list(
            Alert.objects.filter(user=request.user).values(
                "timestamp",
                "level",
                "message",
                "attack_type",
                "confidence",
                "is_active",
            )
        ),
    }

    response = HttpResponse(
        json.dumps(data, indent=2, default=str),
        content_type="application/json"
    )
    response["Content-Disposition"] = 'attachment; filename="ids_export.json"'

    return response


@login_required
def api_model_status(request):
    """API: Get ML model status"""
    predictor = ml.Predictor()
    return JsonResponse({
        "model_loaded": predictor.is_model_loaded(),
        "model_type": "Random Forest" if predictor.is_model_loaded() else "Heuristic",
        "fallback_active": not predictor.is_model_loaded(),
    })
