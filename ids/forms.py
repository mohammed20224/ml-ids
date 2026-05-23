from django import forms
from django.contrib.auth.forms import UserCreationForm, PasswordChangeForm
from django.contrib.auth import get_user_model

from .models import SavedConfiguration, UserProfile


class LoginForm(forms.Form):
    """نموذج تسجيل الدخول المخصص"""
    username_or_email = forms.CharField(
        label="Username or Email",
        max_length=254,
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Enter your username or email',
            'autocomplete': 'username'
        })
    )
    password = forms.CharField(
        label="Password",
        widget=forms.PasswordInput(attrs={
            'class': 'form-control',
            'placeholder': 'Enter your password',
            'autocomplete': 'current-password'
        })
    )


class RegistrationForm(UserCreationForm):
    email = forms.EmailField(required=True)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs.setdefault("class", "form-control")

    class Meta:
        model = get_user_model()
        fields = ("username", "email", "password1", "password2")


class CustomPasswordChangeForm(PasswordChangeForm):
    """نموذج تغيير كلمة المرور المخصص"""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs.setdefault("class", "form-control")




class UserProfileForm(forms.ModelForm):
    username = forms.CharField(
        max_length=150,
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Enter username'
        })
    )
    email = forms.EmailField(
        widget=forms.EmailInput(attrs={
            'class': 'form-control',
            'placeholder': 'Enter email address'
        })
    )

    class Meta:
        model = UserProfile
        fields = ("display_name", "organization", "role")

    def __init__(self, *args, **kwargs):
        self.user = kwargs.pop('user', None)
        super().__init__(*args, **kwargs)
        
        # تعيين قيم المستخدم الحالية
        if self.user:
            self.fields['username'].initial = self.user.username
            self.fields['email'].initial = self.user.email
        
        # تطبيق فئة form-control على جميع الحقول
        for field in self.fields.values():
            field.widget.attrs.setdefault("class", "form-control")

    def clean_username(self):
        """التحقق من عدم وجود username مكرر"""
        username = self.cleaned_data.get('username')
        User = get_user_model()
        
        if username and self.user and User.objects.filter(username=username).exclude(pk=self.user.pk).exists():
            raise forms.ValidationError("This username is already taken.")
        return username

    def clean_email(self):
        """التحقق من عدم وجود email مكرر"""
        email = self.cleaned_data.get('email')
        User = get_user_model()
        
        if email and self.user and User.objects.filter(email=email).exclude(pk=self.user.pk).exists():
            raise forms.ValidationError("This email is already registered.")
        return email

    def save(self, commit=True):
        instance = super().save(commit=False)
        
        # تحديث بيانات المستخدم
        if self.user:
            self.user.username = self.cleaned_data.get('username')
            self.user.email = self.cleaned_data.get('email')
            if commit:
                self.user.save()
        
        if commit:
            instance.save()
        return instance


class SavedConfigurationForm(forms.ModelForm):
    class Meta:
        model = SavedConfiguration
        fields = ("name", "config", "is_active")
        widgets = {
            "config": forms.Textarea(attrs={"rows": 6}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for name, field in self.fields.items():
            if name == "is_active":
                field.widget.attrs.setdefault("class", "form-check-input")
            else:
                field.widget.attrs.setdefault("class", "form-control")
