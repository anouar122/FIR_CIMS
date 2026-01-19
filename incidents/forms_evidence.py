# incidents/forms_evidence.py
# -*- coding: utf-8 -*-
"""
Forms for Enhanced Evidence Management
Master Thesis Enhancement by Anouar
"""

from django import forms
from incidents.models import EnhancedEvidence


class EnhancedEvidenceForm(forms.ModelForm):
    """
    Form for uploading evidence with automatic hash calculation
    """
    
    class Meta:
        model = EnhancedEvidence
        fields = ['file', 'category', 'description']
        widgets = {
            'file': forms.FileInput(attrs={
                'class': 'form-control',
                'accept': '*/*'
            }),
            'category': forms.Select(attrs={
                'class': 'form-select'
            }),
            'description': forms.Textarea(attrs={
                'class': 'form-control',
                'rows': 3,
                'placeholder': 'Enter evidence description...'
            }),
        }
        labels = {
            'file': 'Evidence File',
            'category': 'Evidence Category',
            'description': 'Description',
        }