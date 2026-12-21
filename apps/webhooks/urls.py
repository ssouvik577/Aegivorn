from django.urls import path

from apps.webhooks import views

app_name = "webhooks"

urlpatterns = [
    path("new/", views.WebhookCreateView.as_view(), name="create"),
    path("<uuid:webhook_id>/edit/", views.WebhookEditView.as_view(), name="edit"),
    path("<uuid:webhook_id>/delete/", views.WebhookDeleteView.as_view(), name="delete"),
    path("<uuid:webhook_id>/test/", views.WebhookTestView.as_view(), name="test"),
    path("<uuid:webhook_id>/deliveries/", views.DeliveryListView.as_view(), name="deliveries"),
]
