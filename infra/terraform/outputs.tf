output "cloud_run_service_uri" {
  description = "HTTPS endpoint of the deployed IncidentCommander Cloud Run service."
  value       = google_cloud_run_v2_service.incident_commander.uri
}

output "runtime_service_account_email" {
  description = "Least-privilege service account email assigned to IncidentCommander."
  value       = google_service_account.agent_runtime.email
}

output "artifact_registry_repository" {
  description = "Artifact Registry repository path for container image pushes."
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.agent_images.repository_id}"
}

output "cloud_sql_connection_name" {
  description = "Cloud SQL PostgreSQL connection name backing ADK DatabaseSessionService."
  value       = google_sql_database_instance.sessions.connection_name
}

output "secret_manager_ids" {
  description = "Secret Manager secret identifiers provisioned for runtime credentials."
  value = {
    gemini_api_key = google_secret_manager_secret.gemini_api_key.secret_id
    database_url   = google_secret_manager_secret.database_url.secret_id
  }
}
