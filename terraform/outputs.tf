output "cloud_run_service_url" {
  description = "HTTPS endpoint of the deployed Incident Triage Agent Cloud Run service."
  value       = google_cloud_run_v2_service.incident_agent.uri
}

output "runtime_service_account_email" {
  description = "Least-privilege service account attached to the agent runtime."
  value       = google_service_account.agent_runtime.email
}

output "session_db_connection_name" {
  description = "Cloud SQL connection name for ADK DatabaseSessionService."
  value       = google_sql_database_instance.agent_sessions.connection_name
}
