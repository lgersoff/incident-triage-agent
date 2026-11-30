variable "project_id" {
  description = "Synthetic/sandbox GCP project ID for deploying the Incident Triage Agent."
  type        = string
}

variable "region" {
  description = "GCP region for Cloud Run and Cloud SQL resources."
  type        = string
  default     = "us-central1"
}

variable "service_name" {
  description = "Base name for Cloud Run service, service account, and session database."
  type        = string
  default     = "incident-triage-agent"
}

variable "container_image" {
  description = "Container image URI built from Dockerfile (e.g., us-central1-docker.pkg.dev/...)."
  type        = string
}
