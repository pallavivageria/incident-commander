variable "project_id" {
  description = "Google Cloud project ID where IncidentCommander resources are provisioned."
  type        = string
}

variable "region" {
  description = "Primary Google Cloud region for Cloud Run, Cloud SQL, and Vertex AI."
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "dev"
}

variable "service_name" {
  description = "Base name for Cloud Run service, IAM service account, and secrets."
  type        = string
  default     = "incident-commander"
}

variable "container_image" {
  description = "Fully qualified Artifact Registry container image URI for IncidentCommander."
  type        = string
}

variable "cloudsql_tier" {
  description = "Cloud SQL PostgreSQL machine tier."
  type        = string
  default     = "db-custom-1-3840"
}

variable "min_instances" {
  description = "Minimum warm Cloud Run instances."
  type        = number
  default     = 0
}

variable "max_instances" {
  description = "Maximum Cloud Run autoscaling instances."
  type        = number
  default     = 5
}

variable "enable_model_armor" {
  description = "Enable Google Cloud Model Armor prompt screening in before_model_callback."
  type        = bool
  default     = true
}

variable "model_armor_template_id" {
  description = "Optional Model Armor template resource name."
  type        = string
  default     = ""
}

variable "vertex_agent_engine_id" {
  description = "Optional Vertex AI Agent Engine ID for managed Memory Bank & Session Service."
  type        = string
  default     = ""
}
