terraform {
  required_version = ">= 1.6.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

locals {
  required_apis = toset([
    "aiplatform.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudtrace.googleapis.com",
    "dlp.googleapis.com",
    "logging.googleapis.com",
    "modelarmor.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "sqladmin.googleapis.com",
  ])
}

# 1. Enable required Google Cloud APIs
resource "google_project_service" "required" {
  for_each           = local.required_apis
  service            = each.value
  disable_on_destroy = false
}

# 2. Least-privilege runtime Service Account for IncidentCommander
resource "google_service_account" "agent_runtime" {
  account_id   = "${var.service_name}-sa"
  display_name = "IncidentCommander ADK Agent Runtime Service Account"
  description  = "Least-privilege service account for Cloud Run / Vertex AI Agent Engine runtime."
}

locals {
  runtime_roles = toset([
    "roles/aiplatform.user",
    "roles/cloudsql.client",
    "roles/cloudtrace.agent",
    "roles/dlp.user",
    "roles/logging.logWriter",
    "roles/secretmanager.secretAccessor",
  ])
}

resource "google_project_iam_member" "agent_runtime_roles" {
  for_each = local.runtime_roles
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.agent_runtime.email}"
}

# 3. Artifact Registry repository for container builds
resource "google_artifact_registry_repository" "agent_images" {
  location      = var.region
  repository_id = "${var.service_name}-repo"
  description   = "Container images for IncidentCommander ADK multi-agent service"
  format        = "DOCKER"

  depends_on = [google_project_service.required]
}

# 4. Google Cloud Secret Manager shells (populate versions out-of-band; never commit plaintext)
resource "google_secret_manager_secret" "gemini_api_key" {
  secret_id = "${var.service_name}-gemini-api-key"

  replication {
    auto {}
  }

  depends_on = [google_project_service.required]
}

resource "google_secret_manager_secret" "database_url" {
  secret_id = "${var.service_name}-database-url"

  replication {
    auto {}
  }

  depends_on = [google_project_service.required]
}

# 5. Persistent Cloud SQL PostgreSQL instance for ADK DatabaseSessionService
resource "google_sql_database_instance" "sessions" {
  name                = "${var.service_name}-sessions-db"
  database_version    = "POSTGRES_16"
  region              = var.region
  deletion_protection = var.environment == "prod"

  settings {
    tier              = var.cloudsql_tier
    availability_type = var.environment == "prod" ? "REGIONAL" : "ZONAL"

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = var.environment == "prod"
    }

    ip_configuration {
      ipv4_enabled = true
      ssl_mode     = "ENCRYPTED_ONLY"
    }
  }

  depends_on = [google_project_service.required]
}

resource "google_sql_database" "adk_sessions" {
  name     = "incident_commander_sessions"
  instance = google_sql_database_instance.sessions.name
}

# 6. Cloud Run v2 Service hosting IncidentCommander (compatible with `agents-cli deploy`)
resource "google_cloud_run_v2_service" "incident_commander" {
  name     = var.service_name
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"

  template {
    service_account = google_service_account.agent_runtime.email

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    volumes {
      name = "cloudsql"
      cloud_sql_instance {
        instances = [google_sql_database_instance.sessions.connection_name]
      }
    }

    containers {
      image = var.container_image

      volume_mounts {
        name       = "cloudsql"
        mount_path = "/cloudsql"
      }

      env {
        name  = "INCIDENT_COMMANDER_ENV"
        value = "gcp"
      }
      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "GCP_LOCATION"
        value = var.region
      }
      env {
        name  = "USE_SECRET_MANAGER"
        value = "true"
      }
      env {
        name  = "GEMINI_API_KEY_SECRET_ID"
        value = google_secret_manager_secret.gemini_api_key.secret_id
      }
      env {
        name  = "DATABASE_URL_SECRET_ID"
        value = google_secret_manager_secret.database_url.secret_id
      }
      env {
        name  = "ENABLE_CLOUD_DLP"
        value = "true"
      }
      env {
        name  = "ENABLE_CLOUD_TRACE"
        value = "true"
      }
      env {
        name  = "ENABLE_MODEL_ARMOR"
        value = tostring(var.enable_model_armor)
      }
      env {
        name  = "MODEL_ARMOR_TEMPLATE_ID"
        value = var.model_armor_template_id
      }
      env {
        name  = "VERTEX_AGENT_ENGINE_ID"
        value = var.vertex_agent_engine_id
      }
      env {
        name  = "GOOGLE_GENAI_USE_VERTEXAI"
        value = "TRUE"
      }

      resources {
        limits = {
          cpu    = "2"
          memory = "2Gi"
        }
      }
    }
  }

  depends_on = [
    google_project_service.required,
    google_project_iam_member.agent_runtime_roles,
  ]
}
