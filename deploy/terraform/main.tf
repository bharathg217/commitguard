# CommitGuard on Google Cloud Run, with a BigQuery dataset for run logs.
#
# Secure defaults:
#   - The service is NOT public. Callers need roles/run.invoker (IAM-authenticated).
#   - The agent's GitHub token lives in Secret Manager and is mounted only into this service.
#   - The service runs as its own service account with no other permissions.
#   - The reviewer token is never deployed: approvals run from a human's machine with the CLI.

terraform {
  required_version = ">= 1.5"
  required_providers {
    google = { source = "hashicorp/google", version = ">= 5.0" }
  }
}

variable "project_id" { type = string }
variable "region" {
  type    = string
  default = "asia-south1"
}
variable "image" {
  type        = string
  description = "Container image, e.g. asia-south1-docker.pkg.dev/PROJECT/commitguard/server:0.1.0"
}
variable "github_repos" {
  type        = string
  description = "Comma-separated repositories the agent may read and comment on, e.g. acme/app,acme/api"
}
variable "invoker_members" {
  type        = list(string)
  default     = []
  description = "Principals allowed to call the server, e.g. [\"serviceAccount:agent-runner@PROJECT.iam.gserviceaccount.com\"]"
}

provider "google" {
  project = var.project_id
  region  = var.region
}

resource "google_service_account" "commitguard" {
  account_id   = "commitguard-server"
  display_name = "CommitGuard MCP server"
}

resource "google_secret_manager_secret" "agent_token" {
  secret_id = "commitguard-agent-github-token"
  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_iam_member" "server_reads_token" {
  secret_id = google_secret_manager_secret.agent_token.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.commitguard.email}"
}

resource "google_cloud_run_v2_service" "commitguard" {
  name     = "commitguard"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"

  template {
    service_account = google_service_account.commitguard.email
    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }
    containers {
      image = var.image
      env {
        name  = "COMMITGUARD_BACKEND"
        value = "github"
      }
      env {
        name  = "COMMITGUARD_GITHUB_REPOS"
        value = var.github_repos
      }
      env {
        name = "COMMITGUARD_GITHUB_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.agent_token.secret_id
            version = "latest"
          }
        }
      }
      resources {
        limits = { cpu = "1", memory = "512Mi" }
      }
    }
  }
  depends_on = [google_secret_manager_secret_iam_member.server_reads_token]
}

resource "google_cloud_run_v2_service_iam_member" "invokers" {
  for_each = toset(var.invoker_members)
  name     = google_cloud_run_v2_service.commitguard.name
  location = var.region
  role     = "roles/run.invoker"
  member   = each.value
}

resource "google_bigquery_dataset" "runs" {
  dataset_id                 = "commitguard"
  location                   = var.region
  default_table_expiration_ms = 1000 * 60 * 60 * 24 * 90 # keep raw run logs 90 days
}

resource "google_bigquery_table" "runlog" {
  dataset_id          = google_bigquery_dataset.runs.dataset_id
  table_id            = "runlog"
  deletion_protection = false
  time_partitioning {
    type  = "DAY"
    field = "at"
  }
  clustering = ["agent_id", "tool"]
  schema = jsonencode([
    { name = "at", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "run_id", type = "STRING", mode = "REQUIRED" },
    { name = "agent_id", type = "STRING", mode = "REQUIRED" },
    { name = "tool", type = "STRING", mode = "REQUIRED" },
    { name = "arguments", type = "JSON", mode = "NULLABLE" },
    { name = "outcome", type = "STRING", mode = "REQUIRED" },
    { name = "error", type = "STRING", mode = "NULLABLE" },
    { name = "latency_ms", type = "FLOAT", mode = "NULLABLE" },
  ])
}

output "service_url" {
  value = google_cloud_run_v2_service.commitguard.uri
}
