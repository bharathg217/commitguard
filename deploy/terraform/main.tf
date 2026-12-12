# CommitGuard demo deployment on Google Cloud Run (fits the free tier at demo traffic).
#
# What this deploys: the MCP server over streamable HTTP with the built-in demo tracker,
# seeded on start. State lives on the instance and resets when it scales to zero, so this
# is a live demo, not a production queue.
#
# For real teams today, run CommitGuard locally (stdio) next to your MCP client, with the
# reviewer CLI on the same machine. A shared Postgres queue for hosted use is on the roadmap.
#
# Secure defaults:
#   - Private: only principals in invoker_members can call it (IAM-authenticated).
#   - Its own service account with no permissions on anything else.
#   - One instance at most, so it can't run up a bill or split state.

terraform {
  required_version = ">= 1.5"
  required_providers {
    google = { source = "hashicorp/google", version = ">= 5.0" }
  }
}

variable "project_id" { type = string }
variable "region" {
  type    = string
  default = "us-central1" # Cloud Run's free tier applies in Tier 1 regions such as us-central1
}
variable "image" {
  type        = string
  description = "Container image, e.g. us-central1-docker.pkg.dev/PROJECT/commitguard/server:0.3.0 (Cloud Run pulls from Artifact Registry; mirror ghcr.io/bharathg217/commitguard there)"
}
variable "invoker_members" {
  type        = list(string)
  default     = []
  description = "Principals allowed to call the server, e.g. [\"user:you@example.com\"]"
}

provider "google" {
  project = var.project_id
  region  = var.region
}

data "google_project" "this" {}

locals {
  # Cloud Run's deterministic URL. The server only answers requests addressed to this host
  # (DNS-rebinding protection), so point MCP clients at https://<this>/mcp.
  service_host = "commitguard-demo-${data.google_project.this.number}.${var.region}.run.app"
}

resource "google_service_account" "commitguard" {
  account_id   = "commitguard-demo"
  display_name = "CommitGuard demo MCP server"
}

resource "google_cloud_run_v2_service" "commitguard" {
  name     = "commitguard-demo"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL" # reachable, but every request still needs IAM (no allUsers binding)

  template {
    service_account = google_service_account.commitguard.email
    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }
    containers {
      image = var.image
      env {
        name  = "COMMITGUARD_BACKEND"
        value = "sqlite"
      }
      env {
        name  = "COMMITGUARD_SEED_DEMO"
        value = "1"
      }
      env {
        name  = "COMMITGUARD_AGENT_ID"
        value = "demo-agent"
      }
      env {
        name  = "COMMITGUARD_ALLOWED_HOSTS"
        value = local.service_host
      }
      env {
        # The demo service is private: Cloud Run IAM authenticates every request.
        name  = "COMMITGUARD_ALLOW_UNAUTHENTICATED"
        value = "1"
      }
      startup_probe {
        http_get {
          path = "/healthz"
        }
        period_seconds    = 2
        failure_threshold = 15
      }
      liveness_probe {
        http_get {
          path = "/healthz"
        }
        period_seconds = 30
      }
      resources {
        limits   = { cpu = "1", memory = "512Mi" }
        cpu_idle = true
      }
    }
  }
}

resource "google_cloud_run_v2_service_iam_member" "invokers" {
  for_each = toset(var.invoker_members)
  name     = google_cloud_run_v2_service.commitguard.name
  location = var.region
  role     = "roles/run.invoker"
  member   = each.value
}

# Run logs: the JSONL shape loads straight into this table with a free batch load job
# (bq load --source_format=NEWLINE_DELIMITED_JSON commitguard.runlog runlog.jsonl).
resource "google_bigquery_dataset" "runs" {
  # checkov:skip=CKV_GCP_81: Google-managed encryption; a customer key (Cloud KMS) is a paid service and this is a ₹0 demo
  dataset_id = "commitguard"
  location   = "US"
}

resource "google_bigquery_table" "runlog" {
  # checkov:skip=CKV_GCP_80: Google-managed encryption; a customer key (Cloud KMS) is a paid service and this is a ₹0 demo
  dataset_id          = google_bigquery_dataset.runs.dataset_id
  table_id            = "runlog"
  deletion_protection = true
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
  description = "Cloud Run's own URL. Not the MCP endpoint: the server only answers mcp_endpoint's host"
  value       = google_cloud_run_v2_service.commitguard.uri
}

output "mcp_endpoint" {
  value = "https://${local.service_host}/mcp"
}
