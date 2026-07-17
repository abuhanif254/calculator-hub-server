use worker::*;
use serde_json::json;
use serde::{Deserialize, Serialize};
use crate::connections::get_connection_by_id;

#[derive(Serialize, Deserialize)]
pub struct JobRequest {
    pub connection_id: String,
    pub target: String, // e.g. production-db-aws
    pub options: serde_json::Value,
}

pub async fn execute_job(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let payload: JobRequest = match req.json().await {
        Ok(p) => p,
        Err(_) => return Response::error("Invalid payload", 400),
    };

    let d1 = ctx.env.d1("DB")?;
    
    // Verify connection exists
    let _conn = match get_connection_by_id(&d1, &payload.connection_id).await? {
        Some(c) => c,
        None => return Response::error("Connection not found", 404),
    };

    // In a production system, this would write to a Queue and return a Job ID.
    // For demo purposes, we will mock the job creation.
    let job_id = format!("job-{}", Date::now().as_millis());
    
    let res = json!({
        "success": true,
        "job_id": job_id,
        "message": "Masking job enqueued successfully."
    });

    Response::from_json(&res)
}

pub async fn get_active_jobs(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    let jobs = json!([
        { "id": "job-prod-789", "target": "production-db-aws", "status": "Running", "progress": 82, "rows_processed": 2150000, "estimated_time_remaining": "00:02:15", "started_at": "2024-01-20T10:00:00Z" }
    ]);
    Response::from_json(&jobs)
}

pub async fn get_job_history(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    let history = json!([
        { "id": "job-qa-456", "target": "qa-testing-cluster", "status": "Success", "duration": "00:15:30", "rows_masked": 5200000, "completed_at": "2024-01-18T14:30:00Z" },
        { "id": "job-dev-123", "target": "dev-local-db", "status": "Success", "duration": "00:02:10", "rows_masked": 45000, "completed_at": "2024-01-15T09:15:00Z" }
    ]);
    Response::from_json(&history)
}
