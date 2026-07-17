use worker::*;
use serde_json::json;

pub async fn get_rules(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    let rules = json!([
        { "id": "rule-1", "name": "Global Email Masking", "target": "Email Address", "strategy": "Synthetic Data", "status": "Active", "created_at": "2024-01-10T08:00:00Z" },
        { "id": "rule-2", "name": "SSN Hash", "target": "Social Security Number", "strategy": "SHA-256 Hashing", "status": "Active", "created_at": "2024-01-12T09:30:00Z" },
        { "id": "rule-3", "name": "CC Redaction", "target": "Credit Card", "strategy": "Partial Redaction", "status": "Inactive", "created_at": "2024-01-15T14:20:00Z" }
    ]);
    Response::from_json(&rules)
}

pub async fn create_rule(mut req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    let mut data: serde_json::Value = req.json().await.unwrap_or(json!({}));
    data["id"] = json!("rule-new-123");
    data["status"] = json!("Active");
    Response::from_json(&data)
}

pub async fn get_templates(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    let templates = json!([
        { "id": "tpl-gdpr", "name": "GDPR Compliance", "description": "Automatically masks personal identifiers including EU names, emails, IPs, and phone numbers.", "rules_count": 12, "icon": "Globe" },
        { "id": "tpl-hipaa", "name": "HIPAA Health Profile", "description": "Strict masking for PHI (Protected Health Information) including SSNs, medical record numbers, and biometrics.", "rules_count": 18, "icon": "HeartPulse" },
        { "id": "tpl-pci", "name": "PCI-DSS Financial", "description": "Focuses on hashing and redacting credit card numbers, CVVs, and bank account numbers.", "rules_count": 8, "icon": "CreditCard" },
        { "id": "tpl-ccpa", "name": "CCPA California", "description": "Broad privacy protection addressing consumer identifiers and household data metrics.", "rules_count": 14, "icon": "ShieldCheck" }
    ]);
    Response::from_json(&templates)
}

pub async fn get_masking_preview(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    let preview = json!({
        "status": "Ready",
        "pre_flight_checks": [
            { "check": "Referential Integrity", "status": "Passed", "detail": "Foreign keys are not impacted by current rules." },
            { "check": "Data Type Validation", "status": "Passed", "detail": "All masked columns retain original data types." },
            { "check": "Constraint Checks", "status": "Passed", "detail": "No NOT NULL or UNIQUE constraints violated." }
        ],
        "rows": [
            { "id": 1, "original": { "name": "John Doe", "email": "john.doe@example.com", "ssn": "123-45-6789" }, "masked": { "name": "Mckenzie Smith", "email": "m.smith@synthetic.org", "ssn": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" }, "changed": ["name", "email", "ssn"] },
            { "id": 2, "original": { "name": "Jane Smith", "email": "jane.smith@example.com", "ssn": "987-65-4321" }, "masked": { "name": "Taylor Jones", "email": "t.jones@synthetic.org", "ssn": "993540c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" }, "changed": ["name", "email", "ssn"] }
        ]
    });
    Response::from_json(&preview)
}
