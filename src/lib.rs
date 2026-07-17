use worker::*;

mod anonymizer;
mod connections;
mod db_connector;
mod scanner;
mod anonymize_executor;
mod rules_engine;
fn parse_options(headers: &Headers) -> anonymizer::AnonymizationOptions {
    let mask_emails = headers.get("x-mask-emails").unwrap_or(Some("false".to_string())).unwrap_or_else(|| "false".to_string()) == "true";
    let mask_credit_cards = headers.get("x-mask-credit-cards").unwrap_or(Some("false".to_string())).unwrap_or_else(|| "false".to_string()) == "true";
    let mask_ips = headers.get("x-mask-ips").unwrap_or(Some("false".to_string())).unwrap_or_else(|| "false".to_string()) == "true";
    let mask_phones = headers.get("x-mask-phones").unwrap_or(Some("false".to_string())).unwrap_or_else(|| "false".to_string()) == "true";
    let mask_ssns = headers.get("x-mask-ssns").unwrap_or(Some("false".to_string())).unwrap_or_else(|| "false".to_string()) == "true";
    
    let email_strategy = headers.get("x-email-strategy").unwrap_or(Some("synthetic".to_string())).unwrap_or_else(|| "synthetic".to_string());
    let cc_strategy = headers.get("x-cc-strategy").unwrap_or(Some("synthetic".to_string())).unwrap_or_else(|| "synthetic".to_string());
    let ip_strategy = headers.get("x-ip-strategy").unwrap_or(Some("synthetic".to_string())).unwrap_or_else(|| "synthetic".to_string());
    let phone_strategy = headers.get("x-phone-strategy").unwrap_or(Some("synthetic".to_string())).unwrap_or_else(|| "synthetic".to_string());
    let ssn_strategy = headers.get("x-ssn-strategy").unwrap_or(Some("synthetic".to_string())).unwrap_or_else(|| "synthetic".to_string());
    
    let custom_regex = headers.get("x-custom-regex").unwrap_or(None).unwrap_or_default();
    let custom_replace = headers.get("x-custom-replace").unwrap_or(None).unwrap_or_default();

    anonymizer::AnonymizationOptions {
        mask_emails,
        mask_credit_cards,
        mask_ips,
        mask_phones,
        mask_ssns,
        email_strategy,
        cc_strategy,
        ip_strategy,
        phone_strategy,
        ssn_strategy,
        custom_regex,
        custom_replace,
    }
}

fn apply_audit_headers(headers: Headers, audit: &anonymizer::AnonymizationAudit) -> Headers {
    headers.set("x-audit-emails", &audit.emails.to_string()).unwrap();
    headers.set("x-audit-credit-cards", &audit.credit_cards.to_string()).unwrap();
    headers.set("x-audit-ips", &audit.ips.to_string()).unwrap();
    headers.set("x-audit-phones", &audit.phones.to_string()).unwrap();
    headers.set("x-audit-ssns", &audit.ssns.to_string()).unwrap();
    headers.set("x-audit-custom", &audit.custom.to_string()).unwrap();
    headers
}

fn get_allowed_headers() -> Vec<&'static str> {
    vec![
        "Content-Type", 
        "x-mask-emails", 
        "x-mask-credit-cards", 
        "x-mask-ips", 
        "x-mask-phones", 
        "x-mask-ssns", 
        "x-email-strategy",
        "x-cc-strategy",
        "x-ip-strategy",
        "x-phone-strategy",
        "x-ssn-strategy",
        "x-custom-regex",
        "x-custom-replace"
    ]
}

fn get_exposed_headers() -> Vec<&'static str> {
    vec![
        "x-audit-emails",
        "x-audit-credit-cards",
        "x-audit-ips",
        "x-audit-phones",
        "x-audit-ssns",
        "x-audit-custom"
    ]
}

#[event(fetch)]
pub async fn main(req: Request, env: Env, _ctx: worker::Context) -> Result<Response> {
    let router = Router::new();

    router
        .get("/", |_, _| Response::ok("Calculator Hub API Server is running successfully!"))
        .post_async("/api/connections/setup", |req, ctx| async move { connections::setup_db(req, ctx).await.map(|mut r| {
            let cors = Cors::new().with_origins(vec!["*"]).with_methods(vec![Method::Post, Method::Options]);
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .get_async("/api/connections", |req, ctx| async move { connections::get_connections(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .post_async("/api/connections", |req, ctx| async move { connections::create_connection(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .delete_async("/api/connections/:id", |req, ctx| async move { connections::delete_connection(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .post_async("/api/connections/test", |req, ctx| async move { connections::test_connection(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .get_async("/api/connections/:id/schema", |req, ctx| async move { connections::get_schema(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .get_async("/api/connections/:id/preview/:table", |req, ctx| async move { connections::get_preview(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .post_async("/api/scanner/run", |req, ctx| async move { scanner::run_scanner(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .get_async("/api/rules", |req, ctx| async move { rules_engine::get_rules(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .post_async("/api/rules", |req, ctx| async move { rules_engine::create_rule(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .get_async("/api/templates", |req, ctx| async move { rules_engine::get_templates(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .get_async("/api/masking/preview", |req, ctx| async move { rules_engine::get_masking_preview(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .get_async("/api/jobs", |req, ctx| async move { anonymize_executor::get_active_jobs(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .get_async("/api/jobs/history", |req, ctx| async move { anonymize_executor::get_job_history(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .post_async("/api/anonymize/execute", |req, ctx| async move { anonymize_executor::execute_job(req, ctx).await.map(|mut r| {
            r.headers_mut().set("Access-Control-Allow-Origin", "*").unwrap();
            r
        })})
        .post_async("/api/discover", move |mut req, _ctx| async move {
            let cors = Cors::new()
                .with_origins(vec!["*"])
                .with_methods(vec![Method::Post, Method::Options])
                .with_allowed_headers(get_allowed_headers())
                .with_exposed_headers(get_exposed_headers());

            if req.method() == Method::Options {
                return Response::empty().map(|r| r.with_cors(&cors).unwrap());
            }

            let options = parse_options(req.headers());

            match req.bytes().await {
                Ok(bytes) => {
                    let audit = match anonymizer::discover_pii(&bytes, &options) {
                        Ok(data) => data,
                        Err(e) => return Response::error(format!("Error discovering PII: {}", e), 500)
                    };

                    let mut headers = Headers::new();
                    headers.set("Content-Type", "application/json").unwrap();
                    headers = apply_audit_headers(headers, &audit);

                    // We can also return a JSON body
                    let json_body = format!(
                        r#"{{"emails":{},"credit_cards":{},"ips":{},"phones":{},"ssns":{},"custom":{}}}"#,
                        audit.emails, audit.credit_cards, audit.ips, audit.phones, audit.ssns, audit.custom
                    );

                    let mut response = Response::ok(json_body).unwrap();
                    response = response.with_headers(headers);
                    response = response.with_cors(&cors).unwrap();
                    
                    Ok(response)
                }
                Err(e) => Response::error(format!("Failed to read request body: {}", e), 400),
            }
        })
        .post_async("/api/anonymize", move |mut req, _ctx| async move {
             let cors = Cors::new()
                .with_origins(vec!["*"])
                .with_methods(vec![Method::Post, Method::Options])
                .with_allowed_headers(get_allowed_headers())
                .with_exposed_headers(get_exposed_headers());

            if req.method() == Method::Options {
                return Response::empty().map(|r| r.with_cors(&cors).unwrap());
            }

            let options = parse_options(req.headers());

            match req.bytes().await {
                Ok(bytes) => {
                    let (anonymized_bytes, audit) = match anonymizer::process_data(&bytes, &options) {
                        Ok(data) => data,
                        Err(e) => return Response::error(format!("Error processing Data: {}", e), 500)
                    };

                    let content_type = req.headers().get("Content-Type").unwrap_or(Some("text/plain".to_string())).unwrap_or_else(|| "text/plain".to_string());
                    
                    let mut headers = Headers::new();
                    headers.set("Content-Type", &content_type).unwrap();
                    headers.set("Content-Disposition", "attachment; filename=\"anonymized_dump\"").unwrap();
                    headers = apply_audit_headers(headers, &audit);

                    let mut response = Response::from_bytes(anonymized_bytes).unwrap();
                    response = response.with_headers(headers);
                    response = response.with_cors(&cors).unwrap();
                    
                    Ok(response)
                }
                Err(e) => Response::error(format!("Failed to read request body: {}", e), 400),
            }
        })
        .options("/*catchall", |_req, _ctx| {
            let cors = Cors::new()
                .with_origins(vec!["*"])
                .with_methods(vec![Method::Post, Method::Options, Method::Get, Method::Delete])
                .with_allowed_headers(get_allowed_headers())
                .with_exposed_headers(get_exposed_headers());
            Response::empty().map(|r| r.with_cors(&cors).unwrap())
        })
        .run(req, env)
        .await
}
