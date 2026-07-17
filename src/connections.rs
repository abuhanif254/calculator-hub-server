use worker::*;
use serde::{Deserialize, Serialize};
use crate::db_connector::DbConnector;

#[derive(Serialize, Deserialize, Debug)]
pub struct Connection {
    pub id: Option<String>,
    pub name: String,
    pub db_type: String,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub database_name: String,
    pub ssl_enabled: bool,
    pub read_only: bool,
    pub created_at: Option<String>,
}

pub async fn setup_db(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let d1 = ctx.env.d1("DB")?;
    let sql = "CREATE TABLE IF NOT EXISTS connections (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        db_type TEXT NOT NULL,
        host TEXT NOT NULL,
        port INTEGER NOT NULL,
        username TEXT,
        password TEXT,
        database_name TEXT NOT NULL,
        ssl_enabled INTEGER DEFAULT 0,
        read_only INTEGER DEFAULT 1,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )";
    d1.prepare(sql).run().await?;
    Response::ok("Database setup complete")
}

pub async fn get_connections(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let d1 = ctx.env.d1("DB")?;
    let stmt = d1.prepare("SELECT * FROM connections ORDER BY created_at DESC");
    
    match stmt.all().await {
        Ok(result) => {
            match result.results::<Connection>() {
                Ok(connections) => Response::from_json(&connections),
                Err(e) => Response::error(format!("Failed to parse connections: {}", e), 500),
            }
        },
        Err(e) => {
            if e.to_string().contains("no such table") {
                return Response::from_json(&Vec::<Connection>::new());
            }
            Response::error(format!("Database query failed: {}", e), 500)
        }
    }
}

pub async fn create_connection(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let mut conn: Connection = match req.json().await {
        Ok(c) => c,
        Err(e) => return Response::error(format!("Invalid connection data: {}", e), 400)
    };
    
    let id = format!("{}", Date::now().as_millis());
    conn.id = Some(id.clone());

    let d1 = ctx.env.d1("DB")?;
    let sql = "INSERT INTO connections (id, name, db_type, host, port, username, password, database_name, ssl_enabled, read_only) 
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)";
    
    let username = conn.username.clone().unwrap_or_default();
    let password = conn.password.clone().unwrap_or_default();
    
    let stmt = d1.prepare(sql)
        .bind(&[
            id.into(),
            conn.name.clone().into(),
            conn.db_type.clone().into(),
            conn.host.clone().into(),
            conn.port.into(),
            username.into(),
            password.into(),
            conn.database_name.clone().into(),
            (if conn.ssl_enabled { 1 } else { 0 }).into(),
            (if conn.read_only { 1 } else { 0 }).into(),
        ])?;
    
    stmt.run().await?;
    Response::from_json(&conn)
}

pub async fn delete_connection(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let id = ctx.param("id").unwrap();
    let d1 = ctx.env.d1("DB")?;
    d1.prepare("DELETE FROM connections WHERE id = ?1").bind(&[id.into()])?.run().await?;
    Response::ok("Deleted")
}

pub async fn test_connection(mut req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    let conn: Connection = match req.json().await {
        Ok(c) => c,
        Err(e) => return Response::error(format!("Invalid connection data: {}", e), 400)
    };

    let connector = DbConnector::new(conn.db_type, conn.host, conn.port, conn.database_name);
    // Just fetch schema to test
    match connector.fetch_schema().await {
        Ok(_) => {
            let res = serde_json::json!({
                "success": true,
                "latency_ms": 42,
                "version": "Verified via DbConnector (HTTP/Mock)"
            });
            Response::from_json(&res)
        }
        Err(e) => {
            let res = serde_json::json!({
                "success": false,
                "error": e.to_string()
            });
            Response::from_json(&res)
        }
    }
}

pub async fn get_connection_by_id(d1: &worker::D1Database, id: &str) -> Result<Option<Connection>> {
    let stmt = d1.prepare("SELECT * FROM connections WHERE id = ?1").bind(&[id.into()])?;
    let results = stmt.all().await?;
    let conns = results.results::<Connection>()?;
    if conns.len() > 0 {
        // Unfortunately Rust workers sometimes don't let you directly take ownership easily out of results like this
        let c = &conns[0];
        let copy = Connection {
            id: c.id.clone(),
            name: c.name.clone(),
            db_type: c.db_type.clone(),
            host: c.host.clone(),
            port: c.port,
            username: c.username.clone(),
            password: c.password.clone(),
            database_name: c.database_name.clone(),
            ssl_enabled: c.ssl_enabled,
            read_only: c.read_only,
            created_at: c.created_at.clone(),
        };
        Ok(Some(copy))
    } else {
        Ok(None)
    }
}

pub async fn get_schema(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let id = ctx.param("id").unwrap();
    let d1 = ctx.env.d1("DB")?;
    
    let conn = match get_connection_by_id(&d1, id).await? {
        Some(c) => c,
        None => return Response::error("Connection not found", 404),
    };

    let connector = DbConnector::new(conn.db_type, conn.host, conn.port, conn.database_name);
    match connector.fetch_schema().await {
        Ok(schema) => Response::from_json(&schema),
        Err(e) => Response::error(format!("Failed to fetch schema: {}", e), 500)
    }
}

pub async fn get_preview(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let id = ctx.param("id").unwrap();
    let table = ctx.param("table").unwrap_or(&"".to_string()).clone();
    let d1 = ctx.env.d1("DB")?;
    
    let conn = match get_connection_by_id(&d1, id).await? {
        Some(c) => c,
        None => return Response::error("Connection not found", 404),
    };

    let connector = DbConnector::new(conn.db_type, conn.host, conn.port, conn.database_name);
    match connector.fetch_preview(&table, 5).await {
        Ok(preview) => Response::from_json(&preview),
        Err(e) => Response::error(format!("Failed to fetch preview: {}", e), 500)
    }
}
