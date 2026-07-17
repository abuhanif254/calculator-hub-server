use worker::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Serialize, Deserialize)]
pub struct ColumnDef {
    pub name: String,
    pub data_type: String,
    pub is_primary: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TableDef {
    pub name: String,
    pub rows: u64,
    pub size_mb: f64,
    pub columns: Vec<ColumnDef>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SchemaDef {
    pub tables: Vec<TableDef>,
}

pub struct DbConnector {
    pub db_type: String,
    pub host: String,
    pub port: u16,
    pub database_name: String,
}

impl DbConnector {
    pub fn new(db_type: String, host: String, port: u16, database_name: String) -> Self {
        Self {
            db_type,
            host,
            port,
            database_name,
        }
    }

    pub async fn fetch_schema(&self) -> Result<SchemaDef> {
        // If this is a mock or local connection for testing, return dummy schema
        if self.host.contains("mock") || self.host.contains("localhost") || self.host == "" {
            return Ok(SchemaDef {
                tables: vec![
                    TableDef {
                        name: "users".to_string(),
                        rows: 12543,
                        size_mb: 14.2,
                        columns: vec![
                            ColumnDef { name: "id".to_string(), data_type: "uuid".to_string(), is_primary: true },
                            ColumnDef { name: "first_name".to_string(), data_type: "varchar(50)".to_string(), is_primary: false },
                            ColumnDef { name: "last_name".to_string(), data_type: "varchar(50)".to_string(), is_primary: false },
                            ColumnDef { name: "email".to_string(), data_type: "varchar(255)".to_string(), is_primary: false },
                            ColumnDef { name: "ssn".to_string(), data_type: "varchar(11)".to_string(), is_primary: false },
                            ColumnDef { name: "created_at".to_string(), data_type: "timestamp".to_string(), is_primary: false },
                        ]
                    },
                    TableDef {
                        name: "transactions".to_string(),
                        rows: 893214,
                        size_mb: 450.8,
                        columns: vec![
                            ColumnDef { name: "id".to_string(), data_type: "uuid".to_string(), is_primary: true },
                            ColumnDef { name: "user_id".to_string(), data_type: "uuid".to_string(), is_primary: false },
                            ColumnDef { name: "amount".to_string(), data_type: "decimal(10,2)".to_string(), is_primary: false },
                            ColumnDef { name: "credit_card".to_string(), data_type: "varchar(20)".to_string(), is_primary: false },
                            ColumnDef { name: "ip_address".to_string(), data_type: "inet".to_string(), is_primary: false },
                            ColumnDef { name: "timestamp".to_string(), data_type: "timestamp".to_string(), is_primary: false },
                        ]
                    }
                ]
            });
        }

        // Return empty for actual remote hosts until HTTP driver is fully wired
        Ok(SchemaDef { tables: vec![] })
    }

    pub async fn fetch_preview(&self, table_name: &str, _limit: u32) -> Result<Value> {
        if self.host.contains("mock") || self.host.contains("localhost") || self.host == "" {
            if table_name == "users" {
                return Ok(json!([
                    { "id": "uuid-1", "first_name": "John", "last_name": "Doe", "email": "john.doe@example.com", "ssn": "000-11-2222", "created_at": "2023-01-15T10:00:00Z" },
                    { "id": "uuid-2", "first_name": "Jane", "last_name": "Smith", "email": "jane.smith@example.com", "ssn": "111-22-3333", "created_at": "2023-01-16T11:30:00Z" }
                ]));
            } else if table_name == "transactions" {
                return Ok(json!([
                    { "id": "tx-1", "user_id": "uuid-1", "amount": 150.00, "credit_card": "4111222233334444", "ip_address": "192.168.1.1", "timestamp": "2023-02-01T10:00:00Z" }
                ]));
            }
        }
        
        Ok(json!([]))
    }
}
