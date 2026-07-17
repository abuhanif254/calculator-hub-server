use regex::Regex;
use std::str;
use std::error::Error;
use std::borrow::Cow;
use md5::{Md5, Digest};

#[derive(Debug, Clone)]
pub struct AnonymizationOptions {
    pub mask_emails: bool,
    pub mask_credit_cards: bool,
    pub mask_ips: bool,
    pub mask_phones: bool,
    pub mask_ssns: bool,
    pub email_strategy: String, // "static", "hash", "synthetic"
    pub cc_strategy: String,    // "static", "synthetic"
    pub ip_strategy: String,    // "static", "synthetic"
    pub phone_strategy: String, // "static", "synthetic"
    pub ssn_strategy: String,   // "static", "synthetic"
    pub custom_regex: String,
    pub custom_replace: String,
}

#[derive(Debug, Clone, Default)]
pub struct AnonymizationAudit {
    pub emails: usize,
    pub credit_cards: usize,
    pub ips: usize,
    pub phones: usize,
    pub ssns: usize,
    pub custom: usize,
}

pub fn discover_pii(bytes: &[u8], options: &AnonymizationOptions) -> Result<AnonymizationAudit, Box<dyn Error>> {
    let text = str::from_utf8(bytes)?;
    let mut audit = AnonymizationAudit::default();
    
    let email_re = Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap();
    audit.emails = email_re.find_iter(text).count();
    
    let cc_re = Regex::new(r"\b(?:\d[ -]*?){13,16}\b").unwrap();
    audit.credit_cards = cc_re.find_iter(text).count();
    
    let ipv4_re = Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap();
    audit.ips = ipv4_re.find_iter(text).count();
    
    let phone_re = Regex::new(r"\b\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b").unwrap();
    audit.phones = phone_re.find_iter(text).count();
    
    let ssn_re = Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap();
    audit.ssns = ssn_re.find_iter(text).count();
    
    if !options.custom_regex.is_empty() {
        if let Ok(custom_re) = Regex::new(&options.custom_regex) {
            audit.custom = custom_re.find_iter(text).count();
        }
    }
    
    Ok(audit)
}

pub fn process_data(bytes: &[u8], options: &AnonymizationOptions) -> Result<(Vec<u8>, AnonymizationAudit), Box<dyn Error>> {
    let text = str::from_utf8(bytes)?;
    let (anonymized_text, audit) = anonymize_text(text, options);
    Ok((anonymized_text.into_bytes(), audit))
}

fn hash_string(input: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(input.as_bytes());
    let result = hasher.finalize();
    hex::encode(result)
}

const FIRST_NAMES: &[&str] = &["James", "Mary", "John", "Patricia", "Robert", "Jennifer", "Michael", "Linda", "William", "Elizabeth", "David", "Barbara", "Richard", "Susan", "Joseph", "Jessica", "Thomas", "Sarah", "Charles", "Karen"];
const LAST_NAMES: &[&str] = &["Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez", "Wilson", "Anderson"];
const DOMAINS: &[&str] = &["example.com", "test.org", "demo.net", "sample.co", "fakedata.io"];

fn generate_fake_email(seed: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(seed.as_bytes());
    let hash = hasher.finalize();
    
    let first = FIRST_NAMES[(hash[0] as usize) % FIRST_NAMES.len()];
    let last = LAST_NAMES[(hash[1] as usize) % LAST_NAMES.len()];
    let domain = DOMAINS[(hash[2] as usize) % DOMAINS.len()];
    
    format!("{}.{}@{}", first.to_lowercase(), last.to_lowercase(), domain)
}

fn generate_fake_cc(seed: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(seed.as_bytes());
    let h = hasher.finalize();
    format!("4{:03}-{:04}-{:04}-{:04}", 
        (h[0] as u16) % 1000, 
        ((h[1] as u16) << 8 | h[2] as u16) % 10000,
        ((h[3] as u16) << 8 | h[4] as u16) % 10000,
        ((h[5] as u16) << 8 | h[6] as u16) % 10000
    )
}

fn generate_fake_ip(seed: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(seed.as_bytes());
    let h = hasher.finalize();
    format!("{}.{}.{}.{}", h[0], h[1], h[2], h[3])
}

fn generate_fake_phone(seed: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(seed.as_bytes());
    let h = hasher.finalize();
    format!("{:03}-{:03}-{:04}", 
        (h[0] as u16 + h[1] as u16) % 900 + 100,
        (h[2] as u16 + h[3] as u16) % 900 + 100,
        ((h[4] as u16) << 8 | h[5] as u16) % 10000
    )
}

fn generate_fake_ssn(seed: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(seed.as_bytes());
    let h = hasher.finalize();
    format!("{:03}-{:02}-{:04}", 
        (h[0] as u16 + h[1] as u16) % 900 + 100,
        h[2] % 100,
        ((h[3] as u16) << 8 | h[4] as u16) % 10000
    )
}

fn anonymize_text(text: &str, options: &AnonymizationOptions) -> (String, AnonymizationAudit) {
    let mut current_text = Cow::Borrowed(text);
    let mut audit = AnonymizationAudit::default();

    if options.mask_emails {
        let email_re = Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap();
        let strategy = options.email_strategy.clone();
        
        let new_text = email_re.replace_all(&current_text, |caps: &regex::Captures| {
            audit.emails += 1;
            let matched = caps.get(0).unwrap().as_str();
            
            if strategy == "hash" {
                let parts: Vec<&str> = matched.split('@').collect();
                if parts.len() == 2 {
                    let hashed = hash_string(parts[0]);
                    format!("{}@{}", &hashed[..8], parts[1])
                } else {
                    format!("{}@anonymized.com", &hash_string(matched)[..8])
                }
            } else if strategy == "synthetic" {
                generate_fake_email(matched)
            } else {
                "anonymized_user@example.com".to_string()
            }
        });
        current_text = Cow::Owned(new_text.into_owned());
    }

    if options.mask_credit_cards {
        let cc_re = Regex::new(r"\b(?:\d[ -]*?){13,16}\b").unwrap();
        let new_text = cc_re.replace_all(&current_text, |caps: &regex::Captures| {
            audit.credit_cards += 1;
            if options.cc_strategy == "synthetic" {
                generate_fake_cc(caps.get(0).unwrap().as_str())
            } else {
                "XXXX-XXXX-XXXX-XXXX".to_string()
            }
        });
        current_text = Cow::Owned(new_text.into_owned());
    }

    if options.mask_ips {
        let ipv4_re = Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap();
        let new_text = ipv4_re.replace_all(&current_text, |caps: &regex::Captures| {
            audit.ips += 1;
            if options.ip_strategy == "synthetic" {
                generate_fake_ip(caps.get(0).unwrap().as_str())
            } else {
                "127.0.0.1".to_string()
            }
        });
        current_text = Cow::Owned(new_text.into_owned());
    }

    if options.mask_phones {
        let phone_re = Regex::new(r"\b\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b").unwrap();
        let new_text = phone_re.replace_all(&current_text, |caps: &regex::Captures| {
            audit.phones += 1;
            if options.phone_strategy == "synthetic" {
                generate_fake_phone(caps.get(0).unwrap().as_str())
            } else {
                "555-0199".to_string()
            }
        });
        current_text = Cow::Owned(new_text.into_owned());
    }

    if options.mask_ssns {
        let ssn_re = Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap();
        let new_text = ssn_re.replace_all(&current_text, |caps: &regex::Captures| {
            audit.ssns += 1;
            if options.ssn_strategy == "synthetic" {
                generate_fake_ssn(caps.get(0).unwrap().as_str())
            } else {
                "XXX-XX-XXXX".to_string()
            }
        });
        current_text = Cow::Owned(new_text.into_owned());
    }

    if !options.custom_regex.is_empty() {
        if let Ok(custom_re) = Regex::new(&options.custom_regex) {
            let replace_str = options.custom_replace.clone();
            let new_text = custom_re.replace_all(&current_text, |_caps: &regex::Captures| {
                audit.custom += 1;
                replace_str.clone()
            });
            current_text = Cow::Owned(new_text.into_owned());
        }
    }

    (current_text.into_owned(), audit)
}
