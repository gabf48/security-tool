use crate::error::Result;
use crate::types::{CheckResult, ScanResult, ScanSummary};
use anyhow::Context;
use chrono::{DateTime, Utc};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone)]
pub struct SupabaseClient {
    pub url: String,
    pub anon_key: String,
    http: reqwest::Client,
}

impl SupabaseClient {
    pub fn new(url: String, anon_key: String) -> Self {
        Self {
            url,
            anon_key,
            http: reqwest::Client::new(),
        }
    }

    fn auth_headers(&self, access_token: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert("apikey", HeaderValue::from_str(&self.anon_key).unwrap());
        if let Some(token) = access_token {
            headers.insert(AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {}", token)).unwrap());
        }
        headers
    }

    // ===== AUTH =====
    pub async fn sign_in(&self, email: &str, password: &str) -> Result<AuthResponse> {
        let body = serde_json::json!({ "email": email, "password": password });
        let resp = self.http
            .post(&format!("{}/auth/v1/token?grant_type=password", self.url))
            .headers(self.auth_headers(None))
            .json(&body)
            .send()
            .await
            .context("Sign in request failed")?;

        if !resp.status().is_success() {
            let err: AuthError = resp.json().await.unwrap_or_default();
            return Err(crate::error::ScannerError::SupabaseError(err.msg).into());
        }

        Ok(resp.json().await.context("Parse sign in response")?)
    }

    pub async fn sign_up(&self, email: &str, password: &str) -> Result<AuthResponse> {
        let body = serde_json::json!({ "email": email, "password": password });
        let resp = self.http
            .post(&format!("{}/auth/v1/signup", self.url))
            .headers(self.auth_headers(None))
            .json(&body)
            .send()
            .await
            .context("Sign up request failed")?;

        if !resp.status().is_success() {
            let err: AuthError = resp.json().await.unwrap_or_default();
            return Err(crate::error::ScannerError::SupabaseError(err.msg).into());
        }

        Ok(resp.json().await.context("Parse sign up response")?)
    }

    pub async fn get_user(&self, access_token: &str) -> Result<User> {
        let resp = self.http
            .get(&format!("{}/auth/v1/user", self.url))
            .headers(self.auth_headers(Some(access_token)))
            .send()
            .await
            .context("Get user request failed")?;

        if !resp.status().is_success() {
            return Err(crate::error::ScannerError::SupabaseError("Invalid token".into()).into());
        }

        Ok(resp.json().await.context("Parse user response")?)
    }

    pub async fn get_profile(&self, access_token: &str, user_id: &str) -> Result<Profile> {
        let resp = self.http
            .get(&format!("{}/rest/v1/profiles?id=eq.{}", self.url, user_id))
            .headers(self.auth_headers(Some(access_token)))
            .send()
            .await
            .context("Get profile request failed")?;

        let profiles: Vec<Profile> = resp.json().await.context("Parse profile response")?;
        profiles.into_iter().next()
            .ok_or_else(|| crate::error::ScannerError::SupabaseError("Profile not found".into()).into())
    }

    // ===== SCANS =====
    pub async fn save_scan(&self, access_token: &str, scan: &ScanResult, user_id: &str) -> Result<String> {
        let scan_id = Uuid::new_v4().to_string();

        let summary_json = serde_json::to_value(&scan.summary).context("Serialize summary")?;
        let checks_json = serde_json::to_value(&scan.checks).context("Serialize checks")?;

        let body = serde_json::json!({
            "id": scan_id,
            "user_id": user_id,
            "computer_name": scan.computer_name,
            "user_name": scan.user_name,
            "tool_version": scan.tool_version,
            "duration_ms": scan.duration_ms,
            "summary": summary_json,
            "checks": checks_json,
        });

        let resp = self.http
            .post(&format!("{}/rest/v1/scans", self.url))
            .headers(self.auth_headers(Some(access_token)))
            .header("Prefer", "return=minimal")
            .json(&body)
            .send()
            .await
            .context("Save scan request failed")?;

        if !resp.status().is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(crate::error::ScannerError::SupabaseError(format!("Save scan failed: {}", err_text)).into());
        }

        Ok(scan_id)
    }

    pub async fn get_my_scans(&self, access_token: &str, user_id: &str) -> Result<Vec<ScanRecord>> {
        let resp = self.http
            .get(&format!("{}/rest/v1/scans?user_id=eq.{}&order=created_at.desc&limit=100", self.url, user_id))
            .headers(self.auth_headers(Some(access_token)))
            .send()
            .await
            .context("Get my scans request failed")?;

        if !resp.status().is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(crate::error::ScannerError::SupabaseError(format!("Get scans failed: {}", err_text)).into());
        }

        Ok(resp.json().await.context("Parse scans response")?)
    }

    pub async fn get_all_scans(&self, access_token: &str) -> Result<Vec<ScanRecord>> {
        let resp = self.http
            .get(&format!("{}/rest/v1/scans?order=created_at.desc&limit=500", self.url))
            .headers(self.auth_headers(Some(access_token)))
            .send()
            .await
            .context("Get all scans request failed")?;

        if !resp.status().is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(crate::error::ScannerError::SupabaseError(format!("Get all scans failed: {}", err_text)).into());
        }

        Ok(resp.json().await.context("Parse all scans response")?)
    }

    pub async fn get_all_users(&self, access_token: &str) -> Result<Vec<UserProfile>> {
        let resp = self.http
            .get(&format!("{}/rest/v1/profiles?select=id,email,role,is_active,created_at,last_sign_in_at&order=created_at.desc", self.url))
            .headers(self.auth_headers(Some(access_token)))
            .send()
            .await
            .context("Get all users request failed")?;

        if !resp.status().is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(crate::error::ScannerError::SupabaseError(format!("Get users failed: {}", err_text)).into());
        }

        Ok(resp.json().await.context("Parse users response")?)
    }
}

// ===== RESPONSE TYPES =====
#[derive(Debug, Deserialize, serde::Serialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
    pub token_type: String,
    pub user: User,
}

#[derive(Debug, Deserialize, Default)]
pub struct AuthError {
    pub msg: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct User {
    pub id: String,
    pub email: String,
    pub email_confirmed_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub raw_user_meta_data: serde_json::Value,
    pub raw_app_meta_data: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Profile {
    pub id: String,
    pub email: String,
    pub role: String, // "admin" | "user"
    pub is_active: bool,
    pub admin_menu_access: serde_json::Value,
    pub created_at: Option<String>,
    pub last_sign_in_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UserProfile {
    pub id: String,
    pub email: String,
    pub role: String,
    pub is_active: bool,
    pub created_at: Option<String>,
    pub last_sign_in_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ScanRecord {
    pub id: String,
    pub user_id: String,
    pub computer_name: String,
    pub user_name: String,
    pub tool_version: String,
    pub duration_ms: i64,
    pub summary: ScanSummary,
    pub checks: Vec<CheckResult>,
    pub created_at: DateTime<Utc>,
}