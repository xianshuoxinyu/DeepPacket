use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// AI 模型提供商
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum AiProvider {
    DeepSeek,
    OpenAI,
    Ollama,
    Custom,
}

impl Default for AiProvider {
    fn default() -> Self {
        AiProvider::DeepSeek
    }
}

/// AI 配置
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    pub provider: AiProvider,
    pub api_key: String,
    pub model: String,
    pub base_url: String,
    pub temperature: f64,
    pub max_tokens: u32,
    /// TLS 解密密钥日志文件路径（SSLKEYLOGFILE 格式，浏览器导出）
    #[serde(default)]
    pub tls_keylog_path: String,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            provider: AiProvider::DeepSeek,
            api_key: String::new(),
            model: "deepseek-chat".into(),
            base_url: "https://api.deepseek.com/v1".into(),
            temperature: 0.1,
            max_tokens: 4096,
            tls_keylog_path: String::new(),
        }
    }
}

impl AiConfig {
    /// 获取 API endpoint
    pub fn chat_endpoint(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        match self.provider {
            AiProvider::Ollama => format!("{}/v1/chat/completions", base),
            _ => format!("{}/chat/completions", base),
        }
    }

    /// 获取 Authorization header（Ollama 不需要）
    pub fn auth_header(&self) -> Option<String> {
        match self.provider {
            AiProvider::Ollama => None,
            _ if self.api_key.trim().is_empty() => None,
            // 粘贴 Key 时经常带换行/空格，必须 trim 后再发送
            _ => Some(format!("Bearer {}", self.api_key.trim())),
        }
    }

    /// 获取预设配置
    #[allow(dead_code)]
    pub fn apply_provider(&mut self, provider: AiProvider) {
        self.provider = provider.clone();
        match provider {
            AiProvider::DeepSeek => {
                self.base_url = "https://api.deepseek.com/v1".into();
                self.model = "deepseek-chat".into();
            }
            AiProvider::OpenAI => {
                self.base_url = "https://api.openai.com/v1".into();
                self.model = "gpt-4o-mini".into();
            }
            AiProvider::Ollama => {
                self.base_url = "http://localhost:11434".into();
                self.model = "llama3".into();
            }
            AiProvider::Custom => {}
        }
    }
}

/// 配置文件路径
fn config_path() -> PathBuf {
    let base = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("deeppacket-config.json")
}

/// 加载配置
pub fn load_config() -> AiConfig {
    let path = config_path();
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<AiConfig>(&s).ok())
        .unwrap_or_default()
}

/// 保存配置
pub fn save_config(config: &AiConfig) -> Result<(), String> {
    let path = config_path();
    let json = serde_json::to_string_pretty(config).map_err(|e| e.to_string())?;
    std::fs::write(&path, json).map_err(|e| e.to_string())?;
    Ok(())
}
